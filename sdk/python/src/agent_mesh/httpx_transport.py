# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The mesh as an httpx transport, so a client built on httpx, such as the
official A2A SDK, reaches a member's service or agent without knowing about
libp2p:

    client = httpx.AsyncClient(transport=MeshTransport(session))
    await client.post("http://mesh/mesh/<peer-id>/a2a/agent", json=...)

The URL has the shape agentmesh-node's egress proxy takes, /mesh/<peer-id>/<type>/
<name>/<path>. The card of an agent behind a agentmesh-node comes back rewritten to
that shape, as the node's egress proxy serves it, so a stock A2A client
bootstraps from it unchanged. The client's connect and read timeouts apply, and
httpx's default is 5 seconds, so set a longer one for an agent that takes its
time to answer. The host is ignored: httpx lowercases it, and a
peer ID is not case-insensitive. Response bodies stream, so `message/stream`
works."""

from __future__ import annotations

import math
from contextlib import contextmanager
from typing import TYPE_CHECKING, AsyncIterator, Iterator

import h11
import httpx
import trio
from libp2p.exceptions import BaseLibp2pError

from .biscuit import NotABiscuitError, seal_biscuit_for_wire
from .host import HANGUP_GRACE
from .libp2p_http import MESH_PATH_PREFIX, StreamedResponse, open_http_request

if TYPE_CHECKING:
    from .session import MeshSession

_REQUEST_TIMEOUT = 60.0


def split_mesh_url(url: httpx.URL) -> tuple[str, str, str]:
    """(peer ID, service, request target) of a mesh URL: the service is
    "<type>://<name>", the target the /<type>/<name>/<path>?<query> the
    peer's ingress takes."""
    raw = url.raw_path.decode("latin-1")
    path, _, query = raw.partition("?")
    if not path.startswith(MESH_PATH_PREFIX):
        raise httpx.UnsupportedProtocol(f"a mesh URL looks like http://mesh{MESH_PATH_PREFIX}<peer-id>/<type>/<name>/..., got {url}")
    peer_id, _, rest = path[len(MESH_PATH_PREFIX) :].partition("/")
    parts = rest.split("/")
    if not peer_id or len(parts) < 2 or not parts[0] or not parts[1]:
        raise httpx.UnsupportedProtocol(f"a mesh URL names a peer, a service type and a name, got {url}")
    return peer_id, f"{parts[0]}://{parts[1]}", "/" + rest + (f"?{query}" if query else "")


def _timeout_for(request: httpx.Request, phase: str, default: float) -> float:
    """The client's timeout for a phase of the request, "connect" or "read":
    unbounded if the client disabled it, the default if it set none."""
    timeouts = request.extensions.get("timeout")
    if not isinstance(timeouts, dict) or phase not in timeouts:
        return default
    return math.inf if timeouts[phase] is None else timeouts[phase]


@contextmanager
def _httpx_errors(
    request: httpx.Request, network_error: type[httpx.NetworkError], timeout_error: type[httpx.TimeoutException], timed_out: str
) -> Iterator[None]:
    """Raises what fails below httpx as httpx's own exceptions, the ones a
    client written for httpx handles or retries on. The refusals of the mesh
    itself, such as a ban or a label floor, pass through as they are."""
    try:
        yield
    except trio.TooSlowError as err:
        raise timeout_error(timed_out, request=request) from err
    except h11.RemoteProtocolError as err:
        raise httpx.RemoteProtocolError(str(err), request=request) from err
    except (ConnectionError, BaseLibp2pError) as err:
        raise network_error(str(err) or type(err).__name__, request=request) from err


class _BodyStream(httpx.AsyncByteStream):
    def __init__(self, response: StreamedResponse, request: httpx.Request, read_timeout: float) -> None:
        self._response = response
        self._request = request
        self._read_timeout = read_timeout

    async def __aiter__(self) -> AsyncIterator[bytes]:
        body = self._response.iter_body()
        while True:
            try:
                with _httpx_errors(self._request, httpx.ReadError, httpx.ReadTimeout, "timed out reading the mesh response body"):
                    with trio.fail_after(self._read_timeout):
                        chunk = await anext(body)
            except StopAsyncIteration:
                return
            yield chunk

    async def aclose(self) -> None:
        with trio.CancelScope(shield=True):
            with trio.move_on_after(HANGUP_GRACE):
                await self._response.aclose()


class MeshTransport(httpx.AsyncBaseTransport):
    """Carries every request of an httpx client to the peer its URL names,
    over /libp2p-http through the session. Runs under trio, as the session
    does."""

    def __init__(self, session: "MeshSession", *, timeout: float = _REQUEST_TIMEOUT) -> None:
        self._session = session
        self._timeout = timeout

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        peer_text, service, target = split_mesh_url(request.url)
        with _httpx_errors(request, httpx.ConnectError, httpx.ConnectTimeout, "timed out connecting to the peer"):
            with trio.fail_after(_timeout_for(request, "connect", self._timeout)):
                peer_id = await self._session._egress_peer(peer_text, service)  # noqa: SLF001 - the session's verified egress path, not a caller option
        body = await request.aread()
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
        biscuit = getattr(self._session, "biscuit", None)
        if biscuit is None:
            sealed_fn = getattr(self._session.mesh, "sealed_biscuit", None)
            if callable(sealed_fn):
                biscuit = sealed_fn()
            else:
                raw = self._session.mesh.credential.biscuit
                try:
                    biscuit = seal_biscuit_for_wire(raw)
                except NotABiscuitError:
                    biscuit = raw
        read_timeout = _timeout_for(request, "read", self._timeout)
        # ReadError even for a stream that never opened: unlike ConnectError, it does
        # not tell the caller that a retry is safe.
        with _httpx_errors(request, httpx.ReadError, httpx.ReadTimeout, "timed out waiting for the mesh response"):
            response = await open_http_request(
                self._session.host,
                peer_id,
                biscuit,
                request.method,
                target,
                headers=headers,
                body=body,
                timeout=read_timeout,
            )
        return httpx.Response(response.status, headers=response.raw_headers, stream=_BodyStream(response, request, read_timeout), request=request)


__all__ = ("MESH_PATH_PREFIX", "MeshTransport", "split_mesh_url")
