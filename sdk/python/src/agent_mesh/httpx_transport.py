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
bootstraps from it unchanged. The host is ignored: httpx lowercases it, and a
peer ID is not case-insensitive. Response bodies stream, so `message/stream`
works."""

from __future__ import annotations

from typing import TYPE_CHECKING, AsyncIterator

import httpx
import trio

from .biscuit import NotABiscuitError, seal_biscuit_for_wire
from .host import HANGUP_GRACE
from .libp2p_http import MESH_PATH_PREFIX, StreamedResponse, open_http_request

if TYPE_CHECKING:
    from .session import MeshSession

_REQUEST_TIMEOUT = 60.0
_DEFAULT_READ_TIMEOUT = _REQUEST_TIMEOUT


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


class _BodyStream(httpx.AsyncByteStream):
    def __init__(self, response: StreamedResponse, request: httpx.Request) -> None:
        self._response = response
        self._request = request
        timeout_options = request.extensions.get("timeout")
        timeout = timeout_options.get("read") if isinstance(timeout_options, dict) else None
        # Bound the body read when httpx leaves read unset/disabled so a hung peer
        # cannot hold the caller indefinitely.
        self._read_timeout = _DEFAULT_READ_TIMEOUT if timeout is None else timeout

    async def __aiter__(self) -> AsyncIterator[bytes]:
        body = self._response.iter_body()
        while True:
            try:
                with trio.fail_after(self._read_timeout):
                    chunk = await anext(body)
            except StopAsyncIteration:
                return
            except trio.TooSlowError as err:
                raise httpx.ReadTimeout("timed out reading the mesh response body", request=self._request) from err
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
        response = await open_http_request(
            self._session.host,
            peer_id,
            biscuit,
            request.method,
            target,
            headers=headers,
            body=body,
            timeout=self._timeout,
        )
        return httpx.Response(response.status, headers=response.raw_headers, stream=_BodyStream(response, request), request=request)


__all__ = ("MESH_PATH_PREFIX", "MeshTransport", "split_mesh_url")
