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

import math
from types import SimpleNamespace

import h11
import httpx
import pytest
import trio
from trio.testing import MockClock

from agent_mesh import httpx_transport
from agent_mesh.httpx_transport import MeshTransport

URL = "http://mesh/mesh/peer/a2a/example"


def _get(monkeypatch, *, connect=None, respond=None, body=None) -> bytes:
    """One GET through MeshTransport, where a step given an exception raises it."""

    async def egress_peer(peer, service):
        if connect is not None:
            raise connect
        return peer

    class Response:
        status = 200
        raw_headers = ()

        async def iter_body(self):
            yield b"first"
            if body is not None:
                raise body

        async def aclose(self):
            return None

    async def open_request(*args, **kwargs):
        if respond is not None:
            raise respond
        return Response()

    monkeypatch.setattr(httpx_transport, "open_http_request", open_request)
    session = SimpleNamespace(host=None, biscuit=b"fixture", _egress_peer=egress_peer)

    async def run() -> bytes:
        async with httpx.AsyncClient(transport=MeshTransport(session)) as client:
            return (await client.get(URL)).content

    return trio.run(run)


@pytest.mark.parametrize(
    ("step", "failure", "want"),
    [
        ("connect", ConnectionError("cannot reach peer"), httpx.ConnectError),
        ("connect", trio.TooSlowError(), httpx.ConnectTimeout),
        ("respond", ConnectionError("peer closed the stream before answering"), httpx.ReadError),
        ("respond", trio.TooSlowError(), httpx.ReadTimeout),
        ("respond", h11.RemoteProtocolError("illegal status line"), httpx.RemoteProtocolError),
        ("body", ConnectionError("peer broke the stream mid-response"), httpx.ReadError),
        ("body", h11.RemoteProtocolError("incomplete chunked read"), httpx.RemoteProtocolError),
    ],
)
def test_a_transport_failure_is_an_httpx_error(monkeypatch, step, failure, want):
    with pytest.raises(want) as caught:
        _get(monkeypatch, **{step: failure})
    assert type(caught.value) is want
    assert caught.value.__cause__ is failure
    assert str(caught.value.request.url) == URL


def test_a_refusal_of_the_mesh_is_not_a_transport_failure(monkeypatch):
    refusal = PermissionError("peer is banned by the control plane")
    with pytest.raises(PermissionError) as caught:
        _get(monkeypatch, connect=refusal)
    assert caught.value is refusal


@pytest.mark.parametrize(
    ("timeout", "connect", "read"),
    [
        (httpx.Timeout(9, connect=1, read=2), 1, 2),
        (httpx.Timeout(None), math.inf, math.inf),
        (httpx.Timeout(None, connect=1), 1, math.inf),
        (None, 7, 7),
    ],
)
@pytest.mark.parametrize("step", ["connect", "respond", "body"])
def test_the_client_timeout_bounds_every_step(monkeypatch, step, timeout, connect, read):
    """Each step takes 100s, so it ends at its timeout or, unbounded, after those 100s."""

    async def egress_peer(peer, service):
        if step == "connect":
            await trio.sleep(100)
        return peer

    class Response:
        status = 200
        raw_headers = ()

        async def iter_body(self):
            if step == "body":
                await trio.sleep(100)
            yield b"done"

        async def aclose(self):
            return None

    async def open_request(*args, timeout, **kwargs):
        with trio.fail_after(timeout):
            if step == "respond":
                await trio.sleep(100)
        return Response()

    monkeypatch.setattr(httpx_transport, "open_http_request", open_request)
    session = SimpleNamespace(host=None, biscuit=b"fixture", _egress_peer=egress_peer)
    extensions = {} if timeout is None else {"timeout": timeout.as_dict()}
    limit = connect if step == "connect" else read

    async def run() -> None:
        start = trio.current_time()
        # Not through a client: it would add its own timeout to a request without one.
        request = httpx.Request("GET", URL, extensions=extensions)
        if limit == math.inf:
            response = await MeshTransport(session, timeout=7).handle_async_request(request)
            assert await response.aread() == b"done"
        else:
            with pytest.raises(httpx.ConnectTimeout if step == "connect" else httpx.ReadTimeout):
                response = await MeshTransport(session, timeout=7).handle_async_request(request)
                await response.aread()
        assert trio.current_time() - start == pytest.approx(min(limit, 100))

    trio.run(run, clock=MockClock(autojump_threshold=0))
