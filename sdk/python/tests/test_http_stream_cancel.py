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

import pytest
import trio

from agent_mesh import libp2p_http


@pytest.mark.parametrize("cancel", [False, True])
def test_http_request_closes_stream_on_failure(monkeypatch, cancel):
    closed = []

    class Stream:
        async def write(self, data):
            await trio.lowlevel.checkpoint()
            raise OSError("write failed")

        async def close(self):
            await trio.lowlevel.checkpoint()
            closed.append(True)

    async def open_stream(*args):
        return Stream()

    monkeypatch.setattr(libp2p_http, "open_stream", open_stream)

    async def request():
        await libp2p_http.open_http_request(None, "peer", b"fixture", "GET", "/a2a/example/message")

    async def run():
        if cancel:
            with trio.CancelScope() as scope:
                scope.cancel()
                await request()
            assert scope.cancelled_caught
        else:
            with pytest.raises(OSError, match="write failed"):
                await request()
        assert closed == [True]

    trio.run(run)


def test_http_request_over_stream_closes_stream_on_body_timeout(monkeypatch):
    closed = []

    class SlowBodyStream:
        def __init__(self):
            self._sent_headers = False

        async def write(self, data):
            pass

        async def read(self, size):
            if not self._sent_headers:
                self._sent_headers = True
                return b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"
            await trio.sleep_forever()
            return b""

        async def close(self):
            await trio.lowlevel.checkpoint()
            closed.append(True)

    async def open_stream(*args):
        return SlowBodyStream()

    monkeypatch.setattr(libp2p_http, "open_stream", open_stream)

    async def run():
        with pytest.raises(trio.TooSlowError):
            await libp2p_http.http_request_over_stream(
                None, "peer", b"fixture", "a2a://example", "/slow", timeout=0.05
            )
        assert closed == [True]

    trio.run(run)


def test_auth_and_goaway_close_stream_on_cancellation(monkeypatch):
    from types import SimpleNamespace
    from agent_mesh import auth

    auth_closed = []

    class HangingAuthStream:
        async def write(self, data):
            pass

        async def read(self, size):
            await trio.sleep_forever()
            return b""

        async def close(self):
            await trio.lowlevel.checkpoint()
            auth_closed.append(True)

    async def open_auth_stream(*args):
        return HangingAuthStream()

    monkeypatch.setattr(auth, "open_stream", open_auth_stream)

    goaway_closed = []

    class HangingGoAwayStream:
        muxed_conn = SimpleNamespace(peer_id="12D3KooWRouter")

        async def read(self, size):
            await trio.sleep_forever()
            return b""

        async def close(self):
            await trio.lowlevel.checkpoint()
            goaway_closed.append(True)

    async def run():
        with trio.CancelScope() as scope:
            scope.cancel()
            await auth.authenticate_with_peer(None, "peer", b"frame", [b"\x00" * 32])
        assert scope.cancelled_caught
        assert auth_closed == [True]

        handler = auth.go_away_stream_handler(lambda _: True, lambda *_: None)
        with trio.CancelScope() as scope2:
            scope2.cancel()
            await handler(HangingGoAwayStream())
        assert scope2.cancelled_caught
        assert goaway_closed == [True]

    trio.run(run)
