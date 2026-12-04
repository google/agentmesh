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

"""The server side of /mesh/auth/1.0.0, for the tests' fake routers and
providers. A member answers no handshake, so the SDK does not ship it."""

from __future__ import annotations

import logging
from typing import Callable, Optional, Sequence

import trio
from libp2p.abc import INetStream
from libp2p.utils.varint import encode_varint_prefixed

from agent_mesh._proto import agentmesh_pb2 as pb
from agent_mesh.auth import AUTH_HANDSHAKE_TIMEOUT, MAX_AUTH_FRAME_BYTES, read_bounded_varint_prefixed_bytes
from agent_mesh.biscuit import BiscuitVerificationError, VerifiedBiscuit, verify_peer_biscuit

logger = logging.getLogger("agent_mesh")


def auth_stream_handler(
    own_biscuit: Callable[[], bytes],
    trusted_keys: Callable[[], Sequence[bytes]],
    on_authenticated: Optional[Callable[[str, VerifiedBiscuit], None]] = None,
) -> Callable[[INetStream], "trio.lowlevel.Awaitable[None]"]:
    """Server side of /mesh/auth/1.0.0, mirroring agentmesh-node's HandleAuthHandshake:
    verify the caller's biscuit against the control plane keys and its
    connection peer ID, then answer with our own. A failed verification gets
    no answer, only a closed stream, as on the Go side."""

    async def handle(stream: INetStream) -> None:
        peer_id = str(stream.muxed_conn.peer_id)
        try:
            with trio.fail_after(AUTH_HANDSHAKE_TIMEOUT):
                frame = pb.AuthFrame.FromString(await read_bounded_varint_prefixed_bytes(stream, MAX_AUTH_FRAME_BYTES))
                try:
                    verified = verify_peer_biscuit(frame.biscuit, peer_id, trusted_keys())
                except BiscuitVerificationError as err:
                    logger.warning("auth handshake from %s refused: %s", peer_id, err)
                    return
                if on_authenticated is not None:
                    on_authenticated(peer_id, verified)
                resp = pb.AuthResponse(success=True, biscuit=own_biscuit())
                await stream.write(encode_varint_prefixed(resp.SerializeToString()))
        except (trio.TooSlowError, ValueError) as err:
            logger.warning("auth handshake from %s failed: %s", peer_id, err)
        finally:
            await stream.close()

    return handle
