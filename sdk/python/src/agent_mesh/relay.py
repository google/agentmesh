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

"""Circuit relay v2 as a client of a router: dial a peer through the router.
Messages are varint-length-prefixed protobufs (go-libp2p's pbio framing).
The module speaks the protocol directly rather than through py-libp2p's
relay client: a router opens a circuit only for a source that passed the
auth handshake on the same connection, and the session owns when to
authenticate."""

from __future__ import annotations

import multiaddr
import trio
from libp2p.abc import IHost, INetConn
from libp2p.connection_types import ConnectionType
from libp2p.custom_types import TProtocol
from libp2p.network.connection.raw_connection import RawConnection
from libp2p.peer.id import ID
from libp2p.utils.varint import encode_varint_prefixed

from ._proto import circuit_pb2 as circuit
from .auth import read_bounded_varint_prefixed_bytes
from .host import DIAL_TIMEOUT, HANGUP_GRACE, close_stream_shielded, open_stream
from .identity import canonical_peer_id

HOP_PROTOCOL = TProtocol("/libp2p/circuit/relay/0.2.0/hop")

RELAY_MESSAGE_TIMEOUT = 10.0
MAX_RELAY_MESSAGE_BYTES = 64 * 1024


def split_circuit_address(addr: multiaddr.Multiaddr) -> tuple[multiaddr.Multiaddr, ID]:
    """Splits `<relay>/p2p-circuit/p2p/<target>` into the relay address and the target."""
    text = str(addr)
    relay_text, _, tail = text.partition("/p2p-circuit")
    if not _ or not relay_text:
        raise ValueError(f"{addr} is not a /p2p-circuit address")
    target = tail.removeprefix("/p2p/")
    if not target:
        raise ValueError(f"{addr} names no target peer after /p2p-circuit")
    return multiaddr.Multiaddr(relay_text), ID.from_base58(canonical_peer_id(target))


async def dial_through_relay(host: IHost, relay_peer_id: ID, target: ID) -> INetConn:
    """Opens a connection to `target` through a relay we are connected to, and
    registers it with the host so streams can be opened on it. The relay's
    answer and the handshake with the target that follows are each bounded:
    py-libp2p's own limits on that upgrade add up to about a minute when the
    relay accepted the circuit and the far end never speaks, and a relayed
    dial is held to DIAL_TIMEOUT as a direct one is."""
    stream = await open_stream(host, relay_peer_id, HOP_PROTOCOL, RELAY_MESSAGE_TIMEOUT)
    try:
        with trio.fail_after(RELAY_MESSAGE_TIMEOUT):
            req = circuit.HopMessage(type=circuit.HopMessage.CONNECT, peer=circuit.Peer(id=target.to_bytes()))
            await stream.write(encode_varint_prefixed(req.SerializeToString()))
            resp = circuit.HopMessage.FromString(await read_bounded_varint_prefixed_bytes(stream, MAX_RELAY_MESSAGE_BYTES))
        if resp.type != circuit.HopMessage.STATUS or resp.status != circuit.OK:
            raise RuntimeError(
                f"relay {relay_peer_id} refused to connect to {target}: {circuit.Status.Name(resp.status) if resp.status else resp.type}"
            )
    except BaseException:
        await close_stream_shielded(stream, context=f"relay hop stream to {relay_peer_id}")
        raise
    # From here the stream is the wire; the usual TLS + yamux upgrade runs on it.
    circuit_addr = multiaddr.Multiaddr(f"/p2p/{relay_peer_id}/p2p-circuit/p2p/{target}")
    raw = RawConnection(stream=stream, initiator=True, connection_type=ConnectionType.RELAYED, addresses=[circuit_addr])
    try:
        with trio.fail_after(DIAL_TIMEOUT):
            return await host.upgrade_outbound_connection(raw, target)
    except BaseException as err:
        # A circuit given up on, timed out, failed or cancelled for another
        # path that won, is reset so the relay drops it too.
        with trio.CancelScope(shield=True), trio.move_on_after(HANGUP_GRACE):
            try:
                await stream.reset()
            except Exception:  # noqa: BLE001 - already gone
                pass
        if isinstance(err, trio.TooSlowError):
            raise ConnectionError(f"no secure connection to {target} through relay {relay_peer_id} within {DIAL_TIMEOUT:g}s") from None
        raise
