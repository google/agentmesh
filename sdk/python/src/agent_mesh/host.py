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

"""The libp2p host a member joins the mesh with, configured the way agentmesh-node's
is (internal/node/node.go): TLS for the security protocol, which every peer
offers first, and yamux the muxer. py-libp2p is trio-based, so everything
here is trio async."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import multiaddr
import trio
from cryptography import x509
from cryptography.x509.oid import NameOID
from libp2p import new_host
from libp2p.abc import IHost, INetStream
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.custom_types import TProtocol
from libp2p.host.ping import ID as PING_PROTOCOL
from libp2p.identity.identify_push.identify_push import ID_PUSH as IDENTIFY_PUSH_PROTOCOL
from libp2p.network.config import ConnectionConfig
from libp2p.network.swarm import Swarm
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import PeerInfo, info_from_p2p_addr
from libp2p.security.tls.transport import PROTOCOL_ID as TLS_PROTOCOL_ID
from libp2p.security.tls.transport import IdentityConfig, TLSTransport
from libp2p.stream_muxer.yamux.yamux import PROTOCOL_ID as YAMUX_PROTOCOL_ID
from libp2p.stream_muxer.yamux.yamux import Yamux
from multiaddr.resolvers import DNSResolver

from .identity import Identity

logger = logging.getLogger("agent_mesh")


def _certificate_template() -> x509.CertificateBuilder:
    """The libp2p TLS certificate with nothing but the libp2p extension.
    py-libp2p's default template also adds BasicConstraints and KeyUsage,
    which the spec allows, but js-libp2p (@libp2p/tls) reads the libp2p
    extension from `extensions[0]` and refuses the certificate otherwise."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "libp2p")])
    not_before = datetime.now(timezone.utc) - timedelta(hours=1)
    return (
        x509.CertificateBuilder()
        .serial_number(int.from_bytes(os.urandom(8), "big"))
        .not_valid_before(not_before)
        .not_valid_after(not_before + timedelta(days=365 * 100))
        .subject_name(name)
        .issuer_name(name)
    )


def create_mesh_host(identity: Identity) -> IHost:
    """Builds the host for `identity`. Run it with `async with host.run([])`:
    a member listens nowhere. The host dials TCP and WebSocket: the testnets'
    routers listen on TCP, agentmesh-one's single port is a WebSocket listener."""
    key_pair = create_new_key_pair(identity.seed)
    # No ALPN muxer list: py-libp2p's TLS transport advertises early muxer
    # negotiation but cannot complete it (Python's ssl has no ALPN select
    # callback), and go-libp2p then refuses the mux upgrade. Without it the
    # muxer is negotiated with multistream-select as before.
    tls = TLSTransport(key_pair, identity_config=IdentityConfig(cert_template=_certificate_template()))
    host = new_host(
        key_pair=key_pair,
        sec_opt={TLS_PROTOCOL_ID: tls},
        muxer_opt={TProtocol(YAMUX_PROTOCOL_ID): Yamux},
        enable_websocket=True,
        # A member connects to its routers and to the peers it calls.
        # py-libp2p's AutoConnector would otherwise dial every peer
        # in the peerstore every 30s while under 100 connections, including
        # addresses this host has no transport for and relay addresses it
        # dials as if direct.
        connection_config=ConnectionConfig(min_connections=0, low_watermark=0),
    )
    if str(host.get_id()) != identity.peer_id:
        raise RuntimeError(f"libp2p derived peer {host.get_id()} for identity {identity.peer_id}")
    # py-libp2p serves these by default; a member answers only identify before the handshake.
    host.remove_stream_handler(PING_PROTOCOL)
    host.remove_stream_handler(IDENTIFY_PUSH_PROTOCOL)
    return host


# agentmesh-node's swarm dial timeout: the budget for the whole connect,
# retries included. py-libp2p bounds each transport dial on its own since 0.8.2
# (ConnectionConfig.dial_timeout, 10s; 5s for a private address), and a
# provider record can name a pod a rollout just replaced. A router the control
# plane lists may be unreachable from where a member runs (a public address a
# network policy drops), and the routers' DHT names it as a closer peer to
# every lookup.
DIAL_TIMEOUT = 15.0

# How long open_stream waits for the close of a connection it gave up on.
HANGUP_GRACE = 1.0


async def dial(host: IHost, info: PeerInfo) -> None:
    """host.connect at the addresses given, bounded by DIAL_TIMEOUT. What the
    host remembers of the peer is dropped first. py-libp2p dials one address
    per transport, the first its peerstore holds, and host.connect only
    appends to that list: a router or provider that came back on another
    address, a pod rescheduled with the same key, would be dialed at the old
    one on every retry, whatever the caller had just resolved. The swarm's
    negative cache is keyed by peer, not by address, and would refuse the new
    address for a minute after the old one failed, so the peer is taken out
    of it as well."""
    host.get_peerstore().clear_addrs(info.peer_id)
    network = host.get_network()
    if isinstance(network, Swarm):
        network.unblock_peer(info.peer_id)
    try:
        with trio.fail_after(DIAL_TIMEOUT):
            await host.connect(info)
    except trio.TooSlowError:
        raise ConnectionError(f"no connection to {info.peer_id} within {DIAL_TIMEOUT:g}s") from None


async def close_stream_shielded(
    stream: INetStream,
    *,
    timeout: float = HANGUP_GRACE,
    context: str = "",
) -> None:
    """Closes a libp2p stream inside a shielded, time-bounded Trio cancel scope
    so cancellation or timeouts never leak yamux stream slots."""
    with trio.CancelScope(shield=True):
        with trio.move_on_after(timeout):
            try:
                await stream.close()
            except Exception:  # noqa: BLE001 - best-effort close on teardown
                logger.debug("failed to close stream%s", f" ({context})" if context else "", exc_info=True)


async def disconnect_peer_shielded(
    host: IHost,
    peer_id: ID,
    *,
    timeout: float = HANGUP_GRACE,
) -> None:
    """Disconnects a peer inside a shielded, time-bounded Trio cancel scope."""
    with trio.CancelScope(shield=True):
        with trio.move_on_after(timeout):
            try:
                await host.disconnect(peer_id)
            except Exception:  # noqa: BLE001 - already gone
                logger.debug("failed to disconnect peer %s", peer_id, exc_info=True)


async def open_stream(host: IHost, peer_id: ID, protocol: TProtocol, timeout: float) -> INetStream:
    """host.new_stream bounded by a timeout. py-libp2p bounds the protocol
    negotiation but not the muxer, and a muxer that cannot open a stream
    would otherwise park the caller forever without a word. A connection
    that stalled so is hung up on: the muxer keeps the backlog slot of a SYN
    it never sent past a cancelled write, and a connection the peer does not
    answer on is no path to it; the next call dials afresh."""
    try:
        with trio.fail_after(timeout):
            return await host.new_stream(peer_id, [protocol])
    except trio.TooSlowError:
        # Closing writes a GO_AWAY on the very connection that stalled; give
        # it a moment, then let the peer time the socket out on its own.
        await disconnect_peer_shielded(host, peer_id, timeout=min(timeout, HANGUP_GRACE))
        raise ConnectionError(f"no {protocol} stream to {peer_id} within {timeout:g}s") from None


_DNS_NAME_PROTOCOLS = frozenset({"dns", "dns4", "dns6"})
_DNS_PROTOCOLS = _DNS_NAME_PROTOCOLS | {"dnsaddr"}
# The host dials TCP and WebSocket; a resolved address on another transport is noise.
_UNDIALABLE_PROTOCOLS = frozenset({"quic", "quic-v1", "webtransport", "webrtc", "webrtc-direct"})
_WEBSOCKET_PROTOCOLS = frozenset({"ws", "wss"})
_DNS_TIMEOUT = 10.0


class _WebSocketNameResolver(DNSResolver):
    """Resolves as DNSResolver does, but leaves the name in a WebSocket
    address, the ones a `/dnsaddr` record holds included.

    The name comes back as `/dns`: DNSResolver drops a `/dns4` or `/dns6`
    address a record still holds after resolving. py-libp2p's WebSocket
    transport dials the three alike."""

    async def resolve(self, maddr: multiaddr.Multiaddr, options: dict[str, Any] | None = None) -> list[multiaddr.Multiaddr]:
        protocols = [p.name for p in maddr.protocols()]
        if protocols and protocols[0] in _DNS_NAME_PROTOCOLS and set(protocols) & _WEBSOCKET_PROTOCOLS:
            _, _, name, rest = str(maddr).split("/", 3)
            return [multiaddr.Multiaddr(f"/dns/{name}/{rest}")]
        return await super().resolve(maddr, options)


async def dial_addrs(addr: multiaddr.Multiaddr) -> list[multiaddr.Multiaddr]:
    """The concrete addresses this host can dial for addr. A control plane
    hands out router addresses as `/dnsaddr/<host>/p2p/<id>`, resolved here
    through the host's `_dnsaddr` TXT records (and `/dns4`, `/dns6`, `/dns`
    through A and AAAA records) the way go-libp2p and js-libp2p do before
    dialing. py-libp2p has no transport for a `/dnsaddr` address; its TCP
    transport resolves `/dns4`, `/dns6` and `/dns` itself, and they are
    resolved here too, so the peerstore holds the concrete addresses. A
    WebSocket address keeps its DNS name, also when a `/dnsaddr` record holds
    it: the name is the TLS server name and the Host header, which a
    TLS-terminating edge in front of the router (agentmesh-one behind a
    tunnel) selects the origin by.
    Addresses on transports this host lacks are left out."""
    protocols = [p.name for p in addr.protocols()]
    first = protocols[0] if protocols else ""
    if first == "dnsaddr" or (first in _DNS_PROTOCOLS and not set(protocols) & _WEBSOCKET_PROTOCOLS):
        resolved: list[multiaddr.Multiaddr] = []
        with trio.move_on_after(_DNS_TIMEOUT):
            resolved = list(await _WebSocketNameResolver().resolve(addr))
        if not resolved:
            raise RuntimeError(f"{addr} resolved to no address")
    else:
        resolved = [addr]
    dialable: list[multiaddr.Multiaddr] = []
    for m in resolved:
        names = {p.name for p in m.protocols()}
        if "tcp" in names and not names & _UNDIALABLE_PROTOCOLS:
            dialable.append(m)
    if not dialable:
        raise RuntimeError(f"{addr} offers no TCP or WebSocket address; this host dials those only")
    return dialable


async def peer_info(addr: multiaddr.Multiaddr) -> PeerInfo:
    """The peer an address names and the concrete addresses to reach it on."""
    addrs = await dial_addrs(addr)
    return PeerInfo(info_from_p2p_addr(addrs[0]).peer_id, addrs)
