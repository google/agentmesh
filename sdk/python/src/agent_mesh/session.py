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

from __future__ import annotations

import logging
import random
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, AbstractSet, Any, AsyncIterator, Awaitable, Callable, Mapping, Optional, Sequence, Union

import multiaddr
import trio
from libp2p.abc import IHost
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import PeerInfo, info_from_p2p_addr
from libp2p.pubsub.floodsub import PROTOCOL_ID as FLOODSUB
from libp2p.pubsub.floodsub import FloodSub
from libp2p.pubsub.pubsub import Pubsub
from libp2p.tools.anyio_service import background_trio_service
from mcp import ClientSession
from mcp.types import PaginatedRequestParams

from ._proto import agentmesh_pb2 as pb
from .auth import (
    GOAWAY_PROTOCOL,
    ROUTER_SHUN_DURATION,
    authenticate_with_peer,
    go_away_reason_name,
    go_away_stream_handler,
)
from .biscuit import ROLE_ROUTER, NotABiscuitError, VerifiedBiscuit, attenuate_biscuit, require_publish, require_role, seal_biscuit, seal_biscuit_for_wire
from .controlplane import ROLE_NODE
from .credential import encode_auth_frame
from .discovery import DiscoveredProvider, find_peer, find_providers, parse_service_target, service_key
from .host import create_mesh_host, dial, dial_addrs, disconnect_peer_shielded, peer_info
from .identity import canonical_peer_id
from .libp2p_http import HTTPResponse, HeadersLike, http_request_over_stream, mesh_url
from .mcp_client import ToolCallResult, ToolInfo, open_mcp_session, require_egress_labels, tool_call_result
from .relay import dial_through_relay, split_circuit_address
from .sync import GOSSIP_EVENTS_TOPIC, BanSet, verify_mesh_event

if TYPE_CHECKING:
    from .mesh import AgentMesh, ControlPlaneSync

logger = logging.getLogger("agent_mesh")

# Number of routers a member attaches to by default, matching agentmesh-node's defaultRouters.
DEFAULT_ROUTERS = 2
# Backoff delays (seconds) when redialing a held router whose connection dropped before failing over.
ROUTER_REDIAL_BACKOFFS: tuple[float, ...] = (2.0, 4.0, 8.0)

DEFAULT_REFRESH_LEAD = 60 * 60.0
DEFAULT_REFRESH_RETRY = 30.0
MIN_REFRESH_DELAY = 2.0


def refresh_delay(remaining: float, lead: float) -> float:
    """Seconds to wait before refreshing a credential that expires in remaining.

    The lead never takes more than half of the remaining life, so a credential
    that lives less than twice the lead (a short --biscuit-ttl, or a biscuit
    capped at the end of its OIDC session) is refreshed at its half-life, as
    agentmesh-node does, rather than at once and then again every
    MIN_REFRESH_DELAY. With a lead of 0 the credential is refreshed as it expires.
    """
    due = remaining - lead if remaining > 2 * lead else remaining / 2
    return max(MIN_REFRESH_DELAY, due)
# How often the held routers' connections are checked: a connection lost
# with a router restart or a trimmed connection is redialed within this long.
ROUTER_CHECK_INTERVAL = 30.0
# Pages of one provider's tool catalog list_tools follows before it calls the
# catalog unbounded, matching the JavaScript SDK's MAX_CATALOG_CURSORS.
MAX_CATALOG_CURSORS = 256
# agentmesh-node's --control-plane-sync-interval default, and its 2s first pull.
DEFAULT_CONTROL_PLANE_SYNC = 15 * 60.0
FIRST_CONTROL_PLANE_SYNC = 2.0
DEFAULT_CONTROL_PLANE_SYNC_JITTER = 2.0
# How long a provider's positive egress verdict is kept; agentmesh-node's labelGateTTL.
EGRESS_VERDICT_TTL = 5 * 60.0
# Maximum cached egress verdicts per session; mirrors internal/node/labels_gate.go.
MAX_EGRESS_VERDICTS = 1024

# How a caller names the peer it wants to reach: a provider `discover` returned,
# a peer id, or a multiaddr. For a provider or a peer id the SDK dials the
# addresses the peer advertised and then the relayed path through every router
# that admitted this member, so the caller never assembles a `/p2p-circuit`
# address. A multiaddr is dialed as given.
Peer = Union[DiscoveredProvider, str, multiaddr.Multiaddr]


def parse_peer_id(text: str) -> ID:
    """The libp2p peer ID for a string in any encoding libp2p accepts."""
    return ID.from_base58(canonical_peer_id(text))


def canonical_peer_ids(ids: Sequence[str]) -> list[str]:
    """Canonicalizes a list from the control plane, dropping entries that are
    not peer IDs: they can match nothing, so they ban nothing."""
    out: list[str] = []
    for text in ids:
        try:
            out.append(canonical_peer_id(text))
        except ValueError:
            continue
    return out


class _MeshsubNoise(logging.Filter):
    """py-libp2p's pubsub opens a stream to every new peer and the host logs
    an error for each one that does not answer. Peers that leave during that
    exchange and members without pubsub are ordinary on the mesh."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        return not ("Failed to open stream" in message and ("/meshsub/" in message or "/floodsub/" in message))


_MESHSUB_NOISE = _MeshsubNoise()


class _Trigger:
    """Resettable Trio event shared by reference across attenuated/sealed MeshSession views."""

    def __init__(self) -> None:
        self._event = trio.Event()

    def set(self) -> None:
        self._event.set()

    async def wait(self) -> None:
        await self._event.wait()

    def reset(self) -> None:
        self._event = trio.Event()


class _Redial:
    """A redial of a router in progress, for whoever else needs that router."""

    def __init__(self) -> None:
        self.done = trio.Event()
        self.error: Optional[Exception] = None


@dataclass(frozen=True)
class AdmittedRouter:
    peer_id: str
    addr: multiaddr.Multiaddr
    credential: VerifiedBiscuit


@dataclass(frozen=True)
class RouterCandidate:
    """One router candidate from the control plane's /info catalog."""

    peer_id: str
    addresses: list[multiaddr.Multiaddr]
    labels: dict[str, str] = field(default_factory=dict)
    connections: int = 0
    connection_limit: int = 0


def candidates_from_router_infos(
    routers: Sequence[pb.RouterInfo],
    fallback_addresses: Sequence[str],
    router_metadata: Sequence[pb.RouterInfo] = (),
) -> list[RouterCandidate]:
    """Builds router candidates from ControlPlaneInfoResponse.routers, falling
    back to router_addresses when routers is empty (an older control plane).
    When router_metadata is provided alongside explicit fallback_addresses,
    labels and load from router_metadata are attached by peer_id."""
    if routers:
        out: list[RouterCandidate] = []
        for r in routers:
            peer_id: Optional[str] = None
            if r.peer_id:
                try:
                    peer_id = canonical_peer_id(r.peer_id)
                except ValueError:
                    peer_id = None
            addrs: list[multiaddr.Multiaddr] = []
            for raw in r.addresses:
                try:
                    ma = multiaddr.Multiaddr(raw)
                except Exception:  # noqa: BLE001
                    continue
                target: Optional[str] = None
                try:
                    target = str(info_from_p2p_addr(ma).peer_id)
                except Exception:  # noqa: BLE001
                    target = None
                if peer_id is None and target is not None:
                    peer_id = target
                if peer_id is not None and (target is None or target == peer_id):
                    if target is None:
                        ma = multiaddr.Multiaddr(f"{ma}/p2p/{peer_id}")
                    addrs.append(ma)
            if peer_id is None or not addrs:
                continue
            out.append(
                RouterCandidate(
                    peer_id=peer_id,
                    addresses=addrs,
                    labels=dict(r.labels),
                    connections=r.connections,
                    connection_limit=r.connection_limit,
                )
            )
        return out

    meta_by_peer: dict[str, pb.RouterInfo] = {}
    for r in router_metadata:
        if r.peer_id:
            try:
                meta_by_peer[canonical_peer_id(r.peer_id)] = r
            except ValueError:
                continue

    by_id: dict[str, RouterCandidate] = {}
    for raw in fallback_addresses:
        try:
            ma = multiaddr.Multiaddr(raw)
            peer_id = str(info_from_p2p_addr(ma).peer_id)
        except Exception:  # noqa: BLE001
            continue
        existing = by_id.get(peer_id)
        if existing is not None:
            existing.addresses.append(ma)
        else:
            meta = meta_by_peer.get(peer_id)
            by_id[peer_id] = RouterCandidate(
                peer_id=peer_id,
                addresses=[ma],
                labels=dict(meta.labels) if meta is not None else {},
                connections=meta.connections if meta is not None else 0,
                connection_limit=meta.connection_limit if meta is not None else 0,
            )
    return list(by_id.values())


def _matches_labels(router_labels: Mapping[str, str], selector: Optional[Mapping[str, str]]) -> bool:
    if not selector:
        return True
    return all(router_labels.get(k) == v for k, v in selector.items())


def _count_matching_labels(router_labels: Mapping[str, str], prefer: Optional[Mapping[str, str]]) -> int:
    if not prefer:
        return 0
    return sum(1 for k, v in prefer.items() if router_labels.get(k) == v)


def _router_load(candidate: RouterCandidate) -> float:
    if candidate.connection_limit <= 0:
        return 0.5
    load = candidate.connections / candidate.connection_limit
    return min(max(load, 0.0), 1.0)


def select_routers(
    candidates: Sequence[RouterCandidate],
    k: int,
    *,
    selector: Optional[Mapping[str, str]] = None,
    prefer: Optional[Mapping[str, str]] = None,
    attached: Optional[AbstractSet[str]] = None,
    shunned: Optional[Mapping[str, float]] = None,
    now: Optional[float] = None,
    rand: Callable[[], float] = random.random,
) -> list[RouterCandidate]:
    """Picks up to k routers from candidates, mirroring agentmesh-node's selectRouters:
    filters by selector, excludes already-attached and currently-shunned routers,
    and orders by matching prefer labels (descending) then load + jitter (ascending)."""
    if k <= 0:
        return []
    now_ts = time.time() if now is None else now
    scored: list[tuple[int, float, int, RouterCandidate]] = []
    for idx, c in enumerate(candidates):
        if attached is not None and c.peer_id in attached:
            continue
        if shunned is not None and shunned.get(c.peer_id, 0.0) > now_ts:
            continue
        if not _matches_labels(c.labels, selector):
            continue
        prefer_score = _count_matching_labels(c.labels, prefer)
        load = _router_load(c) + rand() * 0.05
        scored.append((-prefer_score, load, idx, c))
    scored.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in scored[:k]]


@dataclass
class MeshSession:
    """A member that is on the mesh: a libp2p host authenticated with at least
    one router, keeping its credential fresh for as long as the `join` block
    is open."""

    mesh: "AgentMesh"
    host: IHost
    routers: list[AdmittedRouter]
    # Peers the control plane has banned; connections to and from them are refused.
    banned: BanSet = field(default_factory=BanSet)
    # Count of /mesh/goaway/1.0.0 frames received from held routers, keyed by reason name (DRAINING, OVERLOADED, REASON_UNSPECIFIED).
    go_away_received: dict[str, int] = field(default_factory=dict)
    # Routers currently shunned (after a go-away or failed redial), mapped to the unix seconds when the shun expires.
    shunned_routers: dict[str, float] = field(default_factory=dict)
    # agentmesh-node's egress.require_labels for an SDK member: every provider this
    # session calls must attest all of these pairs, on top of a call's
    # required_labels. Held on every call, MCP and HTTP alike; no call waives it.
    egress_require_labels: Optional[Mapping[str, str]] = None
    target_routers: int = DEFAULT_ROUTERS
    router_selector: Optional[Mapping[str, str]] = None
    router_prefer: Optional[Mapping[str, str]] = None
    pinned_router_addresses: Optional[list[str]] = None
    router_redial_backoffs: Sequence[float] = ROUTER_REDIAL_BACKOFFS
    control_plane_sync_interval: float = DEFAULT_CONTROL_PLANE_SYNC
    control_plane_sync_jitter: float = DEFAULT_CONTROL_PLANE_SYNC_JITTER
    router_check_interval: float = ROUTER_CHECK_INTERVAL
    _held_router_ids: set[str] = field(default_factory=set, repr=False)
    _router_lock: trio.Lock = field(default_factory=trio.Lock, repr=False)
    _router_trigger: _Trigger = field(default_factory=_Trigger, repr=False)
    # Redials in progress, by router peer ID.
    _redials: dict[str, _Redial] = field(default_factory=dict, repr=False)
    _nursery: Optional[trio.Nursery] = field(default=None, repr=False)
    _policy_rules: list[str] = field(default_factory=list, repr=False)
    _sync_lock: trio.Lock = field(default_factory=trio.Lock, repr=False)
    _sync_trigger: _Trigger = field(default_factory=_Trigger, repr=False)
    # Peers verified as enrolled and holding the floor, until when; misses are never kept.
    _egress_verdicts: dict[str, float] = field(default_factory=dict, repr=False)
    _task_biscuit: Optional[bytes] = field(default=None, repr=False)
    _sealed_task_biscuit: Optional[bytes] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not self._held_router_ids and self.routers:
            for r in self.routers:
                self._held_router_ids.add(r.peer_id)

    @property
    def peer_id(self) -> str:
        return str(self.host.get_id())

    @property
    def _source_biscuit(self) -> bytes:
        """The local Biscuit used as the base for attenuate()/seal()."""
        return self._task_biscuit if self._task_biscuit is not None else self.mesh.credential.biscuit

    @property
    def biscuit(self) -> bytes:
        """The Biscuit presented on outbound service calls: a sealed copy of the
        task-attenuated or explicitly sealed Biscuit when derived via
        attenuate()/seal(), or a sealed copy of this member's standing Biscuit."""
        if self._task_biscuit is not None:
            if self._sealed_task_biscuit is None:
                try:
                    self._sealed_task_biscuit = seal_biscuit_for_wire(self._task_biscuit)
                except NotABiscuitError:
                    self._sealed_task_biscuit = self._task_biscuit
            return self._sealed_task_biscuit
        return self.mesh.sealed_biscuit()

    def is_held_router(self, peer_id: str) -> bool:
        """Whether peer_id is currently in this member's held router set."""
        try:
            canonical = canonical_peer_id(peer_id)
        except ValueError:
            return False
        return canonical in self._held_router_ids

    def _want_routers(self) -> int:
        if self.pinned_router_addresses is not None:
            candidates = candidates_from_router_infos([], self.pinned_router_addresses, getattr(self.mesh, "routers", ()))
            return min(self.target_routers, max(1, len(candidates)))
        return self.target_routers

    def _candidates_for_holding(self) -> list[RouterCandidate]:
        if self.pinned_router_addresses is not None:
            return candidates_from_router_infos([], self.pinned_router_addresses, getattr(self.mesh, "routers", ()))
        return candidates_from_router_infos(getattr(self.mesh, "routers", ()), self.mesh.credential.router_addresses)

    def _shun_router(self, peer_id: str, duration: float = ROUTER_SHUN_DURATION) -> None:
        now = time.time()
        for k, exp in list(self.shunned_routers.items()):
            if exp <= now:
                self.shunned_routers.pop(k, None)
        until = now + (duration if duration > 0 else ROUTER_SHUN_DURATION)
        existing = self.shunned_routers.get(peer_id, 0.0)
        if until > existing:
            self.shunned_routers[peer_id] = until

    async def _detach_router(self, peer_id: str) -> None:
        self._held_router_ids.discard(peer_id)
        self.routers[:] = [r for r in self.routers if r.peer_id != peer_id]
        try:
            await self.host.disconnect(ID.from_base58(peer_id))
        except Exception:  # noqa: BLE001 - not connected, or already gone
            pass

    async def handle_go_away(self, peer_id: str, msg: pb.RouterGoAway, retry_after: float) -> bool:
        """Handles a RouterGoAway message from a router: ignores it if peer_id is
        not in the held set; otherwise records the reason, shuns the router for
        retry_after seconds, drops it from the held set, and tops up from the
        catalog immediately."""
        try:
            canonical = canonical_peer_id(peer_id)
        except ValueError:
            return False
        if canonical not in self._held_router_ids:
            return False
        reason = go_away_reason_name(msg.reason)
        self.go_away_received[reason] = self.go_away_received.get(reason, 0) + 1
        self._shun_router(canonical, retry_after)
        self._held_router_ids.discard(canonical)
        self.routers[:] = [r for r in self.routers if r.peer_id != canonical]
        self._router_trigger.set()
        await self._detach_router(canonical)
        await self.top_up_routers()
        self._router_trigger.set()
        return True

    async def top_up_routers(self) -> list[str]:
        """Attaches additional routers from the catalog until this session
        holds _want_routers() routers or no more eligible candidates remain.
        One top-up at a time: the router upkeep and a go-away both call it,
        and two picking the same router at once would hold it twice, or shun
        it while holding it."""
        async with self._router_lock:
            return await self._top_up_routers()

    async def _top_up_routers(self) -> list[str]:
        failures: list[str] = []
        want = self._want_routers()
        if len(self._held_router_ids) >= want:
            return failures
        candidates = self._candidates_for_holding()
        tried: set[str] = set()
        while len(self._held_router_ids) < want:
            need = want - len(self._held_router_ids)
            exclude = self._held_router_ids | tried | set(self.banned.peers())
            picks = select_routers(
                candidates,
                need,
                selector=self.router_selector,
                prefer=self.router_prefer,
                attached=exclude,
                shunned=self.shunned_routers,
            )
            if not picks:
                break
            tried.update(c.peer_id for c in picks)
            admitted = await _admit_candidates(self.host, self.mesh, picks, failures)
            for router in admitted:
                self._held_router_ids.add(router.peer_id)
                idx = next((i for i, r in enumerate(self.routers) if r.peer_id == router.peer_id), None)
                if idx is not None:
                    self.routers[idx] = router
                else:
                    self.routers.append(router)
            for c in picks:
                if not any(r.peer_id == c.peer_id for r in admitted):
                    self._shun_router(c.peer_id, ROUTER_SHUN_DURATION)
            if not admitted and len(picks) < need:
                break
        return failures

    def attenuate(self, rule: pb.TaskAuthorizationRule) -> "MeshSession":
        """Returns a task-scoped MeshSession view sharing the underlying libp2p host
        whose outbound MCP and HTTP service calls carry a Biscuit attenuated offline
        in memory with rule."""
        next_biscuit = attenuate_biscuit(self._source_biscuit, rule, self.mesh.credential.control_plane_keys)
        return replace(self, _task_biscuit=next_biscuit, _sealed_task_biscuit=None)

    def seal(self) -> "MeshSession":
        """Returns a MeshSession view whose outbound Biscuit is sealed so downstream
        holders cannot append any further blocks."""
        sealed = seal_biscuit(self._source_biscuit, self.mesh.credential.control_plane_keys)
        return replace(self, _task_biscuit=sealed, _sealed_task_biscuit=sealed)

    @staticmethod
    def mesh_url(peer_id: str, target_service: str, path: str = "") -> str:
        """The URL an httpx client on `MeshTransport` uses for a service on a
        peer: http://mesh/mesh/<peer-id>/<type>/<name>/<path>, the shape of
        agentmesh-node's egress proxy and of an agent card rewritten for the mesh."""
        return mesh_url(canonical_peer_id(peer_id), target_service, path)

    async def connect(self, peer: Peer) -> ID:
        """Connects to a peer, see `Peer`, and returns its peer ID. A banned
        peer is refused. The peer's own addresses and the relayed path through
        every admitted router are dialed at once. A peer none of them reaches
        is looked up in the routers' DHT and tried through every router the
        control plane lists that this member has not joined through, again at
        once; a relay opens a circuit only for a source it authenticated, so
        each such router is admitted on the way. Which router each side joined
        through does not decide whether they can talk. A peer a rollout
        replaced is still in the routers' tables for a while; its dead
        address answers nothing, and costs the caller one dial timeout per
        step, not one per address or per router."""
        if isinstance(peer, multiaddr.Multiaddr) or (isinstance(peer, str) and peer.startswith("/")):
            return await self._connect_addr(multiaddr.Multiaddr(str(peer)))
        if isinstance(peer, str):
            target, advertised = parse_peer_id(peer), []
        else:
            target, advertised = parse_peer_id(peer.peer_id), peer.addrs
        self._refuse_banned(target)
        if target in self.host.get_connected_peers():
            return target
        failures: list[str] = []
        suffix = f"/p2p/{target}"
        direct: list[multiaddr.Multiaddr] = []
        for a in advertised:
            if "/p2p-circuit" in a:
                continue
            try:
                direct.extend(multiaddr.Multiaddr(str(m).removesuffix(suffix)) for m in await dial_addrs(multiaddr.Multiaddr(a)))
            except Exception as err:  # noqa: BLE001 - an address this host cannot parse or use; the others are tried
                failures.append(f"{a}: {err}")
        circuits = [multiaddr.Multiaddr(f"{r.addr}/p2p-circuit{suffix}") for r in self.routers]
        if await self._connect_through(target, direct, circuits, [], failures):
            return target
        tried = {str(a) for a in direct}
        routed, relays = await self._routed_addresses(target)
        routed = [a for a in routed if str(a) not in tried]
        for addr in self._unjoined_routers(target):
            if not any(str(r) == str(addr) for r in relays):
                relays.append(addr)
        if await self._connect_through(target, routed, [], relays, failures):
            return target
        raise ConnectionError(f"cannot reach {target}:\n  " + "\n  ".join(failures))

    async def _connect_through(
        self, target: ID, direct: list[multiaddr.Multiaddr], circuits: list[multiaddr.Multiaddr], relays: list[multiaddr.Multiaddr], failures: list[str]
    ) -> bool:
        """Dials target every way given at once: its direct addresses as one
        dial, each circuit, and each relay after admitting it. The first that
        reaches target ends the others, and each that failed adds its reason
        to failures."""
        reached = False
        suffix = f"/p2p/{target}"

        async def attempt(what: str, go: Callable[[], Awaitable[object]], nursery: trio.Nursery) -> None:
            nonlocal reached
            try:
                await go()
            except Exception as err:  # noqa: BLE001 - the other attempts go on
                failures.append(f"{what}: {err}")
                return
            reached = True
            nursery.cancel_scope.cancel()

        async def through_relay(addr: multiaddr.Multiaddr) -> None:
            admitted = await self._admit_router(addr)
            await self._connect_addr(multiaddr.Multiaddr(f"{admitted.addr}/p2p-circuit{suffix}"))

        async with trio.open_nursery() as nursery:
            if direct:
                nursery.start_soon(attempt, f"direct {[str(a) for a in direct]}", lambda: dial(self.host, PeerInfo(target, direct)), nursery)
            for ma in circuits:
                nursery.start_soon(attempt, str(ma), lambda ma=ma: self._connect_addr(ma), nursery)
            for addr in relays:
                nursery.start_soon(attempt, f"{addr}/p2p-circuit{suffix}", lambda addr=addr: through_relay(addr), nursery)
        return reached or target in self.host.get_connected_peers()

    def _unjoined_routers(self, target: ID) -> list[multiaddr.Multiaddr]:
        """The routers the control plane lists that this member has not joined
        through. The list is the one the credential carries, refreshed by
        every control plane pull, so a router that came up after join is
        among them."""
        out: list[multiaddr.Multiaddr] = []
        for text in self.mesh.credential.router_addresses:
            try:
                addr = multiaddr.Multiaddr(text)
                router = info_from_p2p_addr(addr).peer_id
            except Exception:  # noqa: BLE001 - not a router address
                continue
            if router == target or str(router) in self.banned or any(r.peer_id == str(router) for r in self.routers):
                continue
            out.append(addr)
        return out

    async def _routed_addresses(self, target: ID) -> tuple[list[multiaddr.Multiaddr], list[multiaddr.Multiaddr]]:
        """What the directory knows for a peer: its direct addresses this
        host can dial, without the peer suffix, and the relays it reserved on
        that are not admitted routers of this member; those the caller tried
        already."""
        direct: list[multiaddr.Multiaddr] = []
        relays: list[multiaddr.Multiaddr] = []
        suffix = f"/p2p/{target}"
        for ma in await find_peer(self.host, self._directory_routers(), target):
            text = str(ma)
            if "/p2p-circuit" not in text:
                try:
                    direct.extend(multiaddr.Multiaddr(str(m).removesuffix(suffix)) for m in await dial_addrs(ma))
                except Exception:  # noqa: BLE001 - an address this host cannot use
                    pass
                continue
            relay_addr = multiaddr.Multiaddr(text[: text.index("/p2p-circuit")])
            try:
                relay = info_from_p2p_addr(relay_addr).peer_id
            except Exception:  # noqa: BLE001 - a circuit address naming no relay is useless
                continue
            if str(relay) in self.banned or any(r.peer_id == str(relay) for r in self.routers) or any(str(r) == str(relay_addr) for r in relays):
                continue
            relays.append(relay_addr)
        return direct, relays

    def _directory_routers(self) -> list[ID]:
        """The routers this member holds and is connected to, which answer its
        directory requests. A request goes over the session the handshake
        opened, never over a dial of its own: a router admits a connection it
        has verified, and the router upkeep is what reconnects."""
        connected = set(self.host.get_connected_peers())
        return [ID.from_base58(r.peer_id) for r in self.routers if ID.from_base58(r.peer_id) in connected]

    async def _admit_router(self, addr: multiaddr.Multiaddr) -> AdmittedRouter:
        """Dials a router, runs the handshake and, its role verified, adds it
        to the admitted set."""
        info = await peer_info(addr)
        self._refuse_banned(info.peer_id)
        already_admitted = any(r.peer_id == str(info.peer_id) for r in self.routers)
        await dial(self.host, info)
        try:
            credential = await _authenticate_router(self.host, self.mesh, info.peer_id)
        except BaseException:
            if not already_admitted:
                await disconnect_peer_shielded(self.host, info.peer_id)
            raise
        router = AdmittedRouter(peer_id=str(info.peer_id), addr=addr, credential=credential)
        if not any(r.peer_id == router.peer_id for r in self.routers):
            self.routers.append(router)
        return router

    async def _reconnect_router(self, router: AdmittedRouter) -> None:
        """Dials and authenticates an admitted router again when its
        connection is gone: the router forgot this member with the connection
        and refuses it circuits until the next handshake. One redial of a
        router at a time, shared by all who need it: the connection is up
        before the handshake is done, and a router that does not answer costs
        them one dial timeout, not one each. A redial that was cancelled says
        nothing about the router, so the next in line starts its own."""
        while (redial := self._redials.get(router.peer_id)) is not None:
            await redial.done.wait()
            if redial.error is not None:
                raise ConnectionError(f"redial of router {router.peer_id} failed: {redial.error}") from redial.error
        if ID.from_base58(router.peer_id) in self.host.get_connected_peers():
            logger.debug("router %s is already connected, skipping redial", router.peer_id)
            return
        redial = self._redials[router.peer_id] = _Redial()
        try:
            updated = await _redial_router(self.host, self.mesh, router)
            idx = next((i for i, cur in enumerate(self.routers) if cur.peer_id == router.peer_id), None)
            if idx is not None:
                self.routers[idx] = updated
        except Exception as err:
            redial.error = err
            raise
        finally:
            del self._redials[router.peer_id]
            redial.done.set()

    async def _connect_addr(self, ma: multiaddr.Multiaddr) -> ID:
        """Dials one multiaddr, through a relay when it says `/p2p-circuit`."""
        if "/p2p-circuit" in str(ma):
            relay_addr, target = split_circuit_address(ma)
            self._refuse_banned(target)
            relay = info_from_p2p_addr(relay_addr)
            self._refuse_banned(relay.peer_id)
            router = next((r for r in self.routers if r.peer_id == str(relay.peer_id)), None)
            if router is not None:
                await self._reconnect_router(router)
            elif relay.peer_id not in self.host.get_connected_peers():
                await dial(self.host, await peer_info(relay_addr))
            if target not in self.host.get_connected_peers():
                await dial_through_relay(self.host, relay.peer_id, target)
            return target
        info = await peer_info(ma)
        self._refuse_banned(info.peer_id)
        await dial(self.host, info)
        return info.peer_id

    def _refuse_banned(self, peer_id: ID) -> None:
        if str(peer_id) in self.banned:
            raise PermissionError(f"peer {peer_id} is banned by the control plane")

    async def authenticate(self, peer: Peer) -> VerifiedBiscuit:
        """Connects to a peer and runs the mutual auth handshake, returning the
        peer's verified credential."""
        peer_id = await self.connect(peer)
        return await authenticate_with_peer(self.host, peer_id, self.mesh.auth_frame(), self.mesh.credential.control_plane_keys)

    async def discover(self, service: str, name: str | None = None, limit: int = 20) -> list[DiscoveredProvider]:
        """Asks the directory for peers offering a service: "mcp://calc", the
        same string call_tool and request take, or a type alone ("mcp") for
        every service of that type, or (type, name). A router this member
        holds answers."""
        service_type, service_name = parse_service_target(service) if "://" in service else (service, name)
        if service_type not in ("mcp", "inference", "a2a", "egress", "acp"):
            raise ValueError(f"service type must be mcp, inference, a2a, egress or acp, got {service_type!r}")
        return await find_providers(self.host, self._directory_routers(), service_key(service_type, service_name), limit)

    def open_mcp(
        self,
        peer: Peer,
        target_service: str,
        *,
        required_labels: Optional[Mapping[str, str]] = None,
    ):  # type: ignore[no-untyped-def]
        """Opens an MCP session with a provider for target_service
        ("mcp://<name>", or "" for the provider's own catalog tools):

            async with session.open_mcp(provider, "mcp://calc") as (mcp, verified): ...
        """

        @asynccontextmanager
        async def opened() -> AsyncIterator[tuple[ClientSession, VerifiedBiscuit]]:
            peer_id = await self.connect(peer)
            frame = encode_auth_frame(self.biscuit, target_service)
            async with open_mcp_session(
                self.host,
                peer_id,
                frame,
                self.mesh.credential.control_plane_keys,
                required_labels=required_labels,
                egress_require_labels=self.egress_require_labels,
                policy_rules=self.policy_rules,
            ) as opened_session:
                yield opened_session

        return opened()

    async def list_tools(self, peer: Peer, target_service: str, **options: Any) -> list[ToolInfo]:
        """Lists the tools a provider serves for a service."""
        async with self.open_mcp(peer, target_service, **options) as (mcp, _):
            tools: list[ToolInfo] = []
            cursors: set[str] = set()
            params = None
            while True:
                page = await mcp.list_tools(params=params)
                tools.extend(ToolInfo(name=tool.name, description=tool.description) for tool in page.tools)
                cursor = page.next_cursor
                if cursor is None:
                    return tools
                if cursor in cursors or len(cursors) >= MAX_CATALOG_CURSORS:
                    raise RuntimeError("provider returned an unbounded tool catalog")
                cursors.add(cursor)
                params = PaginatedRequestParams(cursor=cursor)

    async def call_tool(
        self, peer: Peer, target_service: str, tool: str, args: Optional[Mapping[str, Any]] = None, **options: Any
    ) -> ToolCallResult:
        """Calls one tool on a provider's service."""
        async with self.open_mcp(peer, target_service, **options) as (mcp, _):
            result = await mcp.call_tool(tool, dict(args or {}))
            if not hasattr(result, "content"):
                raise RuntimeError(f"tool {tool} answered with {type(result).__name__}, not a result")
            return tool_call_result(result)  # type: ignore[arg-type]

    @property
    def policy_rules(self) -> list[str]:
        """The mesh policy rules as the control plane rendered them
        (PolicyConfigGetResponse.datalog_rules); require_publish evaluates a
        provider's grant with them. Empty until the first control plane sync
        or sync_policy()."""
        return list(self._policy_rules)

    async def sync_policy(self) -> None:
        """Re-reads the mesh policy from the control plane."""
        rules = await trio.to_thread.run_sync(self.mesh.control_plane.policy_rules, self.mesh.identity, self.mesh.credential.biscuit)
        if rules != self._policy_rules:
            self._policy_rules[:] = rules
            self._egress_verdicts.clear()

    async def sync(self) -> "ControlPlaneSync":
        """Pulls keys, bans, router addresses and the mesh policy from the
        control plane now, then applies them: a newly banned peer is
        disconnected. Concurrent calls run one after the other. Errors of individual parts are in the result."""
        async with self._sync_lock:
            result = await trio.to_thread.run_sync(self.mesh.sync_control_plane)
            if result.keys_changed:
                self._egress_verdicts.clear()
            if result.refreshed:
                await self._readmit_routers()
            if result.banned_peer_ids is not None:
                newly_banned, _ = self.banned.reconcile(canonical_peer_ids(result.banned_peer_ids), result.fetched_at)
                for peer in newly_banned:
                    await self._evict(peer)
            if len(self._held_router_ids) < self._want_routers():
                await self.top_up_routers()
            self._router_trigger.set()
            # The policy is what grants a provider the service it serves (require_publish).
            try:
                await self.sync_policy()
            except Exception as err:  # noqa: BLE001 - the last good policy stays in force
                result.errors.append(f"policy: {err}")
            return result

    def trigger_sync(self) -> None:
        """Asks for a pull soon, after a random delay so a fleet told at once does not pull at once."""
        self._sync_trigger.set()

    async def refresh(self) -> None:
        """Trades the credential for a fresh one now and shows it to every
        router this member is connected to. A router admits a peer until the
        biscuit it was shown expires, whatever the connection does; a refreshed
        credential it never sees leaves it refusing relay circuits to this
        member once the old one lapses, with every connection still open."""
        # The control plane client is synchronous; keep the loop free.
        await trio.to_thread.run_sync(self.mesh.refresh)
        await self._readmit_routers()

    async def _readmit_routers(self) -> None:
        """Runs the handshake again on the open connection to each admitted
        router; the router records the expiry of the credential it is shown.
        A router without a connection is left to the router upkeep, which
        dials and authenticates it again."""
        connected = set(self.host.get_connected_peers())
        for r in list(self.routers):
            peer_id = ID.from_base58(r.peer_id)
            if peer_id not in connected:
                continue
            try:
                credential = await _authenticate_router(self.host, self.mesh, peer_id)
            except Exception as err:  # noqa: BLE001 - the router keeps the admission it has until the old credential lapses
                logger.warning("router %s did not accept the refreshed credential: %s", r.peer_id, err)
                continue
            idx = next((i for i, cur in enumerate(self.routers) if cur.peer_id == r.peer_id), None)
            if idx is not None:
                self.routers[idx] = replace(self.routers[idx], credential=credential)

    async def _refresh_loop(self, lead: float, retry: float) -> None:
        while True:
            await trio.sleep(refresh_delay(self.mesh.credential.expiration - time.time(), lead))
            try:
                await self.refresh()
            except Exception as err:  # noqa: BLE001 - a failed refresh is retried, the session stays up
                logger.warning("credential refresh failed, retrying in %.0fs: %s", retry, err)
                await trio.sleep(retry)

    async def _evict(self, banned_peer: str) -> None:
        """Drops a banned peer: its router admission, cached egress verdicts, and its connections."""
        was_held = banned_peer in self._held_router_ids
        self._held_router_ids.discard(banned_peer)
        self.routers[:] = [r for r in self.routers if r.peer_id != banned_peer]
        if was_held:
            self._router_trigger.set()
        prefix = f"{banned_peer}|"
        for key in [k for k in self._egress_verdicts if k.startswith(prefix)]:
            self._egress_verdicts.pop(key, None)
        try:
            peer_id = ID.from_base58(banned_peer)
        except Exception:  # noqa: BLE001 - not a valid peer ID
            return
        await disconnect_peer_shielded(self.host, peer_id)

    async def _sync_loop(self) -> None:
        """Pulls once shortly after join, then every interval and whenever
        triggered; each periodic wait is stretched by up to a tenth and each
        trigger delayed by up to the jitter, as agentmesh-node's loop does."""
        delay = min(FIRST_CONTROL_PLANE_SYNC, self.control_plane_sync_interval) if self.control_plane_sync_interval > 0 else None
        while True:
            triggered = False
            with trio.move_on_after(delay) if delay is not None else trio.CancelScope():
                await self._sync_trigger.wait()
                triggered = True
            self._sync_trigger.reset()
            if triggered and self.control_plane_sync_jitter > 0:
                await trio.sleep(random.uniform(0, self.control_plane_sync_jitter))  # noqa: S311 - jitter, not security
            try:
                result = await self.sync()
                if result.errors:
                    logger.warning("control plane sync: %s", "; ".join(result.errors))
            except Exception as err:  # noqa: BLE001
                logger.warning("control plane sync failed: %s", err)
            if self.control_plane_sync_interval > 0:
                delay = self.control_plane_sync_interval * random.uniform(1.0, 1.1)  # noqa: S311

    async def _keep_routers(self) -> None:
        """Checks the held routers every router_check_interval and whenever
        triggered. A held router whose connection dropped is redialed at
        once and then across router_redial_backoffs; if it does not come back
        or refuses auth, it is shunned and replaced from the catalog."""
        while True:
            with trio.move_on_after(self.router_check_interval):
                await self._router_trigger.wait()
            self._router_trigger.reset()

            held_snapshot = [r for r in self.routers if r.peer_id in self._held_router_ids]
            for r in held_snapshot:
                if r.peer_id not in self._held_router_ids or ID.from_base58(r.peer_id) in self.host.get_connected_peers():
                    continue

                # Connection dropped: try immediate reconnect first (covers a router
                # that already restarted or moved to a new address), then redial with
                # router_redial_backoffs before shunning and failing over.
                reconnected = False
                last_err: Optional[Exception] = None
                try:
                    await self._reconnect_router(r)
                    reconnected = True
                except Exception as err:  # noqa: BLE001
                    last_err = err

                if not reconnected:
                    for backoff in self.router_redial_backoffs:
                        await trio.sleep(backoff)
                        if r.peer_id not in self._held_router_ids:
                            reconnected = True
                            break
                        try:
                            await self._reconnect_router(r)
                            reconnected = True
                            break
                        except Exception as err:  # noqa: BLE001
                            last_err = err

                if not reconnected and r.peer_id in self._held_router_ids:
                    logger.warning("router %s unreachable after redial, shunning and failing over: %s", r.peer_id, last_err)
                    self._shun_router(r.peer_id, ROUTER_SHUN_DURATION)
                    await self._detach_router(r.peer_id)

            if len(self._held_router_ids) < self._want_routers():
                await self.top_up_routers()

    async def _events_loop(self, pubsub: Pubsub) -> None:
        """The control plane's gossip events, relayed by the routers. The topic
        validator drops anything not signed by a trusted control plane key, so
        a peer whose libp2p key signed the envelope still cannot get an
        unsigned event through."""

        def validate(_peer: ID, message) -> bool:  # type: ignore[no-untyped-def]
            return verify_mesh_event(bytes(message.data), self.mesh.credential.control_plane_keys) is not None

        pubsub.set_topic_validator(GOSSIP_EVENTS_TOPIC, validate, False)
        subscription = await pubsub.subscribe(GOSSIP_EVENTS_TOPIC)
        while True:
            message = await subscription.get()
            event = verify_mesh_event(bytes(message.data), self.mesh.credential.control_plane_keys)
            if event is None:
                continue
            if event.type == pb.MeshEvent.BANNED:
                # Not persisted: a restarted member picks the ban back up from /info.
                if self.banned.add(event.peer_id, event.event_time.ToMilliseconds()):
                    logger.info("peer %s banned by the control plane", event.peer_id)
                    await self._evict(event.peer_id)
            elif event.type == pb.MeshEvent.KEY_ROTATION:
                if len(event.new_public_key) == 32:
                    if self.mesh.add_trusted_key(bytes(event.new_public_key)):
                        self._egress_verdicts.clear()
                self.trigger_sync()
            elif event.type == pb.MeshEvent.POLICY_UPDATE:
                self.trigger_sync()

    async def request(
        self,
        peer: Peer,
        target_service: str,
        path: str,
        *,
        method: str = "GET",
        headers: Optional[HeadersLike] = None,
        body: bytes | str | None = None,
    ) -> HTTPResponse:
        """Calls an inference or A2A service on a provider over /libp2p-http,
        the way agentmesh-node's egress proxy does for /mesh/<peer>/<type>/<name>/<path>."""
        peer_id = await self._egress_peer(peer, target_service)
        return await http_request_over_stream(
            self.host, peer_id, self.biscuit, target_service, path, method=method, headers=headers, body=body
        )

    def _store_egress_verdict(self, key: str, expires_at: float) -> None:
        now_mono = time.monotonic()
        if len(self._egress_verdicts) >= MAX_EGRESS_VERDICTS:
            for k in [k for k, exp in self._egress_verdicts.items() if exp <= now_mono]:
                self._egress_verdicts.pop(k, None)
        self._egress_verdicts.pop(key, None)
        while len(self._egress_verdicts) >= MAX_EGRESS_VERDICTS:
            self._egress_verdicts.pop(next(iter(self._egress_verdicts)), None)
        self._egress_verdicts[key] = expires_at

    async def _egress_peer(self, peer: Peer, target_service: str) -> ID:
        """The peer an HTTP call goes out to, verified as an enrolled node
        holding the floor and granted the service before anything is sent
        (agentmesh-node's VerifyProvider)."""
        peer_id = await self.connect(peer)
        verdict = f"{peer_id}|{target_service}"
        now_mono = time.monotonic()
        cached_exp = self._egress_verdicts.get(verdict)
        if cached_exp is not None and cached_exp > now_mono:
            # Move to tail so capacity eviction drops least-recently-used entries first.
            del self._egress_verdicts[verdict]
            self._egress_verdicts[verdict] = cached_exp
            return peer_id
        self._egress_verdicts.pop(verdict, None)
        provider = await authenticate_with_peer(self.host, peer_id, self.mesh.auth_frame(), self.mesh.credential.control_plane_keys)
        # Only nodes host services; a router's or an admin's credential is a member, not a provider.
        require_role(provider, ROLE_NODE)
        require_publish(provider, target_service, self.policy_rules)
        require_egress_labels(provider, self.egress_require_labels)
        ttl = min(EGRESS_VERDICT_TTL, provider.expiration.timestamp() - time.time())
        if ttl > 0:
            self._store_egress_verdict(verdict, time.monotonic() + ttl)
        return peer_id


def _single_cause(group: BaseException) -> BaseException:
    """trio wraps a failure inside `host.run` in one ExceptionGroup per nursery.
    A join that failed for one reason should raise that reason."""
    while isinstance(group, BaseExceptionGroup) and len(group.exceptions) == 1:
        group = group.exceptions[0]
    return group


@asynccontextmanager
async def join_mesh(
    mesh: "AgentMesh",
    *,
    router_addresses: Optional[Sequence[str]] = None,
    routers: int = DEFAULT_ROUTERS,
    router_selector: Optional[Mapping[str, str]] = None,
    router_prefer: Optional[Mapping[str, str]] = None,
    router_redial_backoffs: Sequence[float] = ROUTER_REDIAL_BACKOFFS,
    refresh_lead: float = DEFAULT_REFRESH_LEAD,
    refresh_retry: float = DEFAULT_REFRESH_RETRY,
    router_check_interval: float = ROUTER_CHECK_INTERVAL,
    control_plane_sync_interval: float = DEFAULT_CONTROL_PLANE_SYNC,
    control_plane_sync_jitter: float = DEFAULT_CONTROL_PLANE_SYNC_JITTER,
    egress_require_labels: Optional[Mapping[str, str]] = None,
) -> AsyncIterator[MeshSession]:
    """Implements AgentMesh.join(); lives here to keep mesh.py free of libp2p.
    router_addresses names the routers to join through instead of the ones the
    credential lists; a peer behind another router is still reached, see
    MeshSession.connect. egress_require_labels is the floor every provider
    this member calls must attest, see MeshSession."""
    # The pull agentmesh-node makes before it starts: a member resuming from its
    # state directory after a key rotation would otherwise verify the routers,
    # which already hold credentials under the new key, against the keys it
    # persisted, and the sync that would have brought the new key runs only
    # once joined. Best effort; the stored credential serves when the control
    # plane cannot be reached.
    banned = BanSet()
    try:
        result = await trio.to_thread.run_sync(mesh.sync_control_plane)
        if result.banned_peer_ids is not None:
            banned.reconcile(canonical_peer_ids(result.banned_peer_ids), result.fetched_at)
        if result.errors:
            logger.warning("control plane sync before join: %s", "; ".join(result.errors))
    except Exception as err:  # noqa: BLE001 - joining goes on with what the credential holds
        logger.warning("control plane sync before join failed: %s", err)

    pinned_addrs = list(router_addresses) if router_addresses is not None else None
    raw_addrs = pinned_addrs if pinned_addrs is not None else list(mesh.credential.router_addresses)
    for a in raw_addrs:
        multiaddr.Multiaddr(a)
    if pinned_addrs is not None:
        catalog = candidates_from_router_infos([], pinned_addrs, getattr(mesh, "routers", ()))
    else:
        catalog = candidates_from_router_infos(getattr(mesh, "routers", ()), raw_addrs)
    if not catalog:
        raise RuntimeError(
            "credential lists no router addresses; the control plane had no active router at enrollment"
            if router_addresses is None
            else "router_addresses names no router"
        )
    target_count = max(1, routers)
    banned_peers = set(banned.peers())
    ordered = select_routers(catalog, len(catalog), selector=router_selector, prefer=router_prefer, attached=banned_peers)
    if not ordered:
        if banned_peers and select_routers(catalog, len(catalog), selector=router_selector, prefer=router_prefer):
            raise RuntimeError("no router admitted this member: every matching router in catalog is banned")
        raise RuntimeError("no router admitted this member: no router in catalog matched router_selector")

    host = create_mesh_host(mesh.identity)
    session_ref: list[MeshSession] = []
    def _dispatch_go_away(peer_id: str, msg: pb.RouterGoAway, retry_after: float) -> None:
        # Run failover on the session's own nursery rather than the inbound
        # stream handler task: in py-libp2p >=0.8.3 disconnecting the draining
        # router (or the router closing its socket) cancels that connection's
        # stream-handler nursery, which would abort top_up_routers() mid-flight.
        if not session_ref:
            return
        active = session_ref[0]
        if active._nursery is None:  # noqa: SLF001
            return

        async def _run() -> None:
            try:
                await active.handle_go_away(peer_id, msg, retry_after)
            except Exception as err:  # noqa: BLE001 - logged so failover errors never crash the session nursery
                logger.warning("go-away handling for router %s failed: %s", peer_id, err)

        try:
            active._nursery.start_soon(_run)  # noqa: SLF001
        except RuntimeError:
            pass

    host.set_stream_handler(
        GOAWAY_PROTOCOL,
        go_away_stream_handler(
            is_held_router=lambda peer_id: bool(session_ref and session_ref[0].is_held_router(peer_id)),
            on_go_away=_dispatch_go_away,
        ),
    )
    # Built before any connection: Pubsub learns of peers through a notifee it
    # registers here. StrictSign, as every Go component pins it. A member is
    # a leaf of the gossip: it speaks floodsub, so a router delivers every
    # event to it outright and it takes no part in the routers' gossipsub mesh.
    floodsub = FloodSub(protocols=[FLOODSUB])
    pubsub = Pubsub(host, floodsub, strict_signing=True)
    logging.getLogger("libp2p.host.basic_host").addFilter(_MESHSUB_NOISE)

    try:
        async with host.run(listen_addrs=[]), background_trio_service(pubsub):
            await pubsub.wait_until_ready()
            admitted = await _admit(host, mesh, ordered, target_count=target_count)
            async with trio.open_nursery() as nursery:
                session = MeshSession(
                    mesh=mesh,
                    host=host,
                    routers=admitted,
                    banned=banned,
                    egress_require_labels=egress_require_labels,
                    target_routers=target_count,
                    router_selector=router_selector,
                    router_prefer=router_prefer,
                    pinned_router_addresses=pinned_addrs,
                    router_redial_backoffs=tuple(router_redial_backoffs),
                    control_plane_sync_interval=control_plane_sync_interval,
                    control_plane_sync_jitter=control_plane_sync_jitter,
                    router_check_interval=router_check_interval,
                    _nursery=nursery,
                )
                session_ref.append(session)
                nursery.start_soon(session._refresh_loop, refresh_lead, refresh_retry)  # noqa: SLF001
                nursery.start_soon(session._events_loop, pubsub)  # noqa: SLF001
                nursery.start_soon(session._sync_loop)  # noqa: SLF001
                nursery.start_soon(session._keep_routers)  # noqa: SLF001
                try:
                    yield session
                finally:
                    session_ref.clear()
                    nursery.cancel_scope.cancel()
    except BaseExceptionGroup as group:
        cause = _single_cause(group)
        if cause is group:
            raise
        raise cause from None


async def _admit_candidates(
    host: IHost,
    mesh: "AgentMesh",
    candidates: Sequence[RouterCandidate],
    failures: list[str],
) -> list[AdmittedRouter]:
    """Dials and authenticates a batch of router candidates concurrently."""
    admitted: dict[int, AdmittedRouter] = {}

    async def admit_one(index: int, candidate: RouterCandidate) -> None:
        last_err: Optional[Exception] = None
        for addr in candidate.addresses:
            dialed_peer: Optional[ID] = None
            try:
                info = await peer_info(addr)
                await dial(host, info)
                dialed_peer = info.peer_id
                credential = await _authenticate_router(host, mesh, info.peer_id)
                admitted[index] = AdmittedRouter(peer_id=str(info.peer_id), addr=addr, credential=credential)
                return
            except Exception as err:  # noqa: BLE001
                last_err = err
                if dialed_peer is not None:
                    await disconnect_peer_shielded(host, dialed_peer)
            except BaseException:
                if dialed_peer is not None:
                    await disconnect_peer_shielded(host, dialed_peer)
                raise
        if last_err is not None:
            failures.append(f"{candidate.addresses[0] if candidate.addresses else candidate.peer_id}: {last_err}")

    async with trio.open_nursery() as nursery:
        for index, candidate in enumerate(candidates):
            nursery.start_soon(admit_one, index, candidate)

    return [admitted[i] for i in sorted(admitted)]


async def _admit(
    host: IHost,
    mesh: "AgentMesh",
    candidates_or_addrs: Sequence[Union[multiaddr.Multiaddr, RouterCandidate]],
    target_count: int = DEFAULT_ROUTERS,
) -> list[AdmittedRouter]:
    """Authenticates with up to target_count chosen routers, dialing each batch
    at once so an unreachable router costs one dial timeout rather than one per
    router behind it."""
    candidates: list[RouterCandidate] = []
    for item in candidates_or_addrs:
        if isinstance(item, RouterCandidate):
            candidates.append(item)
        else:
            try:
                pid = str(info_from_p2p_addr(item).peer_id)
            except Exception:  # noqa: BLE001
                pid = ""
            candidates.append(RouterCandidate(peer_id=pid, addresses=[item]))

    want = max(1, target_count)
    routers: list[AdmittedRouter] = []
    failures: list[str] = []
    cursor = 0
    while len(routers) < want and cursor < len(candidates):
        need = want - len(routers)
        batch = candidates[cursor : cursor + need]
        cursor += len(batch)
        admitted_batch = await _admit_candidates(host, mesh, batch, failures)
        routers.extend(admitted_batch)

    if not routers:
        raise RuntimeError("no router admitted this member:\n  " + "\n  ".join(failures))
    return routers


async def _authenticate_router(host: IHost, mesh: "AgentMesh", peer_id: ID) -> VerifiedBiscuit:
    credential = await authenticate_with_peer(host, peer_id, mesh.auth_frame(), mesh.credential.control_plane_keys)
    # Enforced under the key that verified the token; a relay that
    # is not a router must not become our way onto the mesh.
    require_role(credential, ROLE_ROUTER)
    return credential


async def _redial_router(host: IHost, mesh: "AgentMesh", router: AdmittedRouter) -> AdmittedRouter:
    """Dials and authenticates a held router again when its connection is
    gone. A router rescheduled keeps its key and comes back on
    another address; the list the control plane hands out, refreshed by
    every pull, names the current one, so the router is dialed at what that
    list says and keeps that as its address. The address admitted at join
    serves only when the list no longer names the router."""
    peer_id = ID.from_base58(router.peer_id)
    credential = router.credential
    addr = router.addr
    try:
        if peer_id not in host.get_connected_peers():
            addr, info = await _current_router_info(mesh, router)
            await dial(host, info)
            credential = await _authenticate_router(host, mesh, peer_id)
    except BaseException:
        # A connection that failed us is not kept: it may be half-open, or up
        # but unauthenticated. The retry then dials and authenticates again.
        await disconnect_peer_shielded(host, peer_id)
        raise
    return replace(router, addr=addr, credential=credential)


async def _current_router_info(mesh: "AgentMesh", router: AdmittedRouter) -> tuple[multiaddr.Multiaddr, PeerInfo]:
    """The router's addresses as the credential lists them now, resolved to
    what this host can dial, and the first of them this host can use as the
    address to keep; the admitted address when the list has none for the
    router."""
    listed: list[multiaddr.Multiaddr] = []
    for r in getattr(mesh, "routers", ()):
        try:
            r_peer_id = canonical_peer_id(r.peer_id)
        except ValueError:
            continue
        if r_peer_id == router.peer_id:
            for raw in r.addresses:
                try:
                    ma = multiaddr.Multiaddr(raw)
                    if f"/p2p/{router.peer_id}" not in str(ma):
                        ma = multiaddr.Multiaddr(f"{ma}/p2p/{router.peer_id}")
                    listed.append(ma)
                except Exception:  # noqa: BLE001
                    continue
    if not listed:
        for text in mesh.credential.router_addresses:
            try:
                ma = multiaddr.Multiaddr(text)
                if str(info_from_p2p_addr(ma).peer_id) == router.peer_id:
                    listed.append(ma)
            except Exception:  # noqa: BLE001 - not a router address
                continue
    kept: Optional[multiaddr.Multiaddr] = None
    dialable: list[multiaddr.Multiaddr] = []
    failures: list[str] = []
    for ma in listed or [router.addr]:
        try:
            dialable.extend(await dial_addrs(ma))
        except Exception as err:  # noqa: BLE001 - an address this host cannot use; the others are tried
            failures.append(f"{ma}: {err}")
            continue
        kept = kept or ma
    if kept is None:
        raise RuntimeError("no address to dial router at:\n  " + "\n  ".join(failures))
    return kept, PeerInfo(ID.from_base58(router.peer_id), dialable)

