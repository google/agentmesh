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

"""A mesh in one process: a fake control plane behind the transport hook, a
fake router (py-libp2p with the auth handshake) and a peer the member
dials. The real router and control plane are
exercised by tests/integration/sdk_join_test.go."""

import base64
import time
import urllib.parse

import biscuit_auth as ba
import h11
import httpx
import multiaddr
import pytest
import trio
import trio.testing
from libp2p import new_host
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.host.exceptions import StreamFailure
from libp2p.custom_types import TProtocol
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import info_from_p2p_addr
from libp2p.peer.peerstore import PeerStore
from libp2p.security.tls.transport import PROTOCOL_ID as TLS_PROTOCOL_ID
from libp2p.security.tls.transport import TLSTransport
from libp2p.stream_muxer.yamux.yamux import PROTOCOL_ID as YAMUX_PROTOCOL_ID
from libp2p.stream_muxer.yamux.yamux import Yamux
from libp2p.utils.varint import encode_varint_prefixed, read_varint_prefixed_bytes

from agent_mesh._proto import agentmesh_pb2 as pb
from agent_mesh._proto import circuit_pb2 as circuit
from agent_mesh.auth import (
    AUTH_PROTOCOL,
    GOAWAY_MAX_RETRY_AFTER,
    GOAWAY_PROTOCOL,
    ROUTER_SHUN_DURATION,
    clamp_go_away_retry_after,
)
from agent_mesh.biscuit import ROLE_ROUTER, BiscuitVerificationError, attenuate_biscuit, verify_peer_biscuit
from agent_mesh.conformance_join import _handle
from agent_mesh.controlplane import ROLE_NODE
from agent_mesh.discovery import DIRECTORY_PROTOCOL, DiscoveredProvider
from agent_mesh.httpx_transport import MeshTransport
from agent_mesh.identity import Identity
from agent_mesh.libp2p_http import HTTP_PROTOCOL
from agent_mesh.mcp_client import LabelsNotSatisfiedError
from agent_mesh.mesh import AgentMesh
from agent_mesh.relay import HOP_PROTOCOL
from agent_mesh.session import AdmittedRouter, MeshSession, candidates_from_router_infos, refresh_delay, select_routers
from google.protobuf.duration_pb2 import Duration
from google.protobuf.timestamp_pb2 import Timestamp

from .fake_peer import auth_stream_handler


def _ts_ms(ms: int) -> Timestamp:
    t = Timestamp()
    t.FromMilliseconds(int(ms))
    return t


def _ts_s(seconds: int) -> Timestamp:
    t = Timestamp()
    t.FromSeconds(int(seconds))
    return t

# The control plane's signing key, as an Identity so a test can sign /keys
# with it and as the biscuit private key that mints credentials.
CP_IDENTITY = Identity.generate()
CP = ba.PrivateKey.from_bytes(CP_IDENTITY.seed, ba.Algorithm.Ed25519)
CP_KEY = CP.public_key.to_bytes()


def mint(peer_id: str, role: str, expiration: str = "2035-01-01T00:00:00Z", labels: dict[str, str] | None = None, signer: ba.PrivateKey = CP) -> bytes:
    code = "node({p}); client_peer_id({p}); expiration(" + expiration + "); role({r});"
    if role == ROLE_NODE:
        # The node role of these meshes serves everything.
        code += " granted_publish_all_types(true);"
    params = {"p": peer_id, "r": role}
    for i, (k, v) in enumerate((labels or {}).items()):
        code += f" label({{k{i}}}, {{v{i}}});"
        params[f"k{i}"] = k
        params[f"v{i}"] = v
    return ba.BiscuitBuilder(code, params).build(signer).to_bytes()


def fake_control_plane(router_addresses, routers=None):
    """Approves every enrollment with a biscuit bound to the requesting peer.
    /info lists router_addresses and routers as they are at the time of the
    request, so a test that changes the list has the member pull the change."""

    def transport(method, url, headers, body):
        path = urllib.parse.urlsplit(url).path
        if (method, path) == ("POST", "/enroll"):
            req = pb.BootstrapEnrollRequest.FromString(body)
            return 200, pb.BootstrapEnrollResponse(
                status=pb.ENROLLMENT_STATUS_APPROVED,
                biscuit_token=mint(req.peer_id, ROLE_NODE),
                control_plane_public_key=CP_KEY,
                router_addresses=router_addresses,
                expire_time=_ts_s(int(time.time()) + 3600),
            ).SerializeToString()
        if (method, path) == ("GET", "/keys"):
            # Unsigned: the client keeps the enrollment key when /keys cannot be verified.
            return 200, pb.KeysResponse(public_keys=[CP_KEY], sign_time=_ts_ms(int(time.time() * 1000))).SerializeToString()
        if (method, path) == ("GET", "/info"):
            return 200, pb.ControlPlaneInfoResponse(
                router_addresses=list(router_addresses),
                routers=list(routers) if routers is not None else [],
            ).SerializeToString()
        return 404, f"no route for {method} {path}".encode()

    return transport


def libp2p_host(identity: Identity):
    kp = create_new_key_pair(identity.seed)
    return new_host(
        key_pair=kp,
        sec_opt={TLS_PROTOCOL_ID: TLSTransport(kp)},
        muxer_opt={TProtocol(YAMUX_PROTOCOL_ID): Yamux},
    )


async def start_router(nursery, role=ROLE_ROUTER, trusted=(CP_KEY,), events=None, identity=None, signer=CP, refuse=None, on_authenticated=None):
    """events, when given, records ("auth", peer) per handshake the router
    admits; refuse, given the count of handshakes so far and the handshake
    stream, says whether to reset this one instead of answering it."""
    identity = identity or Identity.generate()
    router = libp2p_host(identity)
    router_biscuit = mint(identity.peer_id, role, signer=signer)

    def handle_authenticated(peer, verified):
        if events is not None:
            events.append(("auth", peer))
        if on_authenticated is not None:
            on_authenticated(peer, verified)

    answer = auth_stream_handler(lambda: router_biscuit, lambda: list(trusted), on_authenticated=handle_authenticated)
    handshakes = 0

    async def auth(stream):
        nonlocal handshakes
        handshakes += 1
        if refuse is not None and refuse(handshakes, stream):
            await stream.reset()
            return
        await answer(stream)

    router.set_stream_handler(AUTH_PROTOCOL, auth)
    started = trio.Event()
    addr_box = []

    async def run():
        async with router.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
            addr = f"{router.get_addrs()[0]}"
            addr_box.append(addr)
            started.set()
            await trio.sleep_forever()

    nursery.start_soon(run)
    await started.wait()
    return router, addr_box[0]


async def read_http_request(stream) -> tuple[h11.Connection, h11.Request, bytes]:
    """Reads one /libp2p-http request off a stream, as a provider's node does."""
    conn = h11.Connection(h11.SERVER)
    request, body = None, b""
    while True:
        event = conn.next_event()
        if event is h11.NEED_DATA:
            conn.receive_data(await stream.read(64 * 1024))
        elif isinstance(event, h11.Request):
            request = event
        elif isinstance(event, h11.Data):
            body += event.data
        elif isinstance(event, h11.EndOfMessage):
            return conn, request, body
        else:
            raise AssertionError(f"request ended with {event!r}")


async def start_provider(nursery, biscuit_for, handshakes: list[str], biscuits: list[bytes] | None = None):
    """A provider answering /mesh/auth as a node does and every /libp2p-http
    request with 200, with whatever credential biscuit_for gives it; the
    handshakes it answers are recorded in handshakes, and the X-Mesh-Biscuit
    of each request in biscuits."""
    identity = Identity.generate()
    host = libp2p_host(identity)
    biscuit = biscuit_for(identity.peer_id)
    host.set_stream_handler(AUTH_PROTOCOL, auth_stream_handler(lambda: biscuit, lambda: [CP_KEY], on_authenticated=lambda peer, _v: handshakes.append(peer)))

    async def answer(stream) -> None:
        conn, request, _ = await read_http_request(stream)
        if biscuits is not None:
            biscuits.append(base64.b64decode(dict(request.headers)[b"x-mesh-biscuit"]))
        await stream.write(conn.send(h11.Response(status_code=200, headers=[("content-length", "2")])) + conn.send(h11.Data(data=b"{}")) + conn.send(h11.EndOfMessage()))
        await stream.close()

    host.set_stream_handler(HTTP_PROTOCOL, answer)
    started = trio.Event()
    addr_box = []

    async def run():
        async with host.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
            addr_box.append(f"{host.get_addrs()[0]}")
            started.set()
            await trio.sleep_forever()

    nursery.start_soon(run)
    await started.wait()
    return host, addr_box[0]


async def with_timeout(seconds, fn):
    with trio.fail_after(seconds):
        return await fn()


def test_join_authenticates_and_answers_no_handshake():
    async def main():
        async with trio.open_nursery() as nursery:
            router, router_addr = await start_router(nursery)
            assert "/p2p/12D3Koo" in router_addr

            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))
            async with mesh.join(refresh_lead=0) as session:
                assert [r.peer_id for r in session.routers] == [str(router.get_id())]
                assert ROLE_ROUTER in session.routers[0].credential.roles

                # A member is a client only: a peer on a connection the member
                # dialed cannot open the handshake toward it.
                peer_identity = Identity.generate()
                peer = libp2p_host(peer_identity)
                async with peer.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                    assert session.host.get_addrs() == []
                    await session.host.connect(info_from_p2p_addr(multiaddr.Multiaddr(f"{peer.get_addrs()[0]}")))
                    with pytest.raises(StreamFailure):
                        await peer.new_stream(session.host.get_id(), [AUTH_PROTOCOL])
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_a_member_publishes_nothing_in_the_directory_at_join_or_at_close():
    async def main():
        async with trio.open_nursery() as nursery:
            router, router_addr = await start_router(nursery)
            requests: list[str] = []

            async def directory(stream) -> None:
                req = pb.DirectoryRequest.FromString(await read_varint_prefixed_bytes(stream))
                requests.append(req.WhichOneof("request") or "")
                await stream.write(encode_varint_prefixed(pb.DirectoryResponse().SerializeToString()))
                await stream.close()

            router.set_stream_handler(DIRECTORY_PROTOCOL, directory)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))
            async with mesh.join(refresh_lead=0) as session:
                await session.top_up_routers()
                assert requests == []
                # The control: the handler sees what the member does send.
                assert await session.discover("mcp://calc") == []
            assert requests == ["find_providers"]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_a_resumed_member_adopts_a_rotated_key_before_admitting_routers(tmp_path):
    """The control plane rotated its signing key while this member was not
    running: the routers already hold credentials under the new key, and the
    state directory holds only the key the member enrolled under. join pulls
    /keys, signed by the retiring key too, before it authenticates a router."""
    rotated_identity = Identity.generate()
    rotated = ba.PrivateKey.from_bytes(rotated_identity.seed, ba.Algorithm.Ed25519)
    rotated_key = rotated_identity.public_key_raw

    def control_plane_after_rotation():
        def transport(method, url, headers, body):
            path = urllib.parse.urlsplit(url).path
            if (method, path) == ("GET", "/keys"):
                ts = _ts_ms(int(time.time() * 1000))
                payload = pb.KeysResponse(public_keys=[CP_KEY, rotated_key], sign_time=ts).SerializeToString(deterministic=True)
                return 200, pb.KeysResponse(
                    public_keys=[CP_KEY, rotated_key],
                    sign_time=ts,
                    signatures=[CP_IDENTITY.sign(payload), rotated_identity.sign(payload)],
                ).SerializeToString()
            if (method, path) == ("POST", "/refresh"):
                peer_id = pb.TokenRefreshRequest.FromString(body).peer_id
                return 200, pb.TokenRefreshResponse(
                    biscuit_token=mint(peer_id, ROLE_NODE, signer=rotated), expire_time=_ts_s(int(time.time()) + 7200)
                ).SerializeToString()
            return 404, f"no route for {method} {path}".encode()

        return transport

    async def main():
        async with trio.open_nursery() as nursery:
            router, router_addr = await start_router(nursery, trusted=(CP_KEY, rotated_key), signer=rotated)
            # Enrolled before the rotation: the credential on disk trusts one key.
            before = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", state_dir=tmp_path, transport=fake_control_plane([router_addr]))
            assert [bytes(k) for k in before.credential.control_plane_keys] == [CP_KEY]

            # Resumed after it, with the routers now under the new key.
            resumed = AgentMesh.enroll("http://127.0.0.1:1", state_dir=tmp_path, transport=control_plane_after_rotation())
            assert resumed.credential.biscuit == before.credential.biscuit
            async with resumed.join() as session:
                assert [r.peer_id for r in session.routers] == [str(router.get_id())]
            assert {bytes(k) for k in resumed.credential.control_plane_keys} == {CP_KEY, rotated_key}
            assert resumed.credential.biscuit != before.credential.biscuit
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_join_fails_closed_when_the_router_is_not_a_router():
    async def main():
        async with trio.open_nursery() as nursery:
            _, addr = await start_router(nursery, role=ROLE_NODE)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            with pytest.raises(RuntimeError, match="lacks expected role 'mesh:role:router'"):
                async with mesh.join():
                    pass
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_join_reports_a_router_that_refuses_the_handshake():
    async def main():
        async with trio.open_nursery() as nursery:
            # Trusts a different control plane, so our credential never verifies.
            _, addr = await start_router(nursery, trusted=(ba.PrivateKey.random().public_key.to_bytes(),))
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            with pytest.raises(RuntimeError, match="no router admitted this member"):
                async with mesh.join():
                    pass
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_join_admits_every_router():
    """A member attaches to up to `routers` (default 2) chosen routers."""

    async def main():
        async with trio.open_nursery() as nursery:
            events = []
            router_a, addr_a = await start_router(nursery, events=events)
            router_b, addr_b = await start_router(nursery, events=events)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr_a, addr_b]))
            async with mesh.join(refresh_lead=0) as session:
                assert sorted(r.peer_id for r in session.routers) == sorted([str(router_a.get_id()), str(router_b.get_id())])
                assert events.count(("auth", mesh.peer_id)) == 2
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_a_router_nobody_answers_costs_join_one_dial_timeout(monkeypatch):
    """The control plane may list a router this member cannot reach (a
    public address a network policy drops). Routers in the batch are dialed at
    once, so join ends at DIAL_TIMEOUT whatever the dark one's position, with
    the routers that answered admitted."""
    from agent_mesh import session as session_module
    from agent_mesh.host import DIAL_TIMEOUT

    dark = "/ip4/203.0.113.7/tcp/4501/p2p/12D3KooWGvdRCJLYATauVWfsieF2j3a2wXZoEQJUS2MsvRdDtgLM"
    router_a = "/ip4/10.0.0.1/tcp/4501/p2p/12D3KooWG1pA6goegCncqwbZLSr8pnjUZ6JMAAe6SmnHTgUNCk88"
    router_b = "/ip4/10.0.0.2/tcp/4501/p2p/12D3KooWBTdQ3QQZztZFaxQSTzJx5ZSbpgM8zfs43VYzBXAFkdZm"

    class Host:
        def get_peerstore(self):
            return PeerStore()

        def get_network(self):
            return None

        async def connect(self, info):
            if str(info.addrs[0]).startswith("/ip4/203.0.113.7/"):
                await trio.sleep_forever()

    async def authenticated(host, mesh, peer_id):
        return f"credential of {peer_id}"

    monkeypatch.setattr(session_module, "_authenticate_router", authenticated)

    async def main():
        started = trio.current_time()
        routers = await session_module._admit(Host(), None, [multiaddr.Multiaddr(a) for a in (dark, router_a, router_b)])
        assert trio.current_time() - started == pytest.approx(DIAL_TIMEOUT)
        assert [r.peer_id[-6:] for r in routers] == ["UNCk88", "AFkdZm"]

    trio.run(main, clock=trio.testing.MockClock(autojump_threshold=0))


def test_connect_dials_the_routers_at_once():
    """A relay whose destination a rollout replaced answers a CONNECT only
    after its own timeout. The routers are dialed at once, so a dead peer
    costs the caller one such wait, not one per router, and the first
    circuit that opens ends the other attempts."""
    router_ids = [
        "12D3KooWG1pA6goegCncqwbZLSr8pnjUZ6JMAAe6SmnHTgUNCk88",
        "12D3KooWGvdRCJLYATauVWfsieF2j3a2wXZoEQJUS2MsvRdDtgLM",
        "12D3KooWBTdQ3QQZztZFaxQSTzJx5ZSbpgM8zfs43VYzBXAFkdZm",
    ]
    target = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"
    routers = [AdmittedRouter(peer_id=p, addr=multiaddr.Multiaddr(f"/ip4/10.0.0.{i}/tcp/4501/p2p/{p}"), credential=None) for i, p in enumerate(router_ids, 1)]  # type: ignore[arg-type]

    class Host:
        def get_connected_peers(self):
            return []

    session = MeshSession(mesh=None, host=Host(), routers=routers)  # type: ignore[arg-type]
    dialed: list[str] = []
    ended: list[str] = []

    def relay_of(ma) -> str:
        return str(ma).split("/p2p/")[1].split("/")[0][-6:]

    async def nothing(_target):
        return [], []

    session._routed_addresses = nothing  # type: ignore[method-assign]
    session._unjoined_routers = lambda _target: []  # type: ignore[method-assign]

    async def main():
        # Every relay waits on a destination that is gone.
        async def all_wait(ma):
            dialed.append(relay_of(ma))
            try:
                await trio.sleep(10)
            finally:
                ended.append(relay_of(ma))
            raise RuntimeError("CONNECTION_FAILED")

        session._connect_addr = all_wait  # type: ignore[method-assign]
        started = trio.current_time()
        with pytest.raises(ConnectionError) as err:
            await session.connect(target)
        assert trio.current_time() - started == pytest.approx(10)
        assert sorted(dialed) == sorted(p[-6:] for p in router_ids)
        assert str(err.value).count("CONNECTION_FAILED") == 3

        # One relays for the peer; its circuit ends the others' waits.
        dialed.clear()
        ended.clear()

        async def one_opens(ma):
            dialed.append(relay_of(ma))
            if relay_of(ma) == router_ids[1][-6:]:
                await trio.sleep(1)
                return ID.from_base58(target)
            try:
                await trio.sleep(10)
            finally:
                ended.append(relay_of(ma))
            raise RuntimeError("CONNECTION_FAILED")

        session._connect_addr = one_opens  # type: ignore[method-assign]
        started = trio.current_time()
        assert await session.connect(target) == ID.from_base58(target)
        assert trio.current_time() - started == pytest.approx(1)
        assert sorted(ended) == sorted(p[-6:] for p in (router_ids[0], router_ids[2]))

    trio.run(main, clock=trio.testing.MockClock(autojump_threshold=0))


def test_a_replaced_peer_costs_connect_one_dial_timeout_per_step(monkeypatch):
    """A provider record can name a pod a rollout replaced: its address
    answers nothing, the admitted routers refuse the circuit at once, the DHT
    names the same address again, and the control plane lists routers this
    member has not joined through, one of them dark. The address and the
    routers are dialed at once, the DHT's copy of the address is not dialed
    again, and the routers not joined through are admitted at once: two
    dial timeouts in all, one per step."""
    from agent_mesh import session as session_module
    from agent_mesh.host import DIAL_TIMEOUT

    admitted_id = "12D3KooWG1pA6goegCncqwbZLSr8pnjUZ6JMAAe6SmnHTgUNCk88"
    unjoined = {
        "12D3KooWGvdRCJLYATauVWfsieF2j3a2wXZoEQJUS2MsvRdDtgLM": "/ip4/10.0.0.2/tcp/4501",
        "12D3KooWBTdQ3QQZztZFaxQSTzJx5ZSbpgM8zfs43VYzBXAFkdZm": "/ip4/203.0.113.7/tcp/4501",
    }
    target = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"
    dead = "/ip4/10.84.4.137/tcp/5002"

    class Host:
        def get_connected_peers(self):
            return []

    class Credential:
        router_addresses = [f"/ip4/10.0.0.1/tcp/4501/p2p/{admitted_id}"] + [f"{a}/p2p/{p}" for p, a in unjoined.items()]

    class Mesh:
        credential = Credential()

    session = MeshSession(
        mesh=Mesh(),  # type: ignore[arg-type]
        host=Host(),  # type: ignore[arg-type]
        routers=[AdmittedRouter(peer_id=admitted_id, addr=multiaddr.Multiaddr(f"/ip4/10.0.0.1/tcp/4501/p2p/{admitted_id}"), credential=None)],  # type: ignore[arg-type]
    )
    dials: list[list[str]] = []
    admissions: list[tuple[str, float]] = []
    circuits: list[str] = []

    async def dial_nobody_answers(host, info):
        dials.append([str(a) for a in info.addrs])
        await trio.sleep(DIAL_TIMEOUT)
        raise ConnectionError(f"no connection to {info.peer_id} within {DIAL_TIMEOUT:g}s")

    async def refused(ma):
        circuits.append(str(ma))
        raise RuntimeError("relay refused to connect: PERMISSION_DENIED")

    async def dht_names_the_same_address(_target):
        return [multiaddr.Multiaddr(dead)], []

    async def admit_nobody_answers(addr):
        admissions.append((str(addr), trio.current_time()))
        await trio.sleep(DIAL_TIMEOUT)
        raise ConnectionError(f"no connection to {addr} within {DIAL_TIMEOUT:g}s")

    monkeypatch.setattr(session_module, "dial", dial_nobody_answers)
    session._connect_addr = refused  # type: ignore[method-assign]
    session._routed_addresses = dht_names_the_same_address  # type: ignore[method-assign]
    session._admit_router = admit_nobody_answers  # type: ignore[method-assign]

    async def main():
        started = trio.current_time()
        provider = DiscoveredProvider(peer_id=target, addrs=[f"{dead}/p2p/{target}", f"/ip4/10.84.4.137/udp/5001/quic-v1/p2p/{target}"])
        with pytest.raises(ConnectionError) as err:
            await session.connect(provider)
        assert trio.current_time() - started == pytest.approx(2 * DIAL_TIMEOUT)
        # The dead address once, with the admitted router's circuit alongside.
        assert dials == [[dead]]
        assert circuits == [f"/ip4/10.0.0.1/tcp/4501/p2p/{admitted_id}/p2p-circuit/p2p/{target}"]
        # Both routers not joined through, admitted at the same instant.
        assert sorted(a for a, _ in admissions) == sorted(f"{a}/p2p/{p}" for p, a in unjoined.items())
        assert len({t for _, t in admissions}) == 1
        assert str(err.value).count("within 15s") == 3

    trio.run(main, clock=trio.testing.MockClock(autojump_threshold=0))


def test_connect_skips_an_advertised_address_it_cannot_parse(monkeypatch):
    """The addresses are the provider's word: one this libp2p cannot parse
    must not keep the caller from the others."""
    from agent_mesh import session as session_module

    target = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"
    good, bad = "/ip4/10.0.0.1/tcp/5002", "/ip4/10.0.0.1/tcp/443/no-such-protocol"
    dials: list[list[str]] = []

    class Host:
        def get_connected_peers(self):
            return []

    async def answers(_host, info):
        dials.append([str(a) for a in info.addrs])

    async def nothing(_target):
        return [], []

    monkeypatch.setattr(session_module, "dial", answers)
    session = MeshSession(mesh=None, host=Host(), routers=[])  # type: ignore[arg-type]
    session._routed_addresses = nothing  # type: ignore[method-assign]
    session._unjoined_routers = lambda _target: []  # type: ignore[method-assign]

    async def main():
        assert await session.connect(DiscoveredProvider(peer_id=target, addrs=[bad, f"{good}/p2p/{target}"])) == ID.from_base58(target)
        assert dials == [[good]]
        # With nothing else to try, the error names the address and why.
        with pytest.raises(ConnectionError, match="no-such-protocol"):
            await session.connect(DiscoveredProvider(peer_id=target, addrs=[bad]))

    trio.run(main)


def test_a_dropped_router_connection_is_redialed():
    """A router restart takes the connection. The member notices within the
    check interval, dials the router again and authenticates anew."""

    async def wait_for(predicate):
        while not predicate():
            await trio.sleep(0.1)

    async def main():
        async with trio.open_nursery() as nursery:
            events = []
            router, addr = await start_router(nursery, events=events)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            async with mesh.join(refresh_lead=0, router_check_interval=0.5) as session:
                member = session.host.get_id()
                assert events == [("auth", mesh.peer_id)]

                await router.disconnect(member)
                await wait_for(lambda: member not in router.get_connected_peers())
                await wait_for(lambda: len(events) >= 2)
                assert events == [("auth", mesh.peer_id), ("auth", mesh.peer_id)]
                assert member in router.get_connected_peers()
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


async def start_relaying_router(nursery, refuse=None):
    """A router that, as the real one's relay does, refuses a circuit to a
    source that has not passed the handshake on its current connection. The
    destination never has a reservation, so an admitted source is told
    NO_RESERVATION. Returns the router, its address, the events ("auth" and
    the status each CONNECT got) and a function that drops a member as a
    router restart does, and leaves it the circuits as its only way to a
    peer: the fake router keeps no directory."""
    events: list[str] = []
    admitted: set[str] = set()

    def on_authenticated(peer, _verified):
        admitted.add(peer)
        events.append("auth")

    router, addr = await start_router(nursery, refuse=refuse, on_authenticated=on_authenticated)

    async def hop(stream):
        await read_varint_prefixed_bytes(stream)
        status = circuit.NO_RESERVATION if str(stream.muxed_conn.peer_id) in admitted else circuit.PERMISSION_DENIED
        events.append(circuit.Status.Name(status))
        await stream.write(encode_varint_prefixed(circuit.HopMessage(type=circuit.HopMessage.STATUS, status=status).SerializeToString()))
        await stream.close()

    router.set_stream_handler(HOP_PROTOCOL, hop)

    async def nothing(_target):
        return [], []

    async def drop(session):
        session._routed_addresses = nothing
        member = session.host.get_id()
        await router.disconnect(member)
        while member in router.get_connected_peers() or router.get_id() in session.host.get_connected_peers():
            await trio.sleep(0.05)
        admitted.discard(str(member))
        events.clear()

    return router, addr, events, drop


@pytest.mark.parametrize("held", [True, False], ids=["held router", "router admitted by connect"])
def test_a_circuit_through_a_dropped_router_authenticates_first(held):
    """A router forgets a member once its connection closes and opens a
    circuit only for a source it authenticated. A connect that finds the
    connection gone runs the handshake again before it asks for a circuit;
    for a router connect admitted on the way nothing else ever would."""
    target = Identity.generate().peer_id

    async def main():
        async with trio.open_nursery() as nursery:
            _, home_addr = await start_router(nursery)
            router, addr, events, drop = await start_relaying_router(nursery)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr if held else home_addr]))
            async with mesh.join(router_check_interval=3600) as session:
                if not held:
                    await session._admit_router(multiaddr.Multiaddr(addr))  # noqa: SLF001
                assert session.is_held_router(str(router.get_id())) is held
                await drop(session)

                with pytest.raises(ConnectionError, match="NO_RESERVATION"):
                    await session.connect(target)
                assert events == ["auth", "NO_RESERVATION"]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_connects_at_once_through_a_dropped_router_share_its_handshake():
    """The connection is up before the handshake on it is done. A second
    connect in that window waits for the handshake rather than ask the
    router for a circuit it would refuse."""

    async def main():
        async with trio.open_nursery() as nursery:
            _, addr, events, drop = await start_relaying_router(nursery)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            async with mesh.join(router_check_interval=3600) as session:
                await drop(session)

                async def connect():
                    with pytest.raises(ConnectionError, match="NO_RESERVATION"):
                        await session.connect(Identity.generate().peer_id)

                async with trio.open_nursery() as calls:
                    for _ in range(3):
                        calls.start_soon(connect)
                assert events == ["auth"] + ["NO_RESERVATION"] * 3
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_connects_at_once_through_a_dead_router_cost_one_dial_timeout(monkeypatch):
    """The router is gone for good. Connects made at once wait for one redial
    of it together, not one after the other; a redial its caller gave up on
    is taken over by the next in line."""
    from agent_mesh import session as session_module
    from agent_mesh.host import DIAL_TIMEOUT

    router_id = "12D3KooWG1pA6goegCncqwbZLSr8pnjUZ6JMAAe6SmnHTgUNCk88"
    addr = multiaddr.Multiaddr(f"/ip4/10.0.0.1/tcp/4501/p2p/{router_id}")
    circuit_addr = multiaddr.Multiaddr(f"{addr}/p2p-circuit/p2p/12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB")
    redials: list[float] = []

    class Host:
        def get_connected_peers(self):
            return []

    async def nobody_answers(_host, _mesh, router):
        redials.append(trio.current_time())
        await trio.sleep(DIAL_TIMEOUT)
        raise ConnectionError(f"no connection to {router.peer_id}")

    monkeypatch.setattr(session_module, "_redial_router", nobody_answers)
    session = MeshSession(mesh=None, host=Host(), routers=[AdmittedRouter(peer_id=router_id, addr=addr, credential=None)])  # type: ignore[arg-type]
    failed: list[float] = []

    async def connect():
        with pytest.raises(ConnectionError, match="no connection to"):
            await session.connect(circuit_addr)
        failed.append(trio.current_time())

    async def main():
        started = trio.current_time()
        async with trio.open_nursery() as calls:
            for _ in range(3):
                calls.start_soon(connect)
        assert len(redials) == 1
        assert failed == [pytest.approx(started + DIAL_TIMEOUT)] * 3

        redials.clear()
        failed.clear()
        started = trio.current_time()

        async def give_up():
            with trio.move_on_after(1):
                await session.connect(circuit_addr)

        async with trio.open_nursery() as calls:
            calls.start_soon(give_up)
            await trio.testing.wait_all_tasks_blocked()
            calls.start_soon(connect)
        assert redials == [pytest.approx(started), pytest.approx(started + 1)]
        assert failed == [pytest.approx(started + 1 + DIAL_TIMEOUT)]

    trio.run(main, clock=trio.testing.MockClock(autojump_threshold=0))


def test_a_dropped_router_that_refuses_the_handshake_is_not_kept_connected():
    """A connection the handshake failed on is hung up. Left open it would
    read as a router in good standing, and no later connect would
    authenticate on it."""

    async def main():
        async with trio.open_nursery() as nursery:
            router, addr, events, drop = await start_relaying_router(nursery, refuse=lambda count, _stream: count == 2)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            async with mesh.join(router_check_interval=3600) as session:
                await drop(session)
                target = Identity.generate().peer_id
                with pytest.raises(ConnectionError):
                    await session.connect(target)
                assert events == []
                assert router.get_id() not in session.host.get_connected_peers()

                with pytest.raises(ConnectionError, match="NO_RESERVATION"):
                    await session.connect(target)
                assert events == ["auth", "NO_RESERVATION"]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_a_router_that_came_back_on_another_address_is_redialed_there(monkeypatch):
    """A router pod rescheduled keeps its key and gets a new IP; the name the
    control plane hands out resolves to it. The member's connection went with
    the old pod; the router upkeep dials the router by name again and must
    land on the new address, not on the one the peerstore remembers from the
    old pod."""
    from multiaddr.resolvers import DNSResolver

    class TXT:
        def __init__(self, strings):
            self.strings = strings

        def __iter__(self):
            for s in self.strings:
                yield type("TXT", (), {"strings": [s.encode()]})()

        def __len__(self):
            return len(self.strings)

    records: dict[str, list[str]] = {}

    class FakeDNS:
        async def resolve(self, name, rdtype):
            return TXT(records.get(str(name).rstrip("."), []))

    monkeypatch.setattr(DNSResolver, "__init__", lambda self: setattr(self, "_resolver", FakeDNS()))

    async def wait_for(predicate):
        while not predicate():
            await trio.sleep(0.1)

    async def main():
        async with trio.open_nursery() as nursery:
            identity = Identity.generate()
            before_events, after_events = [], []
            before, before_addr = await start_router(nursery, events=before_events, identity=identity)
            after, after_addr = await start_router(nursery, events=after_events, identity=identity)
            name = f"/dnsaddr/router.test/p2p/{identity.peer_id}"
            records["_dnsaddr.router.test"] = [f"dnsaddr={before_addr}"]

            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([name]))
            async with mesh.join(refresh_lead=0, refresh_retry=0.5, router_check_interval=0.5) as session:
                member = session.host.get_id()
                auth = ("auth", mesh.peer_id)
                assert before_events == [auth]

                # The pod goes: its connection with it, and the name now resolves to the new one.
                records["_dnsaddr.router.test"] = [f"dnsaddr={after_addr}"]
                await before.disconnect(member)
                await wait_for(lambda: member not in before.get_connected_peers())

                await wait_for(lambda: before_events.count(auth) + after_events.count(auth) >= 2)
                assert before_events == [auth], "dialed the old pod's address again"
                assert after_events == [auth]
                assert member in after.get_connected_peers()
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_a_router_the_control_plane_lists_elsewhere_is_redialed_there():
    """A mesh that hands out literal addresses (agentmesh-one, a kind cluster) has
    no name to re-resolve: a router that came back on another address is
    known only through the control plane's list, refreshed by every pull.
    The router upkeep dials the router at the address that list names
    now and keeps it as the router's address, so the circuits connect()
    opens through it go to the right place too."""

    async def wait_for(predicate):
        while not predicate():
            await trio.sleep(0.1)

    async def main():
        async with trio.open_nursery() as nursery:
            identity = Identity.generate()
            before_events, after_events = [], []
            before, before_addr = await start_router(nursery, events=before_events, identity=identity)
            after, after_addr = await start_router(nursery, events=after_events, identity=identity)
            listed = [before_addr]

            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane(listed))
            async with mesh.join(refresh_lead=0, refresh_retry=0.5, router_check_interval=0.5) as session:
                member = session.host.get_id()
                assert [str(r.addr) for r in session.routers] == [before_addr]

                # The control plane lists the router where it is now; the member pulls that.
                listed[:] = [after_addr]
                await session.sync()
                assert list(mesh.credential.router_addresses) == [after_addr]
                await before.disconnect(member)
                await wait_for(lambda: member not in before.get_connected_peers())

                auth = ("auth", mesh.peer_id)
                await wait_for(lambda: before_events.count(auth) + after_events.count(auth) >= 2)
                assert before_events == [auth], "dialed the address admitted at join again"
                assert after_events == [auth]
                assert [str(r.addr) for r in session.routers] == [after_addr]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_a_refused_redial_drops_the_connection_and_the_retry_authenticates_again():
    """A router that resets the handshake on the redial gets a fresh
    connection and handshake on the retry; the member does not keep a
    connection the router never admitted it on."""

    async def wait_for(predicate):
        while not predicate():
            await trio.sleep(0.1)

    async def main():
        async with trio.open_nursery() as nursery:
            events = []
            refused = []

            def refuse(n, stream):
                if n == 2:
                    refused.append(stream.swarm_conn)
                return n == 2

            router, addr = await start_router(nursery, events=events, refuse=refuse)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([addr]))
            async with mesh.join(refresh_lead=0, router_check_interval=0.5, router_redial_backoffs=(0.5,)) as session:
                member = session.host.get_id()
                await router.disconnect(member)
                await wait_for(lambda: member not in router.get_connected_peers())
                await wait_for(lambda: len(events) >= 2)
                assert events == [("auth", mesh.peer_id), ("auth", mesh.peer_id)]
                await wait_for(lambda: refused[0].is_closed)
                assert refused[0] not in router.get_network().get_connections(member)
                assert member in router.get_connected_peers()
                assert [r.peer_id for r in session.routers] == [str(router.get_id())]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_an_egress_floor_stated_at_join_is_held_on_the_http_path():
    """The floor is held on request() and on MeshTransport, and the provider
    is verified as an enrolled member with or without one."""

    async def main():
        async with trio.open_nursery() as nursery:
            _, router_addr = await start_router(nursery)
            handshakes: list[str] = []
            provider, provider_addr = await start_provider(nursery, lambda p: mint(p, ROLE_NODE, labels={"region": "eu"}), handshakes)
            # Enrolled nowhere: a credential no trusted key signed.
            forged = ba.PrivateKey.random()
            _, impostor_addr = await start_provider(
                nursery, lambda p: ba.BiscuitBuilder("node({p}); expiration(2035-01-01T00:00:00Z);", {"p": p}).build(forged).to_bytes(), handshakes
            )
            # Enrolled and attesting the floor, but not a node: a router hosts no service.
            _, not_a_node_addr = await start_provider(nursery, lambda p: mint(p, ROLE_ROUTER, labels={"region": "eu"}), handshakes)

            def join(**options):
                mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))
                return mesh.join(refresh_lead=0, **options)

            async with join(egress_require_labels={"region": "eu"}) as held, join(egress_require_labels={"region": "eu", "team": "platform"}) as missed, join() as plain:
                card = MeshSession.mesh_url(str(provider.get_id()), "a2a://agent", "/card")
                # Met: one handshake verifies the provider; the verdict is kept for the next calls.
                assert (await held.request(provider_addr, "a2a://agent", "/card")).status == 200
                assert (await held.request(provider_addr, "a2a://agent", "/card")).status == 200
                async with httpx.AsyncClient(transport=MeshTransport(held)) as client:
                    assert (await client.get(card)).status_code == 200
                assert handshakes == [held.peer_id]

                # Missed: every path refuses, and a refusal is not kept: each call asks again.
                with pytest.raises(LabelsNotSatisfiedError):
                    await missed.request(provider_addr, "a2a://agent", "/card")
                async with httpx.AsyncClient(transport=MeshTransport(missed)) as client:
                    with pytest.raises(LabelsNotSatisfiedError):
                        await client.get(card)
                assert handshakes == [held.peer_id, missed.peer_id, missed.peer_id]

                # No floor: no gate, but the provider is verified all the same.
                assert (await plain.request(provider_addr, "a2a://agent", "/card")).status == 200
                with pytest.raises(BiscuitVerificationError):
                    await plain.request(impostor_addr, "a2a://agent", "/card")
                # A banned provider is refused before any handshake.
                plain.banned.add(str(provider.get_id()), int(time.time() * 1000))
                with pytest.raises(PermissionError, match="banned"):
                    await plain.request(provider_addr, "a2a://agent", "/card")
                # Only nodes host services, as agentmesh-node's checkPeerLabels requires.
                with pytest.raises(BiscuitVerificationError, match="lacks expected role 'mesh:role:node'"):
                    await held.request(not_a_node_addr, "a2a://agent", "/card")
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_session_attenuate_and_seal_narrows_outbound_requests():
    """session.attenuate() and session.seal() narrow outbound requests across
    hops and prevent further attenuation of sealed tokens."""

    async def main():
        async with trio.open_nursery() as nursery:
            _, router_addr = await start_router(nursery)
            biscuits: list[bytes] = []
            _, provider_addr = await start_provider(nursery, lambda p: mint(p, ROLE_NODE), [], biscuits)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))

            cred_att = mesh.credential.attenuate(
                pb.TaskAuthorizationRule(
                    name="tasks/cred-hop",
                    rules=[
                        pb.TaskRule(
                            allowed_services=["a2a://agent"],
                            operation=pb.TaskOperation(allowed_methods=["GET"], allowed_paths=["/v1/*"]),
                        )
                    ],
                )
            )
            cred_sealed = cred_att.seal()
            with pytest.raises(BiscuitVerificationError):
                cred_sealed.attenuate(pb.TaskAuthorizationRule(name="tasks/after-seal", rules=[pb.TaskRule(allowed_services=["a2a://agent"])]))

            async with mesh.join(refresh_lead=0) as session:
                hop1 = session.attenuate(
                    pb.TaskAuthorizationRule(
                        name="tasks/hop-1",
                        rules=[
                            pb.TaskRule(
                                allowed_services=["a2a://agent"],
                                operation=pb.TaskOperation(allowed_methods=["GET", "POST"], allowed_paths=["/v1/*"]),
                            )
                        ],
                    )
                )
                hop2 = hop1.attenuate(
                    pb.TaskAuthorizationRule(
                        name="tasks/hop-2",
                        rules=[
                            pb.TaskRule(
                                allowed_services=["a2a://agent"],
                                operation=pb.TaskOperation(allowed_methods=["GET"], allowed_paths=["/v1/allowed"]),
                            )
                        ],
                    )
                ).seal()

                assert (await hop2.request(provider_addr, "a2a://agent", "/v1/allowed")).status == 200
                carried = verify_peer_biscuit(biscuits[-1], mesh.peer_id, [CP_KEY])
                assert [r.name for r in carried.task_rules] == ["tasks/hop-1", "tasks/hop-2"]

                with pytest.raises(BiscuitVerificationError):
                    hop2.attenuate(pb.TaskAuthorizationRule(name="tasks/hop-3", rules=[pb.TaskRule(allowed_services=["a2a://agent"])]))

                # Parent session remains unattenuated, and sends a sealed copy on the wire.
                assert (await session.request(provider_addr, "a2a://agent", "/v2/anything")).status == 200
                assert biscuits[-1] != mesh.credential.biscuit
                carried_parent = verify_peer_biscuit(biscuits[-1], mesh.peer_id, [CP_KEY])
                assert carried_parent.task_rules == []
                with pytest.raises(BiscuitVerificationError):
                    attenuate_biscuit(
                        biscuits[-1],
                        pb.TaskAuthorizationRule(name="tasks/forged", rules=[pb.TaskRule(allowed_services=["*"])]),
                        [CP_KEY],
                    )
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_the_runner_http_command_attenuates_and_seals_in_order():
    """The conformance runner's http command sends from the session attenuated
    with each task rule, in order, and sealed when told; without them it sends
    the session's own credential."""

    async def main():
        async with trio.open_nursery() as nursery:
            _, router_addr = await start_router(nursery)
            biscuits: list[bytes] = []
            _, provider_addr = await start_provider(nursery, lambda p: mint(p, ROLE_NODE), [], biscuits)
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))
            after_seal = pb.TaskAuthorizationRule(name="tasks/after-seal", rules=[pb.TaskRule(allowed_services=["a2a://agent"])])
            async with mesh.join(refresh_lead=0) as session:
                command = {"cmd": "http", "addr": provider_addr, "service": "a2a://agent", "path": "/v1/allowed"}

                answer = await _handle(session, command)
                assert answer["status"] == 200, answer
                assert biscuits[-1] != mesh.credential.biscuit
                carried_default = verify_peer_biscuit(biscuits[-1], mesh.peer_id, [CP_KEY])
                assert carried_default.task_rules == []
                with pytest.raises(BiscuitVerificationError):
                    attenuate_biscuit(biscuits[-1], after_seal, [CP_KEY])

                rules = [
                    {"name": "tasks/hop-1", "rules": [{"allowed_services": ["a2a://agent"], "operation": {"allowed_methods": ["GET"], "allowed_paths": ["/v1/*"]}}]},
                    {"name": "tasks/hop-2", "rules": [{"allowed_services": ["a2a://agent"], "operation": {"allowed_paths": ["/v1/allowed"]}}]},
                ]
                answer = await _handle(session, {**command, "task_rules": rules})
                assert answer["status"] == 200, answer
                carried = verify_peer_biscuit(biscuits[-1], mesh.peer_id, [CP_KEY])
                assert [r.name for r in carried.task_rules] == ["tasks/hop-1", "tasks/hop-2"]
                assert carried.task_rules[1].rules[0].operation.allowed_paths == ["/v1/allowed"]
                # Outbound wire Biscuit is always sealed even when seal=True was not explicitly passed,
                # matching Go and JS SDKs, while local attenuated session views remain attenuable.
                with pytest.raises(BiscuitVerificationError):
                    attenuate_biscuit(biscuits[-1], after_seal, [CP_KEY])
                local_att = session.attenuate(after_seal)
                assert local_att.attenuate(after_seal).biscuit != local_att.biscuit

                answer = await _handle(session, {**command, "task_rules": rules, "seal": True})
                assert answer["status"] == 200, answer
                with pytest.raises(BiscuitVerificationError):
                    attenuate_biscuit(biscuits[-1], after_seal, [CP_KEY])

                answer = await _handle(session, {**command, "task_rules": [{"name": "tasks/typo", "rulez": []}]})
                assert answer["ok"] is False and "rulez" in answer["error"], answer
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_select_routers_filters_orders_and_clamps_retry_after():
    infos = [
        pb.RouterInfo(
            peer_id="12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
            addresses=["/ip4/127.0.0.1/tcp/5001/p2p/12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"],
            labels={"region": "us-west", "zone": "b"},
            connections=80,
            connection_limit=100,
        ),
        pb.RouterInfo(
            peer_id="12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC",
            addresses=["/ip4/127.0.0.1/tcp/5002/p2p/12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC"],
            labels={"region": "us-west", "zone": "a"},
            connections=90,
            connection_limit=100,
        ),
        pb.RouterInfo(
            peer_id="12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
            addresses=["/ip4/127.0.0.1/tcp/5003/p2p/12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD"],
            labels={"region": "us-west", "zone": "b"},
            connections=10,
            connection_limit=100,
        ),
        pb.RouterInfo(
            peer_id="12D3KooWD4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSE",
            addresses=["/ip4/127.0.0.1/tcp/5004/p2p/12D3KooWD4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSE"],
            labels={"region": "eu-west", "zone": "a"},
            connections=1,
            connection_limit=100,
        ),
    ]
    catalog = candidates_from_router_infos(infos, [])
    assert len(catalog) == 4

    picked = select_routers(
        catalog,
        10,
        selector={"region": "us-west"},
        prefer={"zone": "a"},
        rand=lambda: 0.0,
    )
    assert [c.peer_id for c in picked] == [
        "12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC",
        "12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
        "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
    ]

    without_preferred = select_routers(
        catalog,
        10,
        selector={"region": "us-west"},
        prefer={"zone": "a"},
        shunned={"12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC": time.time() + 60},
        rand=lambda: 0.0,
    )
    assert [c.peer_id for c in without_preferred] == [
        "12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
        "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
    ]

    fallback = candidates_from_router_infos([], ["/ip4/127.0.0.1/tcp/5001/p2p/12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"])
    assert len(fallback) == 1
    assert fallback[0].peer_id == "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"

    # Non-canonical CIDv1 peer_id in RouterInfo is canonicalized at the boundary.
    cidv1 = "bafzaajaiaejcaa5ba677htqqxyoxbxiy45f4bglh4tldbg5fbvpr3xegmqjfkmny"
    cid_candidates = candidates_from_router_infos(
        [pb.RouterInfo(peer_id=cidv1, addresses=["/ip4/127.0.0.1/tcp/5001"])],
        [],
    )
    assert len(cid_candidates) == 1
    assert cid_candidates[0].peer_id == "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"

    assert clamp_go_away_retry_after(pb.RouterGoAway()) == ROUTER_SHUN_DURATION
    assert clamp_go_away_retry_after(pb.RouterGoAway(retry_after=Duration(seconds=0))) == ROUTER_SHUN_DURATION
    assert clamp_go_away_retry_after(pb.RouterGoAway(retry_after=Duration(seconds=-5))) == ROUTER_SHUN_DURATION
    assert clamp_go_away_retry_after(pb.RouterGoAway(retry_after=Duration(seconds=600))) == 600.0
    assert clamp_go_away_retry_after(pb.RouterGoAway(retry_after=Duration(seconds=7200))) == GOAWAY_MAX_RETRY_AFTER


def test_join_holds_two_routers_handles_go_away_and_redials_before_failover():
    async def wait_for(predicate):
        while not predicate():
            await trio.sleep(0.05)

    async def main():
        async with trio.open_nursery() as nursery:
            events1, events2, events3 = [], [], []
            r1, addr1 = await start_router(nursery, events=events1)
            r2, addr2 = await start_router(nursery, events=events2)
            r3, addr3 = await start_router(nursery, events=events3)
            pid1, pid2, pid3 = str(r1.get_id()), str(r2.get_id()), str(r3.get_id())

            router_infos = [
                pb.RouterInfo(peer_id=pid3, addresses=[addr3], labels={"region": "us", "tier": "backup"}, connections=90, connection_limit=100),
                pb.RouterInfo(peer_id=pid1, addresses=[addr1], labels={"region": "us", "tier": "primary"}, connections=50, connection_limit=100),
                pb.RouterInfo(peer_id=pid2, addresses=[addr2], labels={"region": "us", "tier": "backup"}, connections=10, connection_limit=100),
            ]
            all_addrs = [addr3, addr1, addr2]
            mesh = AgentMesh.enroll(
                "http://127.0.0.1:1",
                bootstrap_token="sbt",
                transport=fake_control_plane(all_addrs, routers=router_infos),
            )
            async with mesh.join(
                refresh_lead=0,
                routers=2,
                router_selector={"region": "us"},
                router_prefer={"tier": "primary"},
                router_check_interval=0.2,
                router_redial_backoffs=(0.05, 0.1),
            ) as session:
                # Only r1 and r2 were authenticated at join; r3 is untouched in the catalog.
                assert sorted(r.peer_id for r in session.routers) == sorted([pid1, pid2])
                assert events3 == []

                # A go-away from a peer we do not hold (r3) is ignored.
                assert await session.handle_go_away(pid3, pb.RouterGoAway(reason=pb.RouterGoAway.DRAINING), 600.0) is False
                assert session.go_away_received == {}

                # r1 opens a /mesh/goaway/1.0.0 stream over its existing connection to the member.
                stream = await r1.new_stream(session.host.get_id(), [GOAWAY_PROTOCOL])
                msg = pb.RouterGoAway(reason=pb.RouterGoAway.DRAINING, retry_after=Duration(seconds=600))
                await stream.write(encode_varint_prefixed(msg.SerializeToString()))
                await stream.close()

                await wait_for(lambda: sorted(r.peer_id for r in session.routers) == sorted([pid2, pid3]))
                assert session.go_away_received == {"DRAINING": 1}
                assert pid1 in session.shunned_routers
                assert events3 == [("auth", mesh.peer_id)]

                # Now make r3 refuse future auth handshakes and drop the connection so redial fails and shuns r3.
                r3.set_stream_handler(
                    AUTH_PROTOCOL,
                    auth_stream_handler(lambda: b"", lambda: [ba.PrivateKey.random().public_key.to_bytes()]),
                )
                await r3.disconnect(session.host.get_id())
                await wait_for(lambda: pid3 in session.shunned_routers)
                assert [r.peer_id for r in session.routers] == [pid2]
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 60, main)


def test_go_away_replaces_draining_router_immediately_even_when_connection_closes():
    """A GoAway failover must finish on the session nursery even when the
    draining router disconnects immediately (which cancels that connection's
    stream-handler nursery in py-libp2p >=0.8.3) and without waiting for the
    periodic router_check_interval poll."""

    async def main():
        async with trio.open_nursery() as nursery:
            r1, addr1 = await start_router(nursery)
            r2, addr2 = await start_router(nursery)
            r3, addr3 = await start_router(nursery)
            pid1, pid2, pid3 = str(r1.get_id()), str(r2.get_id()), str(r3.get_id())

            router_infos = [
                pb.RouterInfo(peer_id=pid3, addresses=[addr3], labels={"tier": "backup"}, connections=90, connection_limit=100),
                pb.RouterInfo(peer_id=pid1, addresses=[addr1], labels={"tier": "primary"}, connections=10, connection_limit=100),
                pb.RouterInfo(peer_id=pid2, addresses=[addr2], labels={"tier": "backup"}, connections=10, connection_limit=100),
            ]
            mesh = AgentMesh.enroll(
                "http://127.0.0.1:1",
                bootstrap_token="sbt",
                transport=fake_control_plane([addr3, addr1, addr2], routers=router_infos),
            )
            async with mesh.join(
                refresh_lead=0,
                routers=2,
                router_prefer={"tier": "primary"},
                router_check_interval=30.0,
            ) as session:
                assert sorted(r.peer_id for r in session.routers) == sorted([pid1, pid2])

                stream = await r1.new_stream(session.host.get_id(), [GOAWAY_PROTOCOL])
                msg = pb.RouterGoAway(reason=pb.RouterGoAway.DRAINING, retry_after=Duration(seconds=600))
                await stream.write(encode_varint_prefixed(msg.SerializeToString()))
                await stream.close()
                await r1.disconnect(session.host.get_id())

                with trio.fail_after(5):
                    while sorted(r.peer_id for r in session.routers) != sorted([pid2, pid3]):
                        await trio.sleep(0.05)
                assert session.go_away_received == {"DRAINING": 1}
                assert pid1 in session.shunned_routers
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_wire_auth_and_mcp_handshakes_send_sealed_biscuits():
    """Standing Member Biscuits sent on /mesh/auth/1.0.0 and /mesh/mcp/1.0.0
    are cryptographically sealed so remote peers cannot append tar_block offline."""
    from libp2p.utils.varint import read_varint_prefixed_bytes
    from agent_mesh.auth import MCP_PROTOCOL

    async def main():
        async with trio.open_nursery() as nursery:
            router_seen: list[bytes] = []
            _, router_addr = await start_router(nursery, on_authenticated=lambda _p, v: router_seen.append(v.token))

            provider_auth_seen: list[bytes] = []
            provider_mcp_seen: list[bytes] = []
            provider_id = Identity.generate()
            provider = libp2p_host(provider_id)
            provider_biscuit = mint(provider_id.peer_id, ROLE_NODE)
            provider.set_stream_handler(
                AUTH_PROTOCOL,
                auth_stream_handler(lambda: provider_biscuit, lambda: [CP_KEY], on_authenticated=lambda _p, v: provider_auth_seen.append(v.token)),
            )

            async def handle_mcp(stream) -> None:
                frame = pb.AuthFrame.FromString(await read_varint_prefixed_bytes(stream))
                provider_mcp_seen.append(frame.biscuit)
                await stream.write(encode_varint_prefixed(pb.AuthResponse(success=False, error="stop-here").SerializeToString()))
                await stream.close()

            provider.set_stream_handler(MCP_PROTOCOL, handle_mcp)
            started = trio.Event()
            addr_box = []

            async def run_provider():
                async with provider.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                    addr_box.append(str(provider.get_addrs()[0]))
                    started.set()
                    await trio.sleep_forever()

            nursery.start_soon(run_provider)
            await started.wait()

            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([router_addr]))
            forged = pb.TaskAuthorizationRule(name="tasks/forged", rules=[pb.TaskRule(allowed_services=["*"])])
            async with mesh.join(refresh_lead=0, control_plane_sync_interval=0) as session:
                await session.authenticate(addr_box[0])
                with pytest.raises(Exception, match="stop-here"):
                    async with session.open_mcp(addr_box[0], "mcp://calc"):
                        pass

                assert len(router_seen) >= 1
                assert len(provider_auth_seen) == 1
                assert len(provider_mcp_seen) == 1
                for wire_token in (router_seen[-1], provider_auth_seen[0], provider_mcp_seen[0]):
                    assert wire_token != mesh.credential.biscuit
                    assert verify_peer_biscuit(wire_token, mesh.peer_id, [CP_KEY]).peer_id == mesh.peer_id
                    with pytest.raises(BiscuitVerificationError):
                        attenuate_biscuit(wire_token, forged, [CP_KEY])
                # Local standing credential remains attenuable.
                assert session.attenuate(forged).biscuit != mesh.credential.biscuit
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


def test_attenuated_and_sealed_views_share_live_policy_rules_and_triggers():
    """Derived session views created via attenuate()/seal() observe live
    sync_policy() updates and share resettable sync/router triggers."""
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from agent_mesh.session import MeshSession

    async def main():
        policy_box = [['granted_publish_exact("mcp", "calc") <- role("mesh:role:node")']]

        def transport(method, url, headers, body):
            path = urllib.parse.urlsplit(url).path
            if (method, path) == ("POST", "/enroll"):
                req = pb.BootstrapEnrollRequest.FromString(body)
                return 200, pb.BootstrapEnrollResponse(
                    status=pb.ENROLLMENT_STATUS_APPROVED,
                    biscuit_token=mint(req.peer_id, ROLE_NODE),
                    control_plane_public_key=CP_KEY,
                    router_addresses=["/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWP8iKhDf3iCMo2H3butNVfdTUtYwYWYQ75jTGnynXPFMp"],
                    expire_time=_ts_s(int(time.time()) + 3600),
                ).SerializeToString()
            if (method, path) == ("GET", "/policies"):
                return 200, pb.PolicyConfigGetResponse(datalog_rules=policy_box[0]).SerializeToString()
            return 404, b""

        mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=transport)
        session = MeshSession(mesh=mesh, host=SimpleNamespace(get_id=lambda: mesh.peer_id), routers=[])

        rule = pb.TaskAuthorizationRule(name="tasks/view", rules=[pb.TaskRule(allowed_services=["mcp://calc"])])
        derived = session.attenuate(rule)
        sealed = session.seal()
        assert derived.policy_rules == []
        assert sealed.policy_rules == []

        await session.sync_policy()
        assert derived.policy_rules == policy_box[0]
        assert sealed.policy_rules == policy_box[0]

        # Revocation / policy update reaches already-created derived views immediately.
        policy_box[0] = []
        await session.sync_policy()
        assert derived.policy_rules == []
        assert sealed.policy_rules == []

        # Triggers stay shared across reset() cycles.
        session._sync_trigger.reset()  # noqa: SLF001
        woke = False

        async def waiter():
            nonlocal woke
            await session._sync_trigger.wait()  # noqa: SLF001
            woke = True

        async with trio.open_nursery() as nursery:
            nursery.start_soon(waiter)
            await trio.lowlevel.checkpoint()
            derived.trigger_sync()
        assert woke is True

    trio.run(with_timeout, 10, main)


def test_egress_verdict_cache_caps_ttl_bounds_size_and_invalidates(monkeypatch):
    """_egress_peer caps cached TTL by provider.expiration, bounds total
    entries to MAX_EGRESS_VERDICTS, and clears on policy/key changes and eviction."""
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace
    from agent_mesh import session as session_mod
    from agent_mesh.biscuit import VerifiedBiscuit
    from agent_mesh.session import MAX_EGRESS_VERDICTS, MeshSession

    async def main():
        policy_box = [['granted_publish_all_types(true) <- role("mesh:role:node")']]

        def transport(method, url, headers, body):
            path = urllib.parse.urlsplit(url).path
            if (method, path) == ("POST", "/enroll"):
                req = pb.BootstrapEnrollRequest.FromString(body)
                return 200, pb.BootstrapEnrollResponse(
                    status=pb.ENROLLMENT_STATUS_APPROVED,
                    biscuit_token=mint(req.peer_id, ROLE_NODE),
                    control_plane_public_key=CP_KEY,
                    router_addresses=["/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWP8iKhDf3iCMo2H3butNVfdTUtYwYWYQ75jTGnynXPFMp"],
                    expire_time=_ts_s(int(time.time()) + 3600),
                ).SerializeToString()
            if (method, path) == ("GET", "/policies"):
                return 200, pb.PolicyConfigGetResponse(datalog_rules=policy_box[0]).SerializeToString()
            return 404, b""

        mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=transport)
        provider_id = Identity.generate().peer_id
        provider_pid = ID.from_base58(provider_id)
        provider_token = mint(provider_id, ROLE_NODE)

        disconnected: list[ID] = []

        class FakeHost:
            def get_id(self):
                return ID.from_base58(mesh.peer_id)

            def get_connected_peers(self):
                return [provider_pid]

            async def disconnect(self, pid):
                disconnected.append(pid)

        session = MeshSession(mesh=mesh, host=FakeHost(), routers=[])  # type: ignore[arg-type]
        await session.sync_policy()

        auth_calls = [0]
        provider_ttl = [0.15]

        async def fake_auth(host, peer_id, frame, trusted_keys):
            auth_calls[0] += 1
            return VerifiedBiscuit(
                peer_id=str(peer_id),
                expiration=datetime.now(timezone.utc) + timedelta(seconds=provider_ttl[0]),
                verifying_key=CP_KEY,
                roles=[ROLE_NODE],
                token=provider_token,
            )

        monkeypatch.setattr(session_mod, "authenticate_with_peer", fake_auth)

        # Short-lived provider credential expires from the verdict cache at provider.expiration.
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 1
        await trio.sleep(0.2)
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 2

        # Policy update invalidates cached verdicts.
        provider_ttl[0] = 60.0
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 2  # still cached from previous 0.15s? no, re-fetched above with 0.15s
        await trio.sleep(0.2)
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 3
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 3
        policy_box[0] = ['granted_publish_exact("a2a", "agent") <- role("mesh:role:node")']
        await session.sync_policy()
        await session._egress_peer(provider_id, "a2a://agent")  # noqa: SLF001
        assert auth_calls[0] == 4

        # Eviction purges that peer's verdicts.
        await session._evict(provider_id)  # noqa: SLF001
        assert f"{provider_id}|a2a://agent" not in session._egress_verdicts  # noqa: SLF001

        # Cache size stays bounded at MAX_EGRESS_VERDICTS.
        for i in range(MAX_EGRESS_VERDICTS + 25):
            session._store_egress_verdict(f"peer-{i}|a2a://svc", time.monotonic() + 300.0)  # noqa: SLF001
        assert len(session._egress_verdicts) == MAX_EGRESS_VERDICTS  # noqa: SLF001
        assert "peer-0|a2a://svc" not in session._egress_verdicts  # noqa: SLF001
        assert f"peer-{MAX_EGRESS_VERDICTS + 24}|a2a://svc" in session._egress_verdicts  # noqa: SLF001

    trio.run(with_timeout, 10, main)


def test_readmit_routers_handles_concurrent_router_mutation(monkeypatch):
    """_readmit_routers snapshots self.routers and looks up by peer_id after
    await so concurrent detachment/eviction cannot raise IndexError or
    overwrite another router's credential."""
    from datetime import datetime, timezone
    from agent_mesh import session as session_mod
    from agent_mesh.biscuit import VerifiedBiscuit
    from agent_mesh.session import AdmittedRouter, MeshSession

    async def main():
        id0 = Identity.generate().peer_id
        id1 = Identity.generate().peer_id
        pid0, pid1 = ID.from_base58(id0), ID.from_base58(id1)
        old0 = VerifiedBiscuit(peer_id=id0, expiration=datetime(2030, 1, 1, tzinfo=timezone.utc), verifying_key=CP_KEY)
        old1 = VerifiedBiscuit(peer_id=id1, expiration=datetime(2030, 1, 1, tzinfo=timezone.utc), verifying_key=CP_KEY)
        new0 = VerifiedBiscuit(peer_id=id0, expiration=datetime(2035, 1, 1, tzinfo=timezone.utc), verifying_key=CP_KEY)
        new1 = VerifiedBiscuit(peer_id=id1, expiration=datetime(2036, 1, 1, tzinfo=timezone.utc), verifying_key=CP_KEY)

        class FakeHost:
            def get_id(self):
                return pid0

            def get_connected_peers(self):
                return [pid0, pid1]

        r0 = AdmittedRouter(peer_id=id0, addr=multiaddr.Multiaddr(f"/ip4/127.0.0.1/tcp/4001/p2p/{id0}"), credential=old0)
        r1 = AdmittedRouter(peer_id=id1, addr=multiaddr.Multiaddr(f"/ip4/127.0.0.1/tcp/4002/p2p/{id1}"), credential=old1)
        session = MeshSession(mesh=None, host=FakeHost(), routers=[r0, r1])  # type: ignore[arg-type]

        async def fake_auth_router(host, mesh, peer_id):
            await trio.lowlevel.checkpoint()
            if str(peer_id) == id0:
                # Simulate concurrent removal of r0 shifting r1 to index 0.
                session.routers[:] = [r for r in session.routers if r.peer_id != id0]
                return new0
            return new1

        monkeypatch.setattr(session_mod, "_authenticate_router", fake_auth_router)
        await session._readmit_routers()  # noqa: SLF001

        assert len(session.routers) == 1
        assert session.routers[0].peer_id == id1
        assert session.routers[0].credential == new1

    trio.run(with_timeout, 10, main)


def test_failed_router_auth_disconnects_unauthenticated_peer():
    """Both _admit_candidates and _admit_router hang up on a peer that fails
    router authentication instead of retaining an open libp2p connection."""
    from agent_mesh.host import create_mesh_host
    from agent_mesh.session import MeshSession, RouterCandidate, _admit_candidates

    async def main():
        async with trio.open_nursery() as nursery:
            fake_router, fake_addr = await start_router(nursery, role=ROLE_NODE)  # wrong role: not ROLE_ROUTER
            mesh = AgentMesh.enroll("http://127.0.0.1:1", bootstrap_token="sbt", transport=fake_control_plane([fake_addr]))
            host = create_mesh_host(mesh.identity)
            async with host.run(listen_addrs=[]):
                candidate = RouterCandidate(peer_id=str(fake_router.get_id()), addresses=[multiaddr.Multiaddr(fake_addr)])
                failures: list[str] = []
                admitted = await _admit_candidates(host, mesh, [candidate], failures)
                assert admitted == []
                assert failures
                assert fake_router.get_id() not in host.get_connected_peers()

                session = MeshSession(mesh=mesh, host=host, routers=[])
                with pytest.raises(BiscuitVerificationError):
                    await session._admit_router(multiaddr.Multiaddr(fake_addr))  # noqa: SLF001
                assert fake_router.get_id() not in host.get_connected_peers()
            nursery.cancel_scope.cancel()

    trio.run(with_timeout, 30, main)


HOUR = 60 * 60.0


@pytest.mark.parametrize(
    ("remaining", "lead", "want"),
    [
        pytest.param(24 * HOUR, HOUR, 23 * HOUR, id="24h credential, 1h lead: refresh 1h before expiry"),
        pytest.param(2 * HOUR, HOUR, HOUR, id="2h credential, 1h lead: the lead is exactly half"),
        pytest.param(HOUR / 2, HOUR, HOUR / 4, id="30min credential, 1h lead: half of what is left"),
        pytest.param(5 * 60.0, HOUR, 150.0, id="5min credential, 1h lead: half of what is left"),
        pytest.param(HOUR, 0.0, HOUR, id="lead 0: refresh as the credential expires"),
        pytest.param(1.0, HOUR, 2.0, id="almost expired: the 2s floor"),
        pytest.param(-HOUR, HOUR, 2.0, id="already expired: the 2s floor"),
    ],
)
def test_refresh_delay(remaining, lead, want):
    got = refresh_delay(remaining, lead)
    assert got == want, f"refresh_delay({remaining}, {lead}) = {got}, want {want}"


@pytest.mark.parametrize("ttl", [10 * 60.0, 30 * 60.0, HOUR])
def test_refresh_delay_never_floors_a_fresh_short_lived_credential(ttl):
    """A biscuit capped at the end of an OIDC session, or minted with a short
    --biscuit-ttl, lives less than the default 1h lead from the moment it is
    issued; refreshing it after the 2s floor repeats with every new credential."""
    got = refresh_delay(ttl, HOUR)
    assert got == ttl / 2, f"a {ttl / 60:.0f}min credential is refreshed after {got}s, want {ttl / 2}s"
