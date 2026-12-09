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

"""The /libp2p-http client in one process: this SDK's client, the streaming
client and an httpx client on MeshTransport, against a py-libp2p host that
answers as a provider's node. The real agentmesh-node as a provider is
exercised by tests/integration."""

import base64
import json
from dataclasses import dataclass

import biscuit_auth as ba
import h11
import httpx
import multiaddr
import pytest
import trio
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import info_from_p2p_addr

from agent_mesh.controlplane import ROLE_NODE
from agent_mesh.httpx_transport import MeshTransport, split_mesh_url
from agent_mesh.identity import Identity
from agent_mesh.libp2p_http import (
    AGENT_CARD_PATH,
    HTTP_PROTOCOL,
    http_request_over_stream,
    mesh_http_target,
    mesh_interface_url,
    open_http_request,
    rewrite_agent_card,
)
from agent_mesh.session import MeshSession

from .test_session import CP, CP_KEY, libp2p_host, read_http_request


def mint(peer_id: str, role: str) -> bytes:
    return ba.BiscuitBuilder(
        "node({p}); client_peer_id({p}); expiration(2035-01-01T00:00:00Z); role({r});", {"p": peer_id, "r": role}
    ).build(CP.private_key).to_bytes()


STOCK_CARD = {
    "name": "echo-agent",
    "version": "1.0.0",
    "capabilities": {"streaming": True, "pushNotifications": False},
    "supportedInterfaces": [
        {"url": "http://127.0.0.1:7777/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
        {"url": "127.0.0.1:50051", "protocolBinding": "GRPC", "protocolVersion": "1.0"},
    ],
    "signatures": [{"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "c3RhbGU"}],
    "skills": [],
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
}

CARD_TARGET = f"/a2a/agent/{AGENT_CARD_PATH}"


async def start_provider(nursery, seen: list[dict]):
    """A provider's node serving a2a://agent: it records each request in seen,
    answers /stream with three SSE events as message/stream would, serves the
    agent card, and echoes anything else."""
    host = libp2p_host(Identity.generate())

    async def answer(stream) -> None:
        conn, request, body = await read_http_request(stream)
        headers = {k.decode(): v.decode() for k, v in request.headers}
        target = request.target.decode()
        biscuits = [v.decode() for k, v in request.headers if k == b"x-mesh-biscuit"]
        seen.append({"method": request.method.decode(), "target": target, "headers": headers, "biscuits": biscuits, "body": body.decode()})

        async def send(status: int, response_headers: list[tuple[str, str]], *chunks: bytes) -> None:
            await stream.write(conn.send(h11.Response(status_code=status, headers=response_headers)))
            for chunk in chunks:
                await stream.write(conn.send(h11.Data(data=chunk)))
            await stream.write(conn.send(h11.EndOfMessage()))

        if target == CARD_TARGET and headers.get("x-card") == "missing":
            await send(404, [("content-type", "text/plain"), ("content-length", "7")], b"no card")
        elif target == "/a2a/agent/stream":
            await send(200, [("content-type", "text/event-stream")], *(f"data: {json.dumps({'event': i})}\n\n".encode() for i in range(3)))
        else:
            if target == CARD_TARGET:
                grpc_only = headers.get("x-card") == "grpc-only"
                interfaces = [i for i in STOCK_CARD["supportedInterfaces"] if not grpc_only or i["protocolBinding"] == "GRPC"]
                payload = json.dumps({**STOCK_CARD, "supportedInterfaces": interfaces}).encode()
            else:
                payload = json.dumps({"path": target, "echo": body.decode()}).encode()
            await send(200, [("content-type", "application/json"), ("x-backend", "fake"), ("content-length", str(len(payload)))], payload)
        await stream.close()

    host.set_stream_handler(HTTP_PROTOCOL, answer)
    started = trio.Event()
    addr_box = []

    async def run():
        async with host.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
            addr_box.append(multiaddr.Multiaddr(f"{host.get_addrs()[0]}"))
            started.set()
            await trio.sleep_forever()

    nursery.start_soon(run)
    await started.wait()
    return host, addr_box[0]


@dataclass
class _Credential:
    biscuit: bytes


@dataclass
class _Mesh:
    credential: _Credential


class FakeSession:
    """What MeshTransport needs of a session: the host, the credential and
    _egress_peer(); the peer is already connected and verified here."""

    def __init__(self, host, biscuit: bytes) -> None:
        self.host = host
        self.mesh = _Mesh(_Credential(biscuit))

    async def _egress_peer(self, peer, target_service) -> ID:
        return ID.from_base58(str(peer))


def test_a_request_reaches_the_provider_with_this_members_biscuit():
    seen: list[dict] = []

    async def main():
        async with trio.open_nursery() as nursery:
            provider, addr = await start_provider(nursery, seen)
            caller_identity = Identity.generate()
            caller = libp2p_host(caller_identity)
            caller_biscuit = mint(caller_identity.peer_id, ROLE_NODE)
            sent_biscuit = base64.b64encode(caller_biscuit).decode()
            async with caller.run(listen_addrs=[]):
                await caller.connect(info_from_p2p_addr(addr))
                pid = provider.get_id()

                # The request carries this member's biscuit, never one the caller put in the headers, and names the peer as Host.
                res = await http_request_over_stream(caller, pid, caller_biscuit, "a2a://agent", "/card?x=1", headers={"x-mesh-biscuit": "spoof"})
                assert res.status == 200
                assert res.headers.get("x-backend") == "fake"
                assert res.json() == {"path": "/a2a/agent/card?x=1", "echo": ""}
                assert seen[-1]["biscuits"] == [sent_biscuit]
                assert seen[-1]["headers"]["host"] == str(pid)
                post = await http_request_over_stream(
                    caller, pid, caller_biscuit, "a2a://agent", "/", method="POST", headers={"content-type": "application/json"}, body='{"jsonrpc": "2.0"}'
                )
                assert post.status == 200 and post.json()["echo"] == '{"jsonrpc": "2.0"}'

                # A streamed body arrives event by event.
                streamed = await open_http_request(caller, pid, caller_biscuit, "GET", mesh_http_target("a2a://agent", "/stream"))
                assert streamed.status == 200 and streamed.headers["content-type"] == "text/event-stream"
                events = []
                async for chunk in streamed.iter_body():
                    events.extend(line for line in chunk.decode().split("\n") if line.startswith("data:"))
                await streamed.aclose()
                assert events == ['data: {"event": 0}', 'data: {"event": 1}', 'data: {"event": 2}']

                # An httpx client on the mesh transport, as the A2A SDK's client is.
                from agent_mesh._proto import agentmesh_pb2 as pb
                from agent_mesh.biscuit import BiscuitVerificationError, attenuate_biscuit, verify_peer_biscuit

                session = FakeSession(caller, caller_biscuit)
                url = MeshSession.mesh_url(str(pid), "a2a://agent")
                assert url == f"http://mesh/mesh/{pid}/a2a/agent"
                async with httpx.AsyncClient(transport=MeshTransport(session)) as client:  # type: ignore[arg-type]
                    answer = await client.post(url, json={"method": "message/send"}, headers={"x-mesh-biscuit": "spoof"})
                    assert answer.status_code == 200 and answer.json()["echo"] == '{"method":"message/send"}'
                    assert len(seen[-1]["biscuits"]) == 1
                    wire_biscuit = base64.b64decode(seen[-1]["biscuits"][0])
                    assert wire_biscuit != caller_biscuit
                    assert verify_peer_biscuit(wire_biscuit, caller_identity.peer_id, [CP_KEY]).peer_id == caller_identity.peer_id
                    with pytest.raises(BiscuitVerificationError):
                        attenuate_biscuit(
                            wire_biscuit,
                            pb.TaskAuthorizationRule(name="tasks/forged", rules=[pb.TaskRule(allowed_services=["*"])]),
                            [CP_KEY],
                        )
                    async with client.stream("GET", url + "/stream") as answer:
                        lines = [line async for line in answer.aiter_lines() if line.startswith("data:")]
                    assert lines == ['data: {"event": 0}', 'data: {"event": 1}', 'data: {"event": 2}']
                    with pytest.raises(httpx.UnsupportedProtocol):
                        await client.get("http://mesh/not/the/mesh")
            nursery.cancel_scope.cancel()

    async def with_timeout():
        with trio.fail_after(30):
            await main()

    trio.run(with_timeout)


def test_the_card_of_an_agent_behind_a_node_comes_back_rewritten_for_the_mesh():
    seen: list[dict] = []

    async def main():
        async with trio.open_nursery() as nursery:
            provider, addr = await start_provider(nursery, seen)
            caller_identity = Identity.generate()
            caller = libp2p_host(caller_identity)
            caller_biscuit = mint(caller_identity.peer_id, ROLE_NODE)
            async with caller.run(listen_addrs=[]):
                await caller.connect(info_from_p2p_addr(addr))
                pid = provider.get_id()
                base = MeshSession.mesh_url(str(pid), "a2a://agent")
                async with httpx.AsyncClient(transport=MeshTransport(FakeSession(caller, caller_biscuit))) as client:  # type: ignore[arg-type]
                    answer = await client.get(f"{base}/{AGENT_CARD_PATH}")
                    assert answer.status_code == 200 and answer.headers["content-type"] == "application/json"
                    card = answer.json()
                    assert card["supportedInterfaces"] == [{"url": base, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]
                    assert card["capabilities"] == {"streaming": True, "pushNotifications": False}
                    assert "signatures" not in card and card["name"] == "echo-agent" and card["skills"] == []
                    assert seen[-1]["target"] == CARD_TARGET
                    # The bare service root serves the card too, the way a2a-go resolves a pathful base URL,
                    # and the fetch is the SDK's own: at the well-known path, without the client's accept-encoding.
                    assert (await client.get(base, headers={"accept-encoding": "x-test-only"})).json() == card
                    assert seen[-1]["target"] == CARD_TARGET and seen[-1]["headers"].get("accept-encoding") != "x-test-only"
                    missing = await client.get(f"{base}/{AGENT_CARD_PATH}", headers={"x-card": "missing"})
                    assert missing.status_code == 404 and missing.text == "no card"
                    refused = await client.get(f"{base}/{AGENT_CARD_PATH}", headers={"x-card": "grpc-only"})
                    assert refused.status_code == 502 and "no supported interface the mesh can carry" in refused.text
                    assert (await client.get(f"{base}/card")).json() == {"path": "/a2a/agent/card", "echo": ""}
                raw = await http_request_over_stream(caller, pid, caller_biscuit, "a2a://agent", f"/{AGENT_CARD_PATH}")
                assert raw.status == 200 and raw.json() == card
            nursery.cancel_scope.cancel()

    async def with_timeout():
        with trio.fail_after(30):
            await main()

    trio.run(with_timeout)


def test_rewrite_agent_card_keeps_only_what_the_mesh_carries():
    with pytest.raises(ValueError, match="not a JSON object"):
        rewrite_agent_card([], "http://mesh/x")
    with pytest.raises(ValueError, match="no supported interface"):
        rewrite_agent_card({"supportedInterfaces": []}, "http://mesh/x")
    assert rewrite_agent_card({"supportedInterfaces": [{"url": "http://localhost:7777/", "protocolBinding": "http+json"}]}, "http://mesh/x") == {
        "supportedInterfaces": [{"url": "http://mesh/x", "protocolBinding": "http+json"}],
    }


def test_rewrite_agent_card_declares_no_extended_card():
    # Issue #675: agentmesh-node redacts the extended card, but this transport would relay it
    # with the agent's own interface URLs, so the rewritten card declares none.
    iface = {"url": "http://localhost:7777/", "protocolBinding": "JSONRPC"}
    assert rewrite_agent_card({"capabilities": {"streaming": True, "extendedAgentCard": True}, "supportedInterfaces": [iface]}, "http://mesh/x")["capabilities"] == {"streaming": True}
    assert rewrite_agent_card({"capabilities": {"extendedAgentCard": False}, "supportedInterfaces": [iface]}, "http://mesh/x")["capabilities"] == {}
    assert rewrite_agent_card({"capabilities": {"streaming": False}, "supportedInterfaces": [iface]}, "http://mesh/x")["capabilities"] == {"streaming": False}


def test_rewrite_agent_card_keeps_the_interface_path_the_provider_names():
    # As agentmesh-node's TestA2AServiceCardKeepsInterfacePaths: the provider's node names
    # each interface relative to its target URL, and the caller's card resolves it under
    # the mesh URL, so an agent whose JSON-RPC endpoint is "/invoke" stays reachable there.
    base = "http://mesh/mesh/12D3KooWpeer/a2a/agent"
    card = rewrite_agent_card(
        {
            "supportedInterfaces": [
                {"url": "invoke", "protocolBinding": "JSONRPC"},
                {"url": "a2a/rest", "protocolBinding": "HTTP+JSON"},
                {"url": "", "protocolBinding": "JSONRPC"},
                {"url": "v1/rpc?tenant=a", "protocolBinding": "JSONRPC"},
                {"url": "http://localhost:7777/invoke", "protocolBinding": "JSONRPC"},
                {"protocolBinding": "JSONRPC"},
                {"url": "localhost:50051", "protocolBinding": "GRPC"},
            ],
        },
        base,
    )
    assert [iface["url"] for iface in card["supportedInterfaces"]] == [
        f"{base}/invoke",
        f"{base}/a2a/rest",
        base,
        f"{base}/v1/rpc?tenant=a",
        base,
        base,
    ]


BASE = "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent"


# As agentmesh-node's TestMeshInterfaceURLStaysInService: a provider cannot use the
# relative reference to point a caller at another path on the caller's own node.
@pytest.mark.parametrize(
    ("ref", "want"),
    [
        ("", BASE),
        ("invoke", f"{BASE}/invoke"),
        ("a2a/rest/", f"{BASE}/a2a/rest/"),
        ("?tenant=a", f"{BASE}?tenant=a"),
        ("../../../../debug/connect-peer", BASE),
        ("a/../../x", BASE),
        ("%2e%2e/%2e%2e/debug", BASE),
        ("./invoke", BASE),
        ("/debug/connect-peer", BASE),
        ("//evil.example/x", BASE),
        ("http://localhost:7777/invoke", BASE),
        ("mailto:x@example.com", BASE),
        ("%zz", BASE),
        # Go's url.Parse and URL.EscapedPath, byte for byte.
        ("invoke#frag", f"{BASE}/invoke"),
        ("invoke#%zz", BASE),
        ("in\tvoke", BASE),
        ("1a:b", BASE),
        ("v1/a:b", f"{BASE}/v1/a:b"),
        ("a%2Fb", f"{BASE}/a%2Fb"),
        ("a%41", f"{BASE}/a%41"),
        ("%2f/debug", BASE),
        ("%2A", f"{BASE}/*"),
        ("it's(1)*", f"{BASE}/it's(1)*"),
        ("a b", f"{BASE}/a%20b"),
        ("a b%41", f"{BASE}/a%20bA"),
        ("\u00e9t\u00e9", f"{BASE}/%C3%A9t%C3%A9"),
        ("\ud800", f"{BASE}/%EF%BF%BD"),
        ("x?", f"{BASE}/x"),
        ("x?a?b", f"{BASE}/x?a?b"),
    ],
)
def test_mesh_interface_url_stays_in_the_service(ref, want):
    assert mesh_interface_url(BASE, ref) == want


def test_mesh_urls_name_a_peer_and_a_service():
    peer = "12D3KooWJ2Yhy3CKwVPDw7AnkxN5HbZbb65xDoRif54hdXXUzh1U"
    assert split_mesh_url(httpx.URL(f"http://mesh/mesh/{peer}/a2a/agent")) == (peer, "a2a://agent", "/a2a/agent")
    assert split_mesh_url(httpx.URL(f"http://anything:1/mesh/{peer}/inference/llm/v1/models?x=1")) == (peer, "inference://llm", "/inference/llm/v1/models?x=1")
    for bad in ("http://mesh/a2a/agent", f"http://mesh/mesh/{peer}", f"http://mesh/mesh/{peer}/a2a", f"http://mesh/mesh//a2a/agent"):
        with pytest.raises(httpx.UnsupportedProtocol):
            split_mesh_url(httpx.URL(bad))
    assert mesh_http_target("a2a://agent") == "/a2a/agent"
    assert mesh_http_target("a2a://agent", "card") == "/a2a/agent/card"
    assert mesh_http_target("egress://api.github.com", "/repos/acme/x") == "/egress/api.github.com/repos/acme/x"
    with pytest.raises(ValueError):
        mesh_http_target("ftp://agent", "/")


def test_a_reset_mid_body_is_an_error_and_a_close_is_the_end():
    """A body that arrives without a length (server-sent events) ends when
    the peer closes its side. The same body cut by a reset must not pass for
    one that ended: without a length there is nothing in HTTP to tell them
    apart, only the stream knows."""

    async def truncating(stream) -> None:
        # Same framing as `closing`, reset instead of closed.
        await stream.write(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: 1\n\n")
        await stream.reset()

    async def closing(stream) -> None:
        # No length and no chunking: the close is the end of the body.
        await stream.write(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: 1\n\ndata: 2\n\n")
        await stream.close()

    async def main():
        async with trio.open_nursery() as nursery:
            server = libp2p_host(Identity.generate())
            handlers = {"/inference/cut": truncating, "/inference/end": closing}

            async def route(stream) -> None:
                request = b""
                while b"\r\n\r\n" not in request:
                    request += await stream.read(1024)
                path = request.split(b" ", 2)[1].decode()
                await handlers[path](stream)

            server.set_stream_handler(HTTP_PROTOCOL, route)
            started = trio.Event()
            addr_box = []

            async def run():
                async with server.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                    addr_box.append(multiaddr.Multiaddr(f"{server.get_addrs()[0]}"))
                    started.set()
                    await trio.sleep_forever()

            nursery.start_soon(run)
            await started.wait()
            caller = libp2p_host(Identity.generate())
            async with caller.run(listen_addrs=[]):
                await caller.connect(info_from_p2p_addr(addr_box[0]))
                pid = server.get_id()
                with trio.fail_after(10):
                    ended = await open_http_request(caller, pid, b"x", "GET", "/inference/end")
                    assert ended.status == 200
                    assert (await ended.read()).decode().count("data:") == 2
                    await ended.aclose()

                    cut = await open_http_request(caller, pid, b"x", "GET", "/inference/cut")
                    assert cut.status == 200
                    with pytest.raises(ConnectionError, match="mid-response"):
                        await cut.read()
                    await cut.aclose()
            nursery.cancel_scope.cancel()

    trio.run(main)


def test_http_client_strips_transfer_encoding_rejects_101_and_caps_1xx():
    async def switching(stream, _request: bytes) -> None:
        await stream.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        await stream.close()

    async def flood_1xx(stream, _request: bytes) -> None:
        await stream.write(b"HTTP/1.1 100 Continue\r\n\r\n" * 12 + b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        await stream.close()

    async def echo_headers(stream, request: bytes) -> None:
        headers_block = request.split(b"\r\n\r\n", 1)[0].lower()
        has_te = b"transfer-encoding:" in headers_block
        has_cl = b"content-length: 2" in headers_block
        body = b"clean" if (not has_te and has_cl) else b"bad"
        await stream.write(f"HTTP/1.1 200 OK\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body)
        await stream.close()

    async def main():
        async with trio.open_nursery() as nursery:
            server = libp2p_host(Identity.generate())
            handlers = {"/inference/101": switching, "/inference/1xx": flood_1xx, "/inference/te": echo_headers}

            async def route(stream) -> None:
                request = b""
                while b"\r\n\r\n" not in request:
                    chunk = await stream.read(4096)
                    if not chunk:
                        return
                    request += chunk
                path = request.split(b" ", 2)[1].decode()
                await handlers[path](stream, request)

            server.set_stream_handler(HTTP_PROTOCOL, route)
            started = trio.Event()
            addr_box = []

            async def run():
                async with server.run(listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                    addr_box.append(multiaddr.Multiaddr(f"{server.get_addrs()[0]}"))
                    started.set()
                    await trio.sleep_forever()

            nursery.start_soon(run)
            await started.wait()
            caller = libp2p_host(Identity.generate())
            async with caller.run(listen_addrs=[]):
                await caller.connect(info_from_p2p_addr(addr_box[0]))
                pid = server.get_id()
                with trio.fail_after(10):
                    resp = await open_http_request(
                        caller, pid, b"x", "POST", "/inference/te",
                        headers={"Transfer-Encoding": "chunked"}, body=b"hi",
                    )
                    assert resp.status == 200
                    assert await resp.read() == b"clean"
                    await resp.aclose()

                    with pytest.raises(ConnectionError, match="101 Switching Protocols"):
                        await open_http_request(
                            caller, pid, b"x", "GET", "/inference/101",
                            headers={"Connection": "upgrade", "Upgrade": "websocket"},
                        )

                    with pytest.raises(ConnectionError, match="informational 1xx"):
                        await open_http_request(caller, pid, b"x", "GET", "/inference/1xx")
            nursery.cancel_scope.cancel()

    trio.run(main)
