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

"""The /libp2p-http protocol (go-libp2p-http): the client that calls inference
and A2A services on the mesh."""

from __future__ import annotations

import base64
import json
import logging
import re
from dataclasses import dataclass, field
from typing import AsyncIterator, Mapping, Optional, Sequence, Union

import h11
import trio
from libp2p.abc import IHost, INetStream
from libp2p.custom_types import TProtocol
from libp2p.network.stream.exceptions import StreamEOF
from libp2p.peer.id import ID

from .host import close_stream_shielded, open_stream

logger = logging.getLogger("agent_mesh")

HeadersLike = Union[Mapping[str, str], Sequence[tuple[str, str]]]

# go-libp2p-http's protocol: plain HTTP/1.1 on a stream, one request per stream.
HTTP_PROTOCOL = TProtocol("/libp2p-http")

# Headers of the mesh HTTP datapath (api/network.go).
HEADER_MESH_BISCUIT = "x-mesh-biscuit"
HEADER_PEER_ID = "x-peer-id"

# The path prefix of a mesh URL, http://mesh/mesh/<peer-id>/<type>/<name>/<path>:
# the shape of agentmesh-node's egress proxy and of an agent card rewritten for the
# mesh, by agentmesh-node or by this SDK. The peer ID is in the path, not the host.
MESH_PATH_PREFIX = "/mesh/"

# The well-known agent card location (A2A spec / RFC 8615).
AGENT_CARD_PATH = ".well-known/agent-card.json"

_MAX_AGENT_CARD_BYTES = 1 << 20
# The bare service root counts too: a2a-go treats a pathful base URL as the card location.
_AGENT_CARD_TARGET = re.compile(r"^/a2a/([^/?]+)(?:/(?:\.well-known/agent-card\.json)?)?(?:\?.*)?$")
_HTTP_BINDINGS = ("JSONRPC", "HTTP+JSON")

_MAX_BODY_BYTES = 8 * 1024 * 1024
_READ_CHUNK = 64 * 1024
_REQUEST_TIMEOUT = 60.0


@dataclass(frozen=True)
class HTTPResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):  # type: ignore[no-untyped-def]
        return json.loads(self.body)


async def _read_or_eof(stream: INetStream, peer_id: ID) -> bytes:
    """One read for the HTTP parser. The peer closing its side is the end of
    input, which is how a body without a length (server-sent events) ends. A
    reset or any other failure is not: without a length only the stream can
    tell a body that ended from one that was cut."""
    try:
        return await stream.read(_READ_CHUNK)
    except StreamEOF as err:
        # py-libp2p 0.8's yamux drops a reset stream's bookkeeping once its
        # buffer is drained, and a bounded read then reports the end of the
        # stream; the muxed stream itself still knows it was reset.
        if getattr(getattr(stream, "muxed_stream", None), "reset_received", False):
            raise ConnectionError(f"peer {peer_id} broke the stream mid-response: reset") from err
        return b""
    except Exception as err:
        raise ConnectionError(f"peer {peer_id} broke the stream mid-response: {err}") from err


def mesh_http_target(target_service: str, path: str = "") -> str:
    """The request target for a service on a peer: /<type>/<name>/<path>."""
    scheme, sep, name = target_service.partition("://")
    if not sep or scheme not in ("inference", "a2a", "mcp", "egress", "acp") or not name:
        raise ValueError(f"service target must look like inference://<name>, got {target_service!r}")
    if not path:
        return f"/{scheme}/{name}"
    return f"/{scheme}/{name}" + (path if path.startswith("/") else "/" + path)


def mesh_url(peer_id: str, target_service: str, path: str = "") -> str:
    """The URL an httpx client on MeshTransport uses for a service on a peer:
    http://mesh/mesh/<peer-id>/<type>/<name>/<path>."""
    return "http://mesh" + MESH_PATH_PREFIX + peer_id + mesh_http_target(target_service, path)


def _agent_card_service(method: str, target: str) -> Optional[str]:
    m = _AGENT_CARD_TARGET.match(target)
    return f"a2a://{m.group(1)}" if method == "GET" and m else None


def mesh_interface_url(base: str, raw: str) -> str:
    """The mesh URL of one agent interface, as agentmesh-node resolves it. The
    provider's node names an interface it can reach by a reference relative to
    the service root ("invoke", "a2a/rest", "" for the root), which resolves
    under base; anything else maps to base itself. A reference that could leave
    the service (a dot segment, a rooted path, a scheme or a host) also maps to
    base: a provider must not be able to point the caller at another path on
    this node. Mirrors Go's url.Parse and URL.EscapedPath for the parts it reads."""
    before_fragment, hash_sep, fragment = raw.partition("#")
    if hash_sep and _percent_decode(_utf8(fragment)) is None:
        return base
    if _CONTROL_CHAR.search(before_fragment):
        return base
    raw_path, _, raw_query = before_fragment.partition("?")
    # A scheme, or for Go a parse error: a colon in the first segment.
    if ":" in raw_path.split("/", 1)[0]:
        return base
    # "//" alone is an empty authority and an empty path; any other authority
    # names a host, a user or a rooted path.
    if raw_path == "//":
        raw_path = ""
    encoded = _utf8(raw_path)
    decoded = _percent_decode(encoded)
    if decoded is None or decoded.startswith(b"/") or any(seg in (b".", b"..") for seg in decoded.split(b"/")):
        return base
    out = base
    if decoded:
        out += "/" + _escaped_path(raw_path, encoded, decoded)
    if raw_query:
        out += "?" + raw_query
    return out


_CONTROL_CHAR = re.compile(r"[\x00-\x1f\x7f]")
# Bytes Go's url package leaves alone in a path (shouldEscape(c, encodePath) is false).
_PATH_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~$&+,/:;=@")
# Bytes Go's validEncoded also accepts in an already escaped path.
_PATH_SUB_DELIMS = frozenset(b"!'()*[]%")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


def _utf8(s: str) -> bytes:
    """UTF-8 as Go sees a JSON string: a lone surrogate is U+FFFD."""
    return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace").encode()


def _percent_decode(data: bytes) -> Optional[bytes]:
    """Percent-decodes bytes, or None when a "%" is not followed by two hex digits."""
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] != 0x25:
            out.append(data[i])
            i += 1
            continue
        pair = data[i + 1 : i + 3]
        if len(pair) != 2 or pair[0] not in _HEX_DIGITS or pair[1] not in _HEX_DIGITS:
            return None
        out.append(int(pair, 16))
        i += 3
    return bytes(out)


def _escaped_path(raw_path: str, encoded: bytes, decoded: bytes) -> str:
    """Go's URL.EscapedPath: the path as written when that is a valid escaping of it, else the default escaping."""
    escaped = _percent_encode_path(decoded)
    if escaped != raw_path and all(c in _PATH_SAFE or c in _PATH_SUB_DELIMS for c in encoded):
        return raw_path
    return "*" if decoded == b"*" else escaped


def _percent_encode_path(data: bytes) -> str:
    return "".join(chr(c) if c in _PATH_SAFE else f"%{c:02X}" for c in data)


def rewrite_agent_card(card: object, base: str) -> dict:
    """An agent card rebuilt for the mesh, as agentmesh-node's egress proxy serves
    it: HTTP interfaces resolve under base (mesh_interface_url), gRPC ones go,
    signatures no longer match.
    Streaming stays as declared, this transport streams. The extended card does
    not: agentmesh-node redacts it, but this transport relays it with the agent's
    own interface URLs, so the card declares none. Raises when no interface remains."""
    if not isinstance(card, dict):
        raise ValueError("agent card is not a JSON object")
    interfaces = card.get("supportedInterfaces")
    kept = [
        {**iface, "url": mesh_interface_url(base, iface["url"] if isinstance(iface.get("url"), str) else "")}
        for iface in (interfaces if isinstance(interfaces, list) else [])
        if isinstance(iface, dict) and str(iface.get("protocolBinding", "")).upper() in _HTTP_BINDINGS
    ]
    if not kept:
        raise ValueError("agent card advertises no supported interface the mesh can carry (JSONRPC or HTTP+JSON); is the agent serving a pre-1.0 A2A card?")
    out = {**{k: v for k, v in card.items() if k != "signatures"}, "supportedInterfaces": kept}
    capabilities = out.get("capabilities")
    if isinstance(capabilities, dict) and "extendedAgentCard" in capabilities:
        # Dropped rather than set false, as agentmesh-node's omitempty encoding leaves it out.
        out["capabilities"] = {k: v for k, v in capabilities.items() if k != "extendedAgentCard"}
    return out


class StreamedResponse:
    """A response whose body is still arriving on the stream: status and
    headers are in; `iter_body` yields the body as the peer sends it, which is
    what an SSE stream (A2A `message/stream`) needs. Close it when done."""

    def __init__(
        self, stream: INetStream, conn: h11.Connection, status: int, headers: dict[str, str], peer_id: ID,
        *, raw_headers: tuple[tuple[bytes, bytes], ...] | None = None,
    ) -> None:
        self._stream = stream
        self._conn = conn
        self._peer_id = peer_id
        self.status = status
        self.headers = headers
        self.raw_headers = raw_headers if raw_headers is not None else _encode_headers(headers)

    async def iter_body(self) -> AsyncIterator[bytes]:
        while True:
            event = self._conn.next_event()
            if event is h11.NEED_DATA:
                self._conn.receive_data(await _read_or_eof(self._stream, self._peer_id))
                continue
            if isinstance(event, h11.Data):
                yield bytes(event.data)
            elif isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed, h11.PAUSED)):
                return

    async def read(self, limit: int = _MAX_BODY_BYTES) -> bytes:
        body = bytearray()
        async for chunk in self.iter_body():
            body.extend(chunk)
            if len(body) > limit:
                raise ValueError("response body too large")
        return bytes(body)

    async def aclose(self) -> None:
        await close_stream_shielded(self._stream, context=f"HTTP stream to {self._peer_id}")


class _BufferedResponse(StreamedResponse):
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.raw_headers = _encode_headers(headers)
        self._payload = body

    async def iter_body(self) -> AsyncIterator[bytes]:
        yield self._payload

    async def aclose(self) -> None:
        return None


def _encode_headers(headers: Mapping[str, str]) -> tuple[tuple[bytes, bytes], ...]:
    return tuple((name.encode("latin-1"), value.encode("latin-1")) for name, value in headers.items())


def _iter_headers(headers: Optional[HeadersLike]) -> Sequence[tuple[str, str]]:
    if not headers:
        return ()
    if isinstance(headers, Mapping):
        return list(headers.items())
    return list(headers)


async def open_http_request(
    host: IHost,
    peer_id: ID,
    biscuit: bytes,
    method: str,
    target: str,
    *,
    headers: Optional[HeadersLike] = None,
    body: bytes = b"",
    timeout: float = _REQUEST_TIMEOUT,
) -> StreamedResponse:
    """Client side of /libp2p-http, as go-libp2p-http's RoundTripper: one
    stream per request, plain HTTP/1.1 with Host set to the peer ID and the
    biscuit in X-Mesh-Biscuit. Returns once the response headers are in; the
    body streams after. The timeout bounds the headers, not the body. An
    agent card is served rewritten for the mesh (rewrite_agent_card), as
    agentmesh-node's egress proxy serves one."""
    service = _agent_card_service(method, target)
    if service is None:
        return await _open_http_request(host, peer_id, biscuit, method, target, headers=headers, body=body, timeout=timeout)
    return await _serve_agent_card(host, peer_id, biscuit, headers, timeout, service)


async def _serve_agent_card(host: IHost, peer_id: ID, biscuit: bytes, headers: Optional[HeadersLike], timeout: float, service: str) -> StreamedResponse:
    """Impersonates the agent's card endpoint as agentmesh-node's egress proxy does:
    holds the client's request, fetches the card itself with identity encoding,
    and answers with it regenerated; the agent's own non-200 is relayed as it is."""
    base = mesh_url(str(peer_id), service)
    identity = [(k, v) for k, v in _iter_headers(headers) if k.lower() != "accept-encoding"]
    try:
        response = await _open_http_request(host, peer_id, biscuit, "GET", mesh_http_target(service, AGENT_CARD_PATH), headers=identity, body=b"", timeout=timeout)
    except Exception as err:  # noqa: BLE001 - answered as agentmesh-node's 502
        return _bad_gateway(f"agent card fetch failed: {err}")
    if response.status != 200:
        return response
    try:
        with trio.fail_after(timeout):
            card = json.loads(await response.read(_MAX_AGENT_CARD_BYTES))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _bad_gateway("agent card is not valid JSON")
    except Exception as err:  # noqa: BLE001 - answered as agentmesh-node's 502
        return _bad_gateway(f"agent card fetch failed: {err}")
    finally:
        await response.aclose()
    try:
        payload = json.dumps(rewrite_agent_card(card, base)).encode()
    except ValueError as err:
        return _bad_gateway(str(err))
    return _BufferedResponse(200, {"content-type": "application/json", "content-length": str(len(payload))}, payload)


def _bad_gateway(reason: str) -> StreamedResponse:
    payload = f"Bad Gateway: {reason}".encode()
    return _BufferedResponse(502, {"content-type": "text/plain", "content-length": str(len(payload))}, payload)


_MAX_INFORMATIONAL_RESPONSES = 10


async def _open_http_request(
    host: IHost,
    peer_id: ID,
    biscuit: bytes,
    method: str,
    target: str,
    *,
    headers: Optional[HeadersLike],
    body: bytes,
    timeout: float,
) -> StreamedResponse:
    out = [
        (k.lower(), v)
        for k, v in _iter_headers(headers)
        if k.lower() not in ("host", "content-length", "transfer-encoding", HEADER_MESH_BISCUIT.lower(), HEADER_PEER_ID.lower())
    ]
    out.append(("host", str(peer_id)))
    out.append((HEADER_MESH_BISCUIT, base64.b64encode(biscuit).decode()))
    out.append(("content-length", str(len(body))))

    conn = h11.Connection(h11.CLIENT)
    stream = await open_stream(host, peer_id, HTTP_PROTOCOL, timeout)
    try:
        with trio.fail_after(timeout):
            data = conn.send(h11.Request(method=method, target=target, headers=out)) or b""
            data += conn.send(h11.Data(data=body)) or b""
            data += conn.send(h11.EndOfMessage()) or b""
            await stream.write(data)
            informational_count = 0
            while True:
                event = conn.next_event()
                if event is h11.NEED_DATA:
                    conn.receive_data(await _read_or_eof(stream, peer_id))
                    continue
                if isinstance(event, h11.Response):
                    resp_headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in event.headers}
                    return StreamedResponse(stream, conn, event.status_code, resp_headers, peer_id, raw_headers=tuple(event.headers))
                if isinstance(event, h11.InformationalResponse):
                    if event.status_code == 101:
                        raise ConnectionError(f"peer {peer_id} sent unsupported 101 Switching Protocols on /libp2p-http")
                    informational_count += 1
                    if informational_count > _MAX_INFORMATIONAL_RESPONSES:
                        raise ConnectionError(f"peer {peer_id} exceeded {_MAX_INFORMATIONAL_RESPONSES} informational 1xx responses")
                    continue
                raise ConnectionError(f"peer {peer_id} closed the stream before answering")
    except BaseException:
        await close_stream_shielded(stream, context=f"HTTP stream to {peer_id}")
        raise


async def http_request_over_stream(
    host: IHost,
    peer_id: ID,
    biscuit: bytes,
    target_service: str,
    path: str,
    *,
    method: str = "GET",
    headers: Optional[HeadersLike] = None,
    body: Union[bytes, str, None] = None,
    timeout: float = _REQUEST_TIMEOUT,
) -> HTTPResponse:
    """One request to /<type>/<name>/<path> on a peer, body read whole."""
    payload = body.encode() if isinstance(body, str) else (body or b"")
    with trio.fail_after(timeout):
        response = await open_http_request(host, peer_id, biscuit, method, mesh_http_target(target_service, path), headers=headers, body=payload, timeout=timeout)
        try:
            return HTTPResponse(status=response.status, headers=response.headers, body=await response.read())
        finally:
            await response.aclose()


__all__: Sequence[str] = (
    "AGENT_CARD_PATH",
    "HTTP_PROTOCOL",
    "MESH_PATH_PREFIX",
    "HTTPResponse",
    "StreamedResponse",
    "http_request_over_stream",
    "mesh_http_target",
    "mesh_interface_url",
    "mesh_url",
    "open_http_request",
    "rewrite_agent_card",
)
