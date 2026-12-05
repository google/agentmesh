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

"""The provider side of /mesh/mcp/1.0.0, as agentmesh-node serves it
(internal/node/middleware.go WithBiscuitAuth, gate.go HandleMCPStream,
mcp_service.go HandleStreamPassThrough): an AuthFrame authorized for the
service it names, then JSON-RPC passed through to a Streamable HTTP MCP
server, or the member's own catalog for system://mesh.catalog."""

from __future__ import annotations

import json
import logging
import re
import urllib.parse
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import AsyncIterator, Callable, Iterable, Literal, Mapping, Union

import anyio
import mcp_types
import trio
from libp2p.abc import INetStream
from libp2p.utils.varint import encode_varint_prefixed
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver import MCPServer
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.message import SessionMessage

from ._proto import agentmesh_pb2 as pb
from .auth import AUTH_HANDSHAKE_TIMEOUT, MAX_AUTH_FRAME_BYTES, MCP_PROTOCOL, read_bounded_varint_prefixed_bytes
from .authorizer import BASELINE_DATALOG, AuthorizationError, AuthorizeRequest, authorize_caller
from .biscuit import VerifiedBiscuit
from .libp2p_http import ProviderOptions
from .mcp_client import MAX_MCP_MESSAGE_BYTES, MCP_CLIENT_INFO
from .tar import TaskRequestContext, evaluate_task_rules

logger = logging.getLogger("agent_mesh")

# agentmesh-node's defaultDHTProbeTimeout.
MCP_PROBE_TIMEOUT = 2.0

CATALOG_SERVICE = "system://" + BASELINE_DATALOG["catalog_target"]

# api.JSONRPCCodeUnauthorized: a request the caller's task does not allow.
JSONRPC_CODE_UNAUTHORIZED = 1001

# api.MCPSessionMethod: requests that open or keep a session and name no tool.
MCP_SESSION_METHODS = frozenset({"initialize", "server/discover", "ping", "tools/list"})

# A service name as api.ValidateServiceFormat admits it after mcp://, narrowed to one DNS label's length.
_SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")


@dataclass(frozen=True)
class MCPBackend:
    """A Streamable HTTP MCP server this member publishes as mcp://<name>."""

    name: str
    url: str
    # Sent on every request to url, e.g. an Authorization header the server needs.
    headers: Mapping[str, str] = field(default_factory=dict)
    description: str = ""


def mcp_backend(name: str, url: str, headers: Mapping[str, str], description: str) -> MCPBackend:
    """The backend publish_mcp announces, refused when its name or URL is
    bad. The URL carries no credentials: they would be logged with it, and
    headers is where the server's token goes."""
    if not _SERVICE_NAME.fullmatch(name) or name == BASELINE_DATALOG["catalog_target"]:
        raise ValueError(
            f'service name {name!r} must be up to 63 letters, digits, ".", "_" or "-", starting with a letter or digit, '
            f'and not {BASELINE_DATALOG["catalog_target"]}'
        )
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as err:
        raise ValueError(f"the URL of mcp://{name} is not a URL") from err
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"the URL of mcp://{name} must be an http or https URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"the URL of mcp://{name} carries credentials; pass them in headers")
    return MCPBackend(name=name, url=url, headers=dict(headers), description=description)


@asynccontextmanager
async def _backend_streams(backend: MCPBackend) -> AsyncIterator[tuple[anyio.abc.ObjectReceiveStream, anyio.abc.ObjectSendStream]]:
    async with create_mcp_http_client(headers=dict(backend.headers)) as http, streamable_http_client(backend.url, http_client=http) as (read, write):
        yield read, write


async def probe_mcp(backend: MCPBackend, timeout: float = MCP_PROBE_TIMEOUT) -> None:
    """Runs an MCP initialize against the backend, as agentmesh-node's
    MCPService.Probe: a server that does not answer is not announced."""
    try:
        with trio.fail_after(timeout):
            async with _backend_streams(backend) as (read, write), ClientSession(read, write, client_info=MCP_CLIENT_INFO) as session:
                await session.initialize()
    except BaseException as err:  # noqa: BLE001 - anyio wraps HTTP failures in exception groups
        if isinstance(err, (KeyboardInterrupt, SystemExit, trio.Cancelled)):
            raise
        raise RuntimeError(f"MCP server {backend.name} did not answer initialize: {err!r}") from err


def catalog_entries(services: Iterable[MCPBackend]) -> list[pb.ServiceInfo]:
    """The member's catalog as the control plane takes it (NodeCatalogReport)."""
    return [pb.ServiceInfo(type=pb.SERVICE_TYPE_MCP, name=s.name, description=s.description) for s in services]


def catalog_json(services: Iterable[MCPBackend]) -> str:
    """list_local_services as agentmesh-node answers it, encoding/json of
    []*api.ServiceInfo: the type is its enum number, empty fields are left out."""
    return json.dumps(
        [{"type": pb.SERVICE_TYPE_MCP, "name": s.name, **({"description": s.description} if s.description else {})} for s in services],
        separators=(",", ":"),
    )


def _catalog_server(services: Callable[[], Mapping[str, MCPBackend]]) -> MCPServer:
    server = MCPServer("agent-mesh-sdk-catalog")

    @server.tool(description="List services registered on the local node. Optionally filter by type.")
    def list_local_services(type: str = "") -> str:  # noqa: A002 - the argument agentmesh-node names
        wanted = type.lower()
        if wanted not in ("", "mcp", "inference", "a2a", "egress"):
            raise ValueError(f"unknown service type {type!r}")
        return catalog_json(services().values() if wanted in ("", "mcp") else [])

    return server


def _deny(request_id: Union[str, int], code: int, message: str) -> mcp_types.JSONRPCError:
    return mcp_types.JSONRPCError(jsonrpc="2.0", id=request_id, error=mcp_types.ErrorData(code=code, message=message))


Verdict = Union[Literal["forward", "drop"], mcp_types.JSONRPCError]


def pass_through_verdict(message: object, caller: VerifiedBiscuit, service_name: str) -> Verdict:
    """What the pass-through does with a message from the caller, as
    agentmesh-node's HandleStreamPassThrough and authorizeMCPRequest:
    "forward", "drop" (a non-notification with no id, which JSON-RPC forbids
    answering), or an error to answer with. A request is checked against the
    caller's task rules only when it carries some."""
    if isinstance(message, mcp_types.JSONRPCRequest) and message.method == "server/discover":
        # A fresh backend session per stream cannot answer this truthfully; the caller falls back to initialize.
        return _deny(message.id, mcp_types.METHOD_NOT_FOUND, f"{message.method} is not supported by this pass-through proxy")
    if not caller.task_rules:
        return "forward"
    if isinstance(message, mcp_types.JSONRPCNotification):
        if message.method.startswith("notifications/"):
            return "forward"
        logger.warning("mcp %s: task rules drop %s with no id from %s", service_name, message.method, caller.peer_id)
        return "drop"
    if not isinstance(message, mcp_types.JSONRPCRequest):
        return "forward"
    what, tool = message.method, ""
    if message.method == "tools/call":
        params = message.params or {}
        tool = params.get("name")
        # As api.MCPToolCallName: a case-insensitive parser reads "Name" as the tool, so the checked tool would not be the one run.
        aliased = any(key != "name" and key.lower() == "name" for key in params)
        if not isinstance(tool, str) or not tool or aliased:
            logger.warning("mcp %s: refused tools/call from %s that does not name one tool", service_name, caller.peer_id)
            return _deny(message.id, mcp_types.INVALID_PARAMS, "tools/call must name one tool")
        what = f'tool "{tool}"'
    request = TaskRequestContext(
        service_type="mcp", service_name=service_name, mcp_tool=tool, allow_mcp_stream_init=message.method in MCP_SESSION_METHODS
    )
    try:
        evaluate_task_rules(caller.task_rules, request, datetime.now(timezone.utc))
    except ValueError as err:
        logger.warning("mcp %s: task rules deny %s from %s: %s", service_name, what, caller.peer_id, err)
        return _deny(
            message.id,
            JSONRPC_CODE_UNAUTHORIZED,
            f"task authorization denied {what}: {err}. The task this call runs under does not allow it, "
            "so it was not sent to the service; the same call under this task is denied again",
        )
    return "forward"


@asynccontextmanager
async def _caller_streams(stream: INetStream) -> AsyncIterator[tuple[anyio.abc.ObjectReceiveStream, anyio.abc.ObjectSendStream]]:
    """The caller's messages and a sink for the answers, as memory streams
    over the libp2p stream's varint-prefixed JSON-RPC frames."""
    read_writer, read_stream = anyio.create_memory_object_stream[SessionMessage | Exception](0)
    write_stream, write_reader = anyio.create_memory_object_stream[SessionMessage](0)

    async def pump_in() -> None:
        try:
            async with read_writer:
                while True:
                    data = await read_bounded_varint_prefixed_bytes(stream, MAX_MCP_MESSAGE_BYTES)
                    try:
                        message = mcp_types.jsonrpc_message_adapter.validate_json(data, by_name=False)
                    except ValueError as exc:
                        await read_writer.send(exc)
                        continue
                    await read_writer.send(SessionMessage(message))
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            pass
        except Exception as err:  # noqa: BLE001 - the caller went away; the reader sees the closed side
            logger.debug("mcp stream from %s ended: %s", stream.muxed_conn.peer_id, err)

    async def pump_out() -> None:
        try:
            async with write_reader:
                async for session_message in write_reader:
                    data = session_message.message.model_dump_json(by_alias=True, exclude_unset=True).encode()
                    await stream.write(encode_varint_prefixed(data))
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            pass

    async with trio.open_nursery() as nursery:
        nursery.start_soon(pump_in)
        nursery.start_soon(pump_out)
        try:
            yield read_stream, write_stream
        finally:
            nursery.cancel_scope.cancel()


async def _pass_through(stream: INetStream, backend: MCPBackend, caller: VerifiedBiscuit) -> None:
    """Pipes the caller's stream to a new backend session until either side ends."""
    async with _caller_streams(stream) as (from_caller, to_caller), _backend_streams(backend) as (from_backend, to_backend):
        async with trio.open_nursery() as nursery:

            async def backend_to_caller() -> None:
                async for item in from_backend:
                    if isinstance(item, Exception):
                        logger.warning("mcp %s: backend error: %s", backend.name, item)
                        continue
                    await to_caller.send(item)
                nursery.cancel_scope.cancel()

            nursery.start_soon(backend_to_caller)
            async for item in from_caller:
                if isinstance(item, Exception):
                    logger.warning("mcp %s: unreadable message from %s: %s", backend.name, caller.peer_id, item)
                    continue
                verdict = pass_through_verdict(item.message, caller, backend.name)
                if verdict == "drop":
                    continue
                if verdict != "forward":
                    await to_caller.send(SessionMessage(verdict))
                    continue
                await to_backend.send(item)
            nursery.cancel_scope.cancel()


async def _serve_catalog(stream: INetStream, services: Callable[[], Mapping[str, MCPBackend]]) -> None:
    low = _catalog_server(services)._lowlevel_server  # noqa: SLF001 - the only way to run it over custom streams
    async with _caller_streams(stream) as (from_caller, to_caller):
        await low.run(from_caller, to_caller, low.create_initialization_options())


@dataclass(frozen=True)
class MCPProviderOptions:
    provider: ProviderOptions
    # The services this member publishes, read per stream so a change takes effect.
    services: Callable[[], Mapping[str, MCPBackend]]


async def _serve(stream: INetStream, peer_id: str, options: MCPProviderOptions) -> None:
    with trio.fail_after(AUTH_HANDSHAKE_TIMEOUT):
        frame = pb.AuthFrame.FromString(await read_bounded_varint_prefixed_bytes(stream, MAX_AUTH_FRAME_BYTES))
    if options.provider.is_banned is not None and options.provider.is_banned(peer_id):
        logger.warning("mcp stream from %s refused: peer is banned", peer_id)
        return
    target = frame.target_service
    try:
        caller = await trio.to_thread.run_sync(
            authorize_caller,
            AuthorizeRequest(biscuit=frame.biscuit, peer_id=peer_id, target_service=target, protocol=str(MCP_PROTOCOL), allow_mcp_stream_init=True),
            options.provider.authorizer,
        )
    except AuthorizationError as err:
        logger.warning("mcp stream from %s for %s refused: %s", peer_id, target, err)
        with trio.fail_after(AUTH_HANDSHAKE_TIMEOUT):
            await stream.write(encode_varint_prefixed(pb.AuthResponse(success=False, error=str(err)).SerializeToString()))
        return
    if options.provider.on_authorized is not None:
        options.provider.on_authorized(peer_id, caller, target)
    with trio.fail_after(AUTH_HANDSHAKE_TIMEOUT):
        own = options.provider.authorizer.own_biscuit()
        await stream.write(encode_varint_prefixed(pb.AuthResponse(success=True, biscuit=own).SerializeToString()))

    if target in ("", CATALOG_SERVICE):
        await _serve_catalog(stream, options.services)
        return
    # The policy passed on the type the caller named; this stream carries only MCP.
    backend = options.services().get(target.removeprefix("mcp://")) if target.startswith("mcp://") else None
    if backend is None:
        logger.warning("mcp stream from %s asked for %s, which this member does not publish", peer_id, target)
        await stream.reset()
        return
    await _pass_through(stream, backend, caller)


def mcp_stream_handler(options: MCPProviderOptions) -> Callable[[INetStream], "trio.lowlevel.Awaitable[None]"]:
    """Server side of /mesh/mcp/1.0.0 for the services options.services() lists."""

    async def handle(stream: INetStream) -> None:
        peer_id = str(stream.muxed_conn.peer_id)
        try:
            await _serve(stream, peer_id, options)
        except Exception as err:  # noqa: BLE001 - one caller's failure never reaches the host
            logger.warning("mcp stream from %s failed: %s", peer_id, err)
        finally:
            await stream.close()

    return handle
