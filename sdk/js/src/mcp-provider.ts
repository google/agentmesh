// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The provider side of /mesh/mcp/1.0.0, as agentmesh-node serves it
// (internal/node/middleware.go WithBiscuitAuth, gate.go HandleMCPStream,
// mcp_service.go HandleStreamPassThrough): an AuthFrame authorized for the
// service it names, then JSON-RPC passed through to a Streamable HTTP MCP
// server, or the member's own catalog for system://mesh.catalog.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { Connection, Logger, Stream, StreamHandler } from "@libp2p/interface";
import { lpStream } from "@libp2p/utils";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CfWorkerJsonSchemaValidator } from "@modelcontextprotocol/sdk/validation/cfworker";
import { ErrorCode, isJSONRPCNotification, isJSONRPCRequest, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { AUTH_HANDSHAKE_TIMEOUT_MS, MAX_AUTH_FRAME_BYTES, MCP_PROTOCOL } from "./auth.ts";
import { AuthorizationError, authorizeCaller } from "./authorizer.ts";
import type { VerifiedBiscuit } from "./biscuit.ts";
import { AuthFrameSchema, AuthResponseSchema, ServiceInfoSchema, ServiceType, type ServiceInfo } from "./gen/agentmesh_pb.ts";
import { BASELINE_DATALOG } from "./gen/datalog.ts";
import type { ProviderOptions } from "./libp2p-http.ts";
import { MCP_CLIENT_INFO, StreamTransport } from "./mcp.ts";
import { evaluateTaskRules } from "./tar.ts";

/** A Streamable HTTP MCP server this member publishes as mcp://<name>. */
export interface MCPBackend {
  name: string;
  url: string;
  /** Sent on every request to url, e.g. an Authorization header the server needs. */
  headers: Record<string, string>;
  description: string;
}

/** agentmesh-node's defaultDHTProbeTimeout. */
export const MCP_PROBE_TIMEOUT_MS = 2_000;

/** How long a backend gets to answer the DELETE that ends a session. */
const MCP_SESSION_END_TIMEOUT_MS = 2_000;

const CATALOG_SERVICE = `system://${BASELINE_DATALOG.catalog_target}`;

/** api.JSONRPCCodeUnauthorized: a request the caller's task does not allow. */
const JSONRPC_CODE_UNAUTHORIZED = 1001;

/** api.MCPSessionMethod: requests that open or keep a session and name no tool. */
const MCP_SESSION_METHODS = new Set(["initialize", "server/discover", "ping", "tools/list"]);

/** A service name as api.ValidateServiceFormat admits it after mcp://, narrowed to one DNS label's length. */
const SERVICE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

/**
 * The backend publishMCP announces, refused when its name or URL is bad.
 * The URL carries no credentials: they would be logged with it, and
 * headers is where the server's token goes.
 */
export function mcpBackend(name: string, url: string, headers: Record<string, string>, description: string): MCPBackend {
  if (!SERVICE_NAME.test(name) || name === BASELINE_DATALOG.catalog_target) {
    throw new Error(`service name ${JSON.stringify(name)} must be up to 63 letters, digits, ".", "_" or "-", starting with a letter or digit, and not ${BASELINE_DATALOG.catalog_target}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`the URL of mcp://${name} is not a URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`the URL of mcp://${name} must be http or https`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(`the URL of mcp://${name} carries credentials; pass them in headers`);
  }
  return { name, url, headers: { ...headers }, description };
}

function backendTransport(backend: MCPBackend): StreamableHTTPClientTransport {
  return new StreamableHTTPClientTransport(new URL(backend.url), { requestInit: { headers: backend.headers } });
}

/**
 * Runs an MCP initialize against the backend, as agentmesh-node's
 * MCPService.Probe: a server that does not answer is not announced.
 */
export async function probeMCP(backend: MCPBackend, signal: AbortSignal = AbortSignal.timeout(MCP_PROBE_TIMEOUT_MS)): Promise<void> {
  const client = new Client({ ...MCP_CLIENT_INFO, name: "agent-mesh-sdk-probe" }, { jsonSchemaValidator: new CfWorkerJsonSchemaValidator() });
  const transport = backendTransport(backend);
  try {
    await client.connect(transport, { signal });
  } catch (err) {
    throw new Error(`MCP server ${backend.name} did not answer initialize: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
  } finally {
    await endSession(transport);
  }
}

/**
 * Closes a backend transport, first ending its session with a DELETE as
 * go-sdk's session.Close does; close() alone leaves it open on the server.
 */
async function endSession(transport: StreamableHTTPClientTransport): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<void>((resolve) => (timer = setTimeout(resolve, MCP_SESSION_END_TIMEOUT_MS)));
  await Promise.race([transport.terminateSession().catch(() => {}), timeout]);
  clearTimeout(timer);
  await transport.close().catch(() => {});
}

/** The member's catalog as the control plane takes it (NodeCatalogReport). */
export function catalogEntries(services: Iterable<MCPBackend>): ServiceInfo[] {
  return [...services].map((s) => create(ServiceInfoSchema, { type: ServiceType.MCP, name: s.name, description: s.description }));
}

/** list_local_services as agentmesh-node answers it, encoding/json of []*api.ServiceInfo: the type is its enum number, empty fields are left out. */
function catalogJSON(services: Iterable<MCPBackend>): string {
  return JSON.stringify([...services].map((s) => ({ type: ServiceType.MCP, name: s.name, ...(s.description !== "" ? { description: s.description } : {}) })));
}

function catalogServer(services: () => ReadonlyMap<string, MCPBackend>): McpServer {
  const server = new McpServer({ name: "agent-mesh-sdk-catalog", version: MCP_CLIENT_INFO.version });
  server.registerTool(
    "list_local_services",
    {
      description: "List services registered on the local node. Optionally filter by type.",
      inputSchema: { type: z.string().optional() },
    },
    async ({ type }) => {
      const wanted = (type ?? "").toLowerCase();
      if (wanted !== "" && wanted !== "mcp" && wanted !== "inference" && wanted !== "a2a" && wanted !== "egress") {
        return { isError: true, content: [{ type: "text", text: `unknown service type ${JSON.stringify(type)}` }] };
      }
      const listed = wanted === "" || wanted === "mcp" ? services().values() : [];
      return { content: [{ type: "text", text: catalogJSON(listed) }] };
    },
  );
  return server;
}

function deny(id: string | number, code: number, message: string): JSONRPCMessage {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

/**
 * What the pass-through does with a message from the caller, as
 * agentmesh-node's HandleStreamPassThrough and authorizeMCPRequest: "forward",
 * "drop" (a non-notification with no id, which JSON-RPC forbids answering),
 * or an error to answer with. A request is checked against the caller's
 * task rules only when it carries some.
 */
export function passThroughVerdict(message: JSONRPCMessage, caller: VerifiedBiscuit, serviceName: string, log: Logger): "forward" | "drop" | JSONRPCMessage {
  if (isJSONRPCRequest(message) && message.method === "server/discover") {
    // A fresh backend session per stream cannot answer this truthfully; the caller falls back to initialize.
    return deny(message.id, ErrorCode.MethodNotFound, `${message.method} is not supported by this pass-through proxy`);
  }
  if (caller.taskRules.length === 0) {
    return "forward";
  }
  if (isJSONRPCNotification(message)) {
    if (message.method.startsWith("notifications/")) {
      return "forward";
    }
    log("mcp %s: task rules drop %s with no id from %s", serviceName, message.method, caller.peerId);
    return "drop";
  }
  if (!isJSONRPCRequest(message)) {
    return "forward";
  }
  const request = { serviceType: "mcp", serviceName, hasHttp: false, method: "", path: "", mcpTool: "", allowMCPStreamInit: false };
  let what = message.method;
  if (MCP_SESSION_METHODS.has(message.method)) {
    request.allowMCPStreamInit = true;
  } else if (message.method === "tools/call") {
    const params = message.params ?? {};
    const tool = params.name;
    // As api.MCPToolCallName: a case-insensitive parser reads "Name" as the tool, so the checked tool would not be the one run.
    const aliased = Object.keys(params).some((key) => key !== "name" && key.toLowerCase() === "name");
    if (typeof tool !== "string" || tool === "" || aliased) {
      log("mcp %s: refused tools/call from %s that does not name one tool", serviceName, caller.peerId);
      return deny(message.id, ErrorCode.InvalidParams, "tools/call must name one tool");
    }
    request.mcpTool = tool;
    what = `tool ${JSON.stringify(tool)}`;
  }
  try {
    evaluateTaskRules(caller.taskRules, request, new Date());
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    log("mcp %s: task rules deny %s from %s: %s", serviceName, what, caller.peerId, reason);
    return deny(
      message.id,
      JSONRPC_CODE_UNAUTHORIZED,
      `task authorization denied ${what}: ${reason}. The task this call runs under does not allow it, so it was not sent to the service; the same call under this task is denied again`,
    );
  }
  return "forward";
}

/** Pipes the caller's stream to a new backend session until either side ends. */
async function passThrough(inbound: StreamTransport, backend: MCPBackend, caller: VerifiedBiscuit, log: Logger): Promise<void> {
  const outbound = backendTransport(backend);
  let ended: Promise<void> | undefined;
  const endOutbound = (): void => {
    ended ??= endSession(outbound);
  };
  const closeBoth = (why: string, err: unknown): void => {
    log("mcp %s: closing the stream from %s: %s: %s", backend.name, caller.peerId, why, err instanceof Error ? err.message : String(err));
    void inbound.close();
    endOutbound();
  };
  outbound.onmessage = (message) => {
    inbound.send(message).catch((err: unknown) => closeBoth("caller write failed", err));
  };
  outbound.onerror = (err) => log("mcp %s: backend error: %s", backend.name, err.message);
  inbound.onclose = endOutbound;
  inbound.onmessage = (message) => {
    const verdict = passThroughVerdict(message, caller, backend.name, log);
    if (verdict === "drop") {
      return;
    }
    if (verdict !== "forward") {
      inbound.send(verdict).catch((err: unknown) => closeBoth("caller write failed", err));
      return;
    }
    outbound.send(message).catch((err: unknown) => closeBoth("backend request failed", err));
  };
  await outbound.start();
  await inbound.start();
}

export interface MCPProviderOptions extends ProviderOptions {
  /** The services this member publishes, read per stream so a change takes effect. */
  services(): ReadonlyMap<string, MCPBackend>;
  log: Logger;
}

async function serveMCPStream(stream: Stream, peerId: string, options: MCPProviderOptions): Promise<void> {
  const signal = AbortSignal.timeout(AUTH_HANDSHAKE_TIMEOUT_MS);
  const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
  const frame = fromBinary(AuthFrameSchema, (await auth.read({ signal })).subarray());
  if (options.isBanned?.(peerId) === true) {
    options.log("mcp stream from %s refused: peer is banned", peerId);
    await stream.close();
    return;
  }
  const target = frame.targetService;
  let caller: VerifiedBiscuit;
  try {
    caller = await authorizeCaller({ biscuit: frame.biscuit, peerId, targetService: target, protocol: MCP_PROTOCOL, allowMCPStreamInit: true }, options);
  } catch (err) {
    if (!(err instanceof AuthorizationError)) {
      throw err;
    }
    options.log("mcp stream from %s for %s refused: %s", peerId, target, err.message);
    await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: false, error: err.message })), { signal });
    await stream.close();
    return;
  }
  options.onAuthorized?.(peerId, caller, target);
  await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: options.ownBiscuit() })), { signal });
  // Detached, or the handshake reader keeps buffering every later message and aborts the stream at its 4 MiB cap.
  auth.unwrap();

  const transport = new StreamTransport(stream);
  if (target === "" || target === CATALOG_SERVICE) {
    await catalogServer(options.services).connect(transport);
    return;
  }
  // The policy passed on the type the caller named; this stream carries only MCP.
  const name = /^mcp:\/\/(.+)$/.exec(target)?.[1];
  const backend = name === undefined ? undefined : options.services().get(name);
  if (backend === undefined) {
    options.log("mcp stream from %s asked for %s, which this member does not publish", peerId, target);
    stream.abort(new Error(`unknown service ${target}`));
    return;
  }
  await passThrough(transport, backend, caller, options.log);
}

/** Server side of /mesh/mcp/1.0.0 for the services options.services() lists. */
export function mcpStreamHandler(options: MCPProviderOptions): StreamHandler {
  return (stream: Stream, connection: Connection) => {
    const peerId = connection.remotePeer.toString();
    serveMCPStream(stream, peerId, options).catch((err: unknown) => {
      options.log("mcp stream from %s failed: %s", peerId, err instanceof Error ? err.message : String(err));
      stream.abort(err instanceof Error ? err : new Error(String(err)));
    });
  };
}
