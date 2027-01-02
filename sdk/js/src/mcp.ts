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

// MCP over a mesh stream, the client side of agentmesh-node's /mesh/mcp/1.0.0
// (internal/node/gate.go): an AuthFrame naming the service, the provider's
// AuthResponse, then JSON-RPC messages each with a varint length prefix.

import type { Connection, Stream } from "@libp2p/interface";
import { lpStream } from "@libp2p/utils";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { CfWorkerJsonSchemaValidator } from "@modelcontextprotocol/sdk/validation/cfworker";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { JSONRPCMessageSchema, type JSONRPCMessage, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { AUTH_HANDSHAKE_TIMEOUT_MS, AuthRejectedError, MAX_AUTH_FRAME_BYTES, MCP_PROTOCOL, STREAM_CLOSE_TIMEOUT_MS } from "./auth.ts";
import { BiscuitVerificationError, requirePublish, requireRole, verifyPeerBiscuit, type VerifiedBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { decodeAuthFrame, decodeAuthResponse } from "./credential.ts";

/** go-msgio's default message cap, which agentmesh-node's StreamTransport uses. */
export const MAX_MCP_MESSAGE_BYTES = 8 * 1024 * 1024;

/** The MCP client the SDK identifies itself as. */
export const MCP_CLIENT_INFO = { name: "agent-mesh-sdk", version: "0.1.0" };

const MAX_CATALOG_CURSORS = 256;

/** Follow the provider's cursor while bounding the number of requests. */
export async function listMCPTools(client: Client, signal?: AbortSignal, maxTools = Infinity): Promise<Tool[]> {
  const tools: Tool[] = [];
  const cursors = new Set<string>();
  const options = signal === undefined ? undefined : { signal };
  let cursor: string | undefined;
  do {
    signal?.throwIfAborted();
    const page = await client.listTools(cursor === undefined ? {} : { cursor }, options);
    if (tools.length + page.tools.length > maxTools) {
      throw new Error(`provider exceeds ${maxTools} tools per service`);
    }
    for (const tool of page.tools) tools.push(tool);
    cursor = page.nextCursor;
    if (cursor !== undefined) {
      if (cursors.has(cursor) || cursors.size >= MAX_CATALOG_CURSORS) {
        throw new Error("provider returned an unbounded tool catalog");
      }
      cursors.add(cursor);
    }
  } while (cursor !== undefined);
  return tools;
}

/**
 * A Transport for @modelcontextprotocol/sdk over a libp2p stream that has
 * already passed the auth handshake.
 */
export class StreamTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  readonly #lp: ReturnType<typeof lpStream>;
  readonly #stream: Stream;
  #closed = false;
  #closing: Promise<void> | undefined;

  constructor(stream: Stream) {
    this.#stream = stream;
    this.#lp = lpStream(stream, {
      maxDataLength: MAX_MCP_MESSAGE_BYTES,
      maxBufferSize: MAX_MCP_MESSAGE_BYTES + 16,
    });
  }

  async start(): Promise<void> {
    void this.#readLoop();
  }

  async #readLoop(): Promise<void> {
    const decoder = new TextDecoder();
    try {
      while (!this.#closed) {
        const frame = await this.#lp.read();
        let message: JSONRPCMessage;
        try {
          message = JSONRPCMessageSchema.parse(JSON.parse(decoder.decode(frame.subarray())));
        } catch (err) {
          // The length prefix still says where the next message starts.
          this.onerror?.(err instanceof Error ? err : new Error(String(err)));
          continue;
        }
        this.onmessage?.(message);
      }
    } catch (err) {
      if (!this.#closed) {
        this.onerror?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      await this.close();
    }
  }

  async send(message: JSONRPCMessage): Promise<void> {
    await this.#lp.write(new TextEncoder().encode(JSON.stringify(message)));
  }

  async close(): Promise<void> {
    if (this.#closing !== undefined) {
      return this.#closing;
    }
    this.#closed = true;
    this.#closing = (async () => {
      await this.#stream
        .close({ signal: AbortSignal.timeout(STREAM_CLOSE_TIMEOUT_MS) })
        .catch(() => this.#stream.abort(new Error("mcp stream close failed")));
      this.onclose?.();
    })();
    return this.#closing;
  }
}

export interface MCPSessionOptions {
  /** Labels the provider's credential must all carry, e.g. { region: "eu", compliance: "gdpr" }. */
  requiredLabels?: Record<string, string>;
  signal?: AbortSignal;
  /** The mesh policy as the session synced it (Session.policyRules); set by the session, not the caller. */
  policyRules?: readonly string[];
}

/** An open MCP session with a provider on the mesh. */
export interface MCPSession {
  client: Client;
  /** The provider's verified credential. */
  provider: VerifiedBiscuit;
  close(): Promise<void>;
}

/**
 * The provider's credential lacks a label the caller requires or a label of
 * the session's egress floor, as checkPeerLabels refuses.
 */
export class LabelsNotSatisfiedError extends Error {
  constructor(peerId: string, required: string[], what: string) {
    super(`peer ${peerId} ${what}: ${required.join(", ")}`);
    this.name = "LabelsNotSatisfiedError";
  }
}

function requireEveryPair(provider: VerifiedBiscuit, required: Record<string, string> | undefined, what: string): void {
  if (!required) {
    return;
  }
  const pairs = Object.entries(required);
  if (pairs.every(([k, v]) => provider.labels[k] === v)) {
    return;
  }
  throw new LabelsNotSatisfiedError(
    provider.peerId,
    pairs.map(([k, v]) => `${k}=${v}`),
    what,
  );
}

/**
 * A requirement is satisfied only when the provider attests every pair, as
 * agentmesh-node's api.LabelCheck (`check if label(k1, v1), label(k2, v2)`), the
 * same rule as the egress floor. A map holds one value per key, so listing
 * several pairs narrows the acceptable providers. Empty is no requirement.
 */
export function requireLabels(provider: VerifiedBiscuit, required: Record<string, string> | undefined): void {
  requireEveryPair(provider, required, "does not attest every required label");
}

/**
 * The session's egress floor, agentmesh-node's egress.require_labels: the same
 * rule as requireLabels, refused with a message that names the floor. Empty
 * is no floor.
 */
export function requireEgressLabels(provider: VerifiedBiscuit, required: Record<string, string> | undefined): void {
  requireEveryPair(provider, required, "does not attest the egress floor");
}

/**
 * Opens /mesh/mcp/1.0.0 to a connected provider for targetService ("" is the
 * provider's own catalog), verifies the provider, and returns a connected
 * MCP client. frame is this member's AuthFrame for that service; egressRequireLabels
 * is the session's, not the caller's (requireEgressLabels).
 */
export async function openMCPSession(
  conn: Connection,
  frame: Uint8Array,
  trustedKeys: Uint8Array[],
  options: MCPSessionOptions = {},
  egressRequireLabels?: Record<string, string>,
): Promise<MCPSession> {
  const timeoutSignal = AbortSignal.timeout(AUTH_HANDSHAKE_TIMEOUT_MS);
  const signal = options.signal ? AbortSignal.any([options.signal, timeoutSignal]) : timeoutSignal;
  const stream = await conn.newStream(MCP_PROTOCOL, { signal, runOnLimitedConnection: true });
  let rawStream: Stream;
  let provider: VerifiedBiscuit;
  try {
    // The handshake frames are small; the MCP messages after them are not.
    const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
    await auth.write(frame, { signal });
    const resp = decodeAuthResponse((await auth.read({ signal })).subarray());
    rawStream = auth.unwrap();
    if (!resp.success) {
      throw new AuthRejectedError(conn.remotePeer.toString(), resp.error || "no reason given");
    }
    provider = await verifyPeerBiscuit(resp.biscuit, conn.remotePeer.toString(), trustedKeys);
    // Only nodes host services; a router's or an admin's credential is a member, not a provider.
    requireRole(provider, ROLE_NODE);
    // And only a node the policy lets serve the named service is one.
    await requirePublish(provider, decodeAuthFrame(frame).targetService, options.policyRules);
    requireLabels(provider, options.requiredLabels);
    requireEgressLabels(provider, egressRequireLabels);
  } catch (err) {
    await stream
      .close({ signal: AbortSignal.timeout(STREAM_CLOSE_TIMEOUT_MS) })
      .catch(() => stream.abort(err instanceof Error ? err : new Error(String(err))));
    if (err instanceof BiscuitVerificationError) {
      throw new AuthRejectedError(conn.remotePeer.toString(), `provider credential rejected: ${err.message}`);
    }
    throw err;
  }

  const transport = new StreamTransport(rawStream);
  // The default validator, ajv, compiles schemas with new Function, which a page without unsafe-eval in its CSP refuses.
  const client = new Client(MCP_CLIENT_INFO, { jsonSchemaValidator: new CfWorkerJsonSchemaValidator() });
  try {
    await client.connect(transport, { signal });
  } catch (err) {
    await client.close().catch(() => {});
    await transport.close().catch(() => {});
    throw err;
  }
  return {
    client,
    provider,
    close: async () => {
      await client.close();
      await transport.close();
    },
  };
}
