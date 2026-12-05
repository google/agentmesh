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

import type { Connection, Stream } from "@libp2p/interface";
import { lpStream } from "@libp2p/utils";
import { ACP_PROTOCOL, AUTH_HANDSHAKE_TIMEOUT_MS, AuthRejectedError, MAX_AUTH_FRAME_BYTES } from "./auth.ts";
import { BiscuitVerificationError, requirePublish, requireRole, verifyPeerBiscuit, type VerifiedBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { decodeAuthFrame, decodeAuthResponse } from "./credential.ts";
import { requireEgressLabels, requireLabels } from "./mcp.ts";

/** Hard bound on a single NDJSON line read from a pass-through ACP stream. */
export const MAX_ACP_LINE_BYTES = 8 * 1024 * 1024;

export interface ACPStreamOptions {
  signal?: AbortSignal;
  requiredLabels?: Record<string, string>;
  policyRules?: readonly string[];
}

/** Normalizes a service name or URI into canonical "acp://<name>" form. */
export function normalizeACPServiceTarget(serviceNameOrURI: string): string {
  const trimmed = serviceNameOrURI.trim();
  if (trimmed === "") {
    throw new Error("ACP service name is required");
  }
  if (trimmed.startsWith("acp://")) {
    const name = trimmed.slice("acp://".length).replace(/^\/+|\/+$/g, "");
    if (name === "") {
      throw new Error(`invalid ACP target ${JSON.stringify(serviceNameOrURI)}`);
    }
    return `acp://${name}`;
  }
  return `acp://${trimmed.replace(/^\/+|\/+$/g, "")}`;
}

/**
 * Thin bidirectional pass-through stream over /mesh/acp/1.0.0 carrying raw
 * line-delimited ACP JSON-RPC without absorbing ACP protocol state into the SDK.
 */
export class ACPStream {
  readonly provider: VerifiedBiscuit;
  readonly stream: Stream;
  readonly #encoder = new TextEncoder();
  readonly #decoder = new TextDecoder();
  #writeChain: Promise<void> = Promise.resolve();
  #closed = false;

  constructor(stream: Stream, provider: VerifiedBiscuit) {
    this.stream = stream;
    this.provider = provider;
  }

  get closed(): boolean {
    return this.#closed;
  }

  /** Writes one line-delimited JSON-RPC message to the remote ACP command. */
  async sendLine(lineOrMessage: string | unknown): Promise<void> {
    if (this.#closed) {
      throw new Error("ACP stream is closed");
    }
    const raw = typeof lineOrMessage === "string" ? lineOrMessage : JSON.stringify(lineOrMessage);
    const bytes = this.#encoder.encode(raw.endsWith("\n") ? raw : `${raw}\n`);
    const write = this.#writeChain.then(async () => {
      if (!this.stream.send(bytes)) {
        await this.stream.onDrain();
      }
    });
    this.#writeChain = write.catch(() => {});
    await write;
  }

  /** Iterates over raw newline-delimited messages received from the remote ACP command. */
  async *lines(maxLineBytes = MAX_ACP_LINE_BYTES): AsyncGenerator<string, void, undefined> {
    let buffered = "";
    try {
      for await (const chunk of this.stream) {
        buffered += this.#decoder.decode(chunk.subarray(), { stream: true });
        if (buffered.length > maxLineBytes && !buffered.includes("\n")) {
          throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
        }
        let idx = buffered.indexOf("\n");
        while (idx !== -1) {
          const line = buffered.slice(0, idx).replace(/\r$/, "");
          buffered = buffered.slice(idx + 1);
          if (line.length > maxLineBytes) {
            throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
          }
          if (line.trim() !== "") {
            yield line;
          }
          idx = buffered.indexOf("\n");
        }
      }
      buffered += this.#decoder.decode();
      const tail = buffered.trim();
      if (tail !== "") {
        yield tail;
      }
    } finally {
      this.#closed = true;
    }
  }

  async close(): Promise<void> {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    await this.stream.close().catch(() => this.stream.abort(new Error("ACP stream closed")));
  }
}

/**
 * Opens an authenticated /mesh/acp/1.0.0 bidirectional pass-through stream,
 * running the mutual Biscuit AuthFrame/AuthResponse handshake and enforcing
 * provider role, publish grant, caller requiredLabels, and egress label floor.
 */
export async function openACPStream(
  conn: Connection,
  frame: Uint8Array,
  trustedKeys: Uint8Array[],
  options: ACPStreamOptions = {},
  egressRequireLabels?: Record<string, string>,
): Promise<ACPStream> {
  const signal = options.signal ?? AbortSignal.timeout(AUTH_HANDSHAKE_TIMEOUT_MS);
  const stream = await conn.newStream(ACP_PROTOCOL, { signal, runOnLimitedConnection: true });
  let provider: VerifiedBiscuit;
  try {
    const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
    await auth.write(frame, { signal });
    const resp = decodeAuthResponse((await auth.read({ signal })).subarray());
    if (!resp.success) {
      throw new AuthRejectedError(conn.remotePeer.toString(), resp.error || "no reason given");
    }
    provider = await verifyPeerBiscuit(resp.biscuit, conn.remotePeer.toString(), trustedKeys);
    requireRole(provider, ROLE_NODE);
    await requirePublish(provider, decodeAuthFrame(frame).targetService, options.policyRules);
    requireLabels(provider, options.requiredLabels);
    requireEgressLabels(provider, egressRequireLabels);
  } catch (err) {
    await stream.close().catch(() => stream.abort(err instanceof Error ? err : new Error(String(err))));
    if (err instanceof BiscuitVerificationError) {
      throw new AuthRejectedError(conn.remotePeer.toString(), `provider credential rejected: ${err.message}`);
    }
    throw err;
  }
  return new ACPStream(stream, provider);
}
