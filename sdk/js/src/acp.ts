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
import { ACP_PROTOCOL, AUTH_HANDSHAKE_TIMEOUT_MS, AuthRejectedError, MAX_AUTH_FRAME_BYTES, STREAM_CLOSE_TIMEOUT_MS } from "./auth.ts";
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
  let rawName = trimmed;
  if (trimmed.includes("://")) {
    if (!trimmed.startsWith("acp://")) {
      throw new Error(`invalid ACP target ${JSON.stringify(serviceNameOrURI)}: expected acp:// scheme`);
    }
    rawName = trimmed.slice("acp://".length);
  }
  const name = rawName.replace(/^\/+|\/+$/g, "");
  if (name === "" || name.includes("/") || /\s/.test(name)) {
    throw new Error(`invalid ACP target ${JSON.stringify(serviceNameOrURI)}`);
  }
  return `acp://${name}`;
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
  readonly #closeController = new AbortController();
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
    if (raw === undefined) {
      throw new TypeError("ACP message cannot be serialized to JSON");
    }
    const bytes = this.#encoder.encode(raw.endsWith("\n") ? raw : `${raw}\n`);
    const write = this.#writeChain.then(async () => {
      if (this.#closed) {
        throw new Error("ACP stream is closed");
      }
      if (!this.stream.send(bytes)) {
        await this.stream.onDrain({ signal: this.#closeController.signal });
      }
    });
    this.#writeChain = write.catch(() => {});
    await write;
  }

  /** Iterates over raw newline-delimited messages received from the remote ACP command. */
  async *lines(maxLineBytes = MAX_ACP_LINE_BYTES): AsyncGenerator<string, void, undefined> {
    if (!Number.isInteger(maxLineBytes) || maxLineBytes <= 0) {
      throw new Error(`maxLineBytes must be a positive integer, got ${maxLineBytes}`);
    }
    const parts: Uint8Array[] = [];
    let bufferedBytes = 0;
    const takeBytes = (extra?: Uint8Array): Uint8Array => {
      const total = bufferedBytes + (extra ? extra.byteLength : 0);
      const out = new Uint8Array(total);
      let offset = 0;
      for (const p of parts) {
        out.set(p, offset);
        offset += p.byteLength;
      }
      if (extra && extra.byteLength > 0) {
        out.set(extra, offset);
      }
      parts.length = 0;
      bufferedBytes = 0;
      return out;
    };
    const stripCR = (buf: Uint8Array): Uint8Array =>
      buf.byteLength > 0 && buf[buf.byteLength - 1] === 0x0d ? buf.subarray(0, buf.byteLength - 1) : buf;

    try {
      for await (const chunk of this.stream) {
        let view = chunk.subarray();
        while (view.byteLength > 0) {
          const nl = view.indexOf(0x0a);
          if (nl === -1) {
            // Allow one trailing CR byte so a maxLineBytes CRLF line split
            // across chunks between '\r' and '\n' succeeds once stripCR runs.
            const total = bufferedBytes + view.byteLength;
            const endsWithCR = view[view.byteLength - 1] === 0x0d;
            if (total > maxLineBytes + (endsWithCR ? 1 : 0)) {
              throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
            }
            parts.push(view.slice());
            bufferedBytes = total;
            break;
          }
          const segment = view.subarray(0, nl);
          if (bufferedBytes + segment.byteLength > maxLineBytes + 1) {
            throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
          }
          const rawBytes = parts.length === 0 ? segment : takeBytes(segment);
          const stripped = stripCR(rawBytes);
          if (stripped.byteLength > maxLineBytes) {
            throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
          }
          view = view.subarray(nl + 1);
          const line = this.#decoder.decode(stripped);
          if (line.trim() !== "") {
            yield line;
          }
        }
      }
      if (bufferedBytes > 0) {
        const stripped = stripCR(takeBytes());
        if (stripped.byteLength > maxLineBytes) {
          throw new Error(`ACP stream line exceeded ${maxLineBytes} bytes`);
        }
        const tail = this.#decoder.decode(stripped).trim();
        if (tail !== "") {
          yield tail;
        }
      }
    } finally {
      await this.close();
    }
  }

  async close(): Promise<void> {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#closeController.abort(new Error("ACP stream is closed"));
    await this.stream
      .close({ signal: AbortSignal.timeout(STREAM_CLOSE_TIMEOUT_MS) })
      .catch(() => this.stream.abort(new Error("ACP stream closed")));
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
  const timeoutSignal = AbortSignal.timeout(AUTH_HANDSHAKE_TIMEOUT_MS);
  const signal = options.signal ? AbortSignal.any([options.signal, timeoutSignal]) : timeoutSignal;
  const stream = await conn.newStream(ACP_PROTOCOL, { signal, runOnLimitedConnection: true });
  let rawStream: Stream;
  let provider: VerifiedBiscuit;
  try {
    const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
    await auth.write(frame, { signal });
    const resp = decodeAuthResponse((await auth.read({ signal })).subarray());
    rawStream = auth.unwrap();
    if (!resp.success) {
      throw new AuthRejectedError(conn.remotePeer.toString(), resp.error || "no reason given");
    }
    provider = await verifyPeerBiscuit(resp.biscuit, conn.remotePeer.toString(), trustedKeys);
    requireRole(provider, ROLE_NODE);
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
  return new ACPStream(rawStream, provider);
}
