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

// Native ACP (Agent Client Protocol) client for Agent Mesh:
//   - Primary transport: /mesh/acp/1.0.0 bidirectional varint-framed protobuf
//     stream (AuthFrame -> AuthResponse -> ACPStreamClientFrame/ServerFrame).
//   - Automatic fallback: HTTP+SSE over /libp2p-http (session.fetch()), strictly
//     on unsupported-protocol negotiation errors only.
//   - Includes createACPUITransport() for drop-in use with forked acp-ui apps.

import { create, fromBinary, fromJson, toBinary, toJson, type JsonValue } from "@bufbuild/protobuf";
import type { Connection, Stream } from "@libp2p/interface";
import { lpStream } from "@libp2p/utils";
import { ACP_PROTOCOL, AUTH_HANDSHAKE_TIMEOUT_MS, AuthRejectedError, MAX_AUTH_FRAME_BYTES } from "./auth.ts";
import { BiscuitVerificationError, requirePublish, requireRole, verifyPeerBiscuit, type VerifiedBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { decodeAuthFrame, decodeAuthResponse } from "./credential.ts";
import { meshURL } from "./libp2p-http.ts";
import { requireEgressLabels, requireLabels } from "./mcp.ts";
import {
  ACPAttachRequestSchema,
  ACPCancelTurnRequestSchema,
  ACPCloseSessionRequestSchema,
  ACPCreateSessionRequestSchema,
  ACPCreateSessionResponseSchema,
  ACPEventKind,
  ACPEventSchema,
  ACPGetInfoRequestSchema,
  ACPGetUsageRequestSchema,
  ACPPermissionResolvedSchema,
  ACPPingSchema,
  ACPResolvePermissionRequestSchema,
  ACPRPCRequestSchema,
  ACPRPCResponseSchema,
  ACPServiceInfoResponseSchema,
  ACPSessionSummarySchema,
  ACPSetSessionRouteRequestSchema,
  ACPStreamClientFrameSchema,
  ACPStreamServerFrameSchema,
  GatewayMode,
  GatewayStatsResponseSchema,
  type ACPCreateSessionResponse,
  type ACPEvent,
  type ACPPermissionResolved,
  type ACPServiceInfoResponse,
  type ACPSessionSummary,
  type ACPStreamClientFrame,
  type ACPStreamServerFrame,
  type GatewayStatsResponse,
} from "./gen/agentmesh_pb.ts";

/** Maximum varint-prefixed protobuf frame size on /mesh/acp/1.0.0 (8 MiB). */
export const MAX_ACP_FRAME_BYTES = 8 * 1024 * 1024;
/** Header name for optional pairing code on the HTTP+SSE fallback. */
export const HEADER_ACP_PAIR_CODE = "X-AgentMesh-Pair-Code";

const ACP_UI_PERM_PREFIX = "agentmesh_perm:";
const DEFAULT_CALL_TIMEOUT_MS = 30_000;
const CREATE_SESSION_TIMEOUT_MS = 60_000;

export interface ACPOptions {
  /** Preferred transport: "auto" tries /mesh/acp/1.0.0 then falls back to HTTP+SSE. */
  transport?: "auto" | "stream" | "http";
  /** Optional one-time pairing code when the remote box requires it. */
  pairCode?: string;
  /** Labels the remote ACP host's Biscuit must attest. */
  requiredLabels?: Record<string, string>;
  /** Abort signal bounding initial connect/handshake. */
  signal?: AbortSignal;
  /** Synced mesh policy rules (set by MeshSession.openACP). */
  policyRules?: readonly string[];
}

export interface CreateACPSessionOptions {
  agentId?: string;
  cwd?: string;
  title?: string;
  gatewayMode?: GatewayMode;
  pinnedProvider?: string;
  pinnedModel?: string;
}

export interface SetACPRouteOptions {
  sessionId: string;
  mode?: GatewayMode;
  activeProvider?: string;
  activeModel?: string;
  clearOverride?: boolean;
}

export interface ACPAttachHandle {
  session: ACPSessionSummary;
  replayedThroughSeq: bigint;
  initializeResultJson?: string;
  sessionNewResultJson?: string;
  unsubscribe(): void;
}

export interface ACPTransport {
  readonly mode: "stream" | "http";
  readonly closed: boolean;
  readonly provider?: VerifiedBiscuit;
  getInfo(signal?: AbortSignal): Promise<ACPServiceInfoResponse>;
  getUsage(window?: string, signal?: AbortSignal): Promise<GatewayStatsResponse>;
  createSession(opts: CreateACPSessionOptions, signal?: AbortSignal): Promise<ACPCreateSessionResponse>;
  attachSession(
    sessionId: string,
    afterSeq: bigint | number,
    onEvent: (event: ACPEvent) => void,
    signal?: AbortSignal,
  ): Promise<ACPAttachHandle>;
  sendRPC(sessionId: string, payload: unknown, signal?: AbortSignal): Promise<unknown>;
  resolvePermission(
    sessionId: string,
    permissionId: string,
    optionId: string,
    cancelled?: boolean,
    signal?: AbortSignal,
  ): Promise<ACPPermissionResolved>;
  cancelTurn(sessionId: string, signal?: AbortSignal): Promise<void>;
  setRoute(opts: SetACPRouteOptions, signal?: AbortSignal): Promise<ACPSessionSummary>;
  closeSession(sessionId: string, signal?: AbortSignal): Promise<void>;
  close(): Promise<void>;
}

export function normalizeACPServiceTarget(serviceNameOrURI: string): string {
  const trimmed = serviceNameOrURI.trim();
  if (trimmed === "") {
    throw new Error("ACP service name is required");
  }
  if (trimmed.startsWith("acp://")) {
    return trimmed;
  }
  if (trimmed.includes("://")) {
    throw new Error(`expected acp://<name> service target, got ${JSON.stringify(serviceNameOrURI)}`);
  }
  return `acp://${trimmed}`;
}

/**
 * Returns true only when err indicates that the remote libp2p peer does not
 * support /mesh/acp/1.0.0 protocol negotiation (safe to try HTTP+SSE fallback).
 */
export function isUnsupportedProtocolError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as { code?: unknown }).code;
  if (err.name === "UnsupportedProtocolError" || code === "ERR_UNSUPPORTED_PROTOCOL") {
    return true;
  }
  const msg = err.message.toLowerCase();
  return msg.includes("protocol selection failed") || msg.includes("protocols not supported") || msg.includes("unsupported protocol");
}

/**
 * Opens the primary /mesh/acp/1.0.0 bidirectional protobuf stream, runs the
 * mutual Biscuit AuthFrame/AuthResponse handshake, and returns an ACPStreamTransport.
 */
export async function openACPStream(
  conn: Connection,
  frame: Uint8Array,
  trustedKeys: Uint8Array[],
  options: ACPOptions = {},
  egressRequireLabels?: Record<string, string>,
): Promise<ACPStreamTransport> {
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
  return new ACPStreamTransport(stream, provider, options.pairCode);
}

/**
 * Bidirectional protobuf stream client over /mesh/acp/1.0.0.
 */
export class ACPStreamTransport implements ACPTransport {
  readonly mode = "stream" as const;
  readonly provider: VerifiedBiscuit;
  readonly #stream: Stream;
  readonly #lp: ReturnType<typeof lpStream>;
  readonly #pending = new Map<string, { resolve: (f: ACPStreamServerFrame) => void; reject: (err: Error) => void }>();
  readonly #listeners = new Map<string, Set<(ev: ACPEvent) => void>>();
  #writeChain: Promise<void> = Promise.resolve();
  #nextReq = 1;
  #pairCode: string;
  #pairCodeSent = false;
  #closed = false;

  constructor(stream: Stream, provider: VerifiedBiscuit, pairCode = "") {
    this.#stream = stream;
    this.provider = provider;
    this.#pairCode = pairCode;
    this.#lp = lpStream(stream, { maxDataLength: MAX_ACP_FRAME_BYTES });
    void this.#readLoop();
  }

  get closed(): boolean {
    return this.#closed;
  }

  #rejectAllPending(error: Error): void {
    const waiters = [...this.#pending.values()];
    this.#pending.clear();
    for (const waiter of waiters) {
      waiter.reject(error);
    }
  }

  async #readLoop(): Promise<void> {
    try {
      while (!this.#closed) {
        const raw = await this.#lp.read();
        const frame = fromBinary(ACPStreamServerFrameSchema, raw.subarray());
        if (frame.payload.case === "event") {
          const ev = frame.payload.value;
          const set = this.#listeners.get(ev.sessionId);
          if (set) {
            for (const fn of set) {
              try {
                fn(ev);
              } catch {
                // Keep stream alive if a UI listener throws.
              }
            }
          }
          continue;
        }
        const waiter = this.#pending.get(frame.requestId);
        if (waiter) {
          this.#pending.delete(frame.requestId);
          if (frame.payload.case === "error") {
            waiter.reject(new Error(`${frame.payload.value.code}: ${frame.payload.value.message}`));
          } else {
            waiter.resolve(frame);
          }
        }
      }
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      this.#rejectAllPending(error);
    } finally {
      this.#closed = true;
      this.#rejectAllPending(new Error("ACP stream closed"));
    }
  }

  async #call(
    payload: ACPStreamClientFrame["payload"],
    signal?: AbortSignal,
    timeoutMs: number | null = DEFAULT_CALL_TIMEOUT_MS,
  ): Promise<ACPStreamServerFrame> {
    if (this.#closed) {
      throw new Error("ACP stream is closed");
    }
    const requestId = `req_${this.#nextReq++}`;
    const pairCode = !this.#pairCodeSent && this.#pairCode !== "" ? this.#pairCode : "";
    const msg = create(ACPStreamClientFrameSchema, { requestId, pairCode, payload });
    const bytes = toBinary(ACPStreamClientFrameSchema, msg);

    const response = new Promise<ACPStreamServerFrame>((resolve, reject) => {
      const timeout =
        signal === undefined && timeoutMs !== null
          ? setTimeout(() => {
              if (this.#pending.delete(requestId)) {
                reject(new Error(`ACP stream call ${requestId} timed out`));
              }
            }, timeoutMs)
          : undefined;
      const onAbort = () => {
        if (this.#pending.delete(requestId)) {
          if (timeout !== undefined) clearTimeout(timeout);
          reject(signal?.reason instanceof Error ? signal.reason : new Error("ACP stream call aborted"));
        }
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.#pending.set(requestId, {
        resolve: (f) => {
          if (timeout !== undefined) clearTimeout(timeout);
          signal?.removeEventListener("abort", onAbort);
          resolve(f);
        },
        reject: (err) => {
          if (timeout !== undefined) clearTimeout(timeout);
          signal?.removeEventListener("abort", onAbort);
          reject(err);
        },
      });
    });
    // Prevent unhandled rejection if write throws before awaiting response.
    response.catch(() => {});

    const write = this.#writeChain.then(() => this.#lp.write(bytes, signal ? { signal } : undefined));
    this.#writeChain = write.catch(() => {});
    try {
      await write;
    } catch (err) {
      const writeErr = err instanceof Error ? err : new Error(String(err));
      const waiter = this.#pending.get(requestId);
      if (waiter) {
        this.#pending.delete(requestId);
        waiter.reject(writeErr);
      }
      throw writeErr;
    }

    const frame = await response;
    if (pairCode !== "") {
      this.#pairCodeSent = true;
    }
    return frame;
  }

  async ping(signal?: AbortSignal): Promise<void> {
    await this.#call({ case: "ping", value: create(ACPPingSchema, {}) }, signal);
  }

  async getInfo(signal?: AbortSignal): Promise<ACPServiceInfoResponse> {
    const frame = await this.#call({ case: "getInfo", value: create(ACPGetInfoRequestSchema, {}) }, signal);
    if (frame.payload.case !== "info") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for getInfo`);
    }
    return frame.payload.value;
  }

  async getUsage(window = "24h", signal?: AbortSignal): Promise<GatewayStatsResponse> {
    const frame = await this.#call({ case: "getUsage", value: create(ACPGetUsageRequestSchema, { window }) }, signal);
    if (frame.payload.case !== "usage") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for getUsage`);
    }
    return frame.payload.value;
  }

  async createSession(opts: CreateACPSessionOptions, signal?: AbortSignal): Promise<ACPCreateSessionResponse> {
    const req = create(ACPCreateSessionRequestSchema, {
      agentId: opts.agentId ?? "",
      cwd: opts.cwd ?? "",
      title: opts.title ?? "",
      gatewayMode: opts.gatewayMode ?? GatewayMode.UNSPECIFIED,
      pinnedProvider: opts.pinnedProvider ?? "",
      pinnedModel: opts.pinnedModel ?? "",
    });
    const frame = await this.#call({ case: "createSession", value: req }, signal, CREATE_SESSION_TIMEOUT_MS);
    if (frame.payload.case !== "sessionCreated") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for createSession`);
    }
    return frame.payload.value;
  }

  async attachSession(
    sessionId: string,
    afterSeq: bigint | number,
    onEvent: (event: ACPEvent) => void,
    signal?: AbortSignal,
  ): Promise<ACPAttachHandle> {
    let set = this.#listeners.get(sessionId);
    if (!set) {
      set = new Set();
      this.#listeners.set(sessionId, set);
    }
    set.add(onEvent);
    try {
      let cursor = typeof afterSeq === "bigint" ? afterSeq : BigInt(afterSeq);
      let ack:
        | {
            session: ACPSessionSummary;
            replayedThroughSeq: bigint;
            hasMore: boolean;
            initializeResultJson: string;
            sessionNewResultJson: string;
          }
        | undefined;

      // Paginate until hasMore is false so sessions with >1000 events never drop history.
      for (let page = 0; page < 100; page++) {
        const req = create(ACPAttachRequestSchema, { sessionId, afterSeq: cursor });
        const frame = await this.#call({ case: "attach", value: req }, signal);
        if (frame.payload.case !== "attached" || !frame.payload.value.session) {
          throw new Error(`unexpected ACP frame ${frame.payload.case} for attach`);
        }
        ack = {
          session: frame.payload.value.session,
          replayedThroughSeq: frame.payload.value.replayedThroughSeq,
          hasMore: frame.payload.value.hasMore,
          initializeResultJson: frame.payload.value.initializeResultJson,
          sessionNewResultJson: frame.payload.value.sessionNewResultJson,
        };
        if (!ack.hasMore || ack.replayedThroughSeq <= cursor) {
          break;
        }
        cursor = ack.replayedThroughSeq;
      }

      if (!ack) {
        throw new Error("attach returned no acknowledgement");
      }
      return {
        session: ack.session,
        replayedThroughSeq: ack.replayedThroughSeq,
        initializeResultJson: ack.initializeResultJson,
        sessionNewResultJson: ack.sessionNewResultJson,
        unsubscribe: () => {
          this.#listeners.get(sessionId)?.delete(onEvent);
        },
      };
    } catch (err) {
      set.delete(onEvent);
      throw err;
    }
  }

  async sendRPC(sessionId: string, payload: unknown, signal?: AbortSignal): Promise<unknown> {
    const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
    const req = create(ACPRPCRequestSchema, {
      sessionId,
      jsonrpcPayload: new TextEncoder().encode(raw),
    });
    // Coding-agent session/prompt turns routinely run for minutes (builds, tests,
    // waiting for permission approval), so exempt RPC from the 30s control timeout.
    const frame = await this.#call({ case: "rpc", value: req }, signal, null);
    if (frame.payload.case !== "rpcResponse") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for rpc`);
    }
    const resp = frame.payload.value;
    if (resp.errorMessage !== "") {
      throw new Error(resp.errorMessage);
    }
    if (resp.jsonrpcPayload.length === 0) {
      return undefined;
    }
    return JSON.parse(new TextDecoder().decode(resp.jsonrpcPayload));
  }

  async resolvePermission(
    sessionId: string,
    permissionId: string,
    optionId: string,
    cancelled = false,
    signal?: AbortSignal,
  ): Promise<ACPPermissionResolved> {
    const req = create(ACPResolvePermissionRequestSchema, {
      sessionId,
      permissionId,
      optionId,
      cancelled,
    });
    const frame = await this.#call({ case: "resolvePermission", value: req }, signal);
    if (frame.payload.case !== "permissionResolved") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for resolvePermission`);
    }
    return frame.payload.value;
  }

  async cancelTurn(sessionId: string, signal?: AbortSignal): Promise<void> {
    await this.#call({ case: "cancelTurn", value: create(ACPCancelTurnRequestSchema, { sessionId }) }, signal);
  }

  async setRoute(opts: SetACPRouteOptions, signal?: AbortSignal): Promise<ACPSessionSummary> {
    const req = create(ACPSetSessionRouteRequestSchema, {
      sessionId: opts.sessionId,
      mode: opts.mode ?? GatewayMode.UNSPECIFIED,
      activeProvider: opts.activeProvider ?? "",
      activeModel: opts.activeModel ?? "",
      clearOverride: opts.clearOverride ?? false,
    });
    const frame = await this.#call({ case: "setRoute", value: req }, signal);
    if (frame.payload.case !== "sessionUpdated") {
      throw new Error(`unexpected ACP frame ${frame.payload.case} for setRoute`);
    }
    return frame.payload.value;
  }

  async closeSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    await this.#call({ case: "closeSession", value: create(ACPCloseSessionRequestSchema, { sessionId }) }, signal);
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#listeners.clear();
    this.#rejectAllPending(new Error("ACP stream closed"));
    await this.#stream.close().catch(() => this.#stream.abort(new Error("acp stream close failed")));
  }
}

/**
 * HTTP+SSE fallback client over /libp2p-http using session.fetch().
 */
export class ACPHTTPTransport implements ACPTransport {
  readonly mode = "http" as const;
  readonly provider?: VerifiedBiscuit;
  readonly #fetchImpl: typeof fetch;
  readonly #peerId: string;
  readonly #targetService: string;
  readonly #pairCode: string;
  readonly #controllers = new Set<AbortController>();
  #closed = false;

  constructor(fetchImpl: typeof fetch, peerId: string, targetService: string, pairCode = "", provider?: VerifiedBiscuit) {
    this.#fetchImpl = fetchImpl;
    this.#peerId = peerId;
    this.#targetService = normalizeACPServiceTarget(targetService);
    this.#pairCode = pairCode;
    if (provider !== undefined) {
      this.provider = provider;
    }
  }

  get closed(): boolean {
    return this.#closed;
  }

  #url(path: string): string {
    return meshURL(this.#peerId, this.#targetService, path);
  }

  #headers(extra: Record<string, string> = {}): Record<string, string> {
    const out: Record<string, string> = { ...extra };
    if (this.#pairCode !== "") {
      out[HEADER_ACP_PAIR_CODE] = this.#pairCode;
    }
    return out;
  }

  async #jsonFetch(path: string, init: RequestInit = {}): Promise<JsonValue> {
    const res = await this.#fetchImpl(this.#url(path), {
      ...init,
      headers: this.#headers((init.headers as Record<string, string> | undefined) ?? {}),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`ACP HTTP ${res.status}: ${text.trim() || res.statusText}`);
    }
    return text.trim() === "" ? {} : (JSON.parse(text) as JsonValue);
  }

  async getInfo(signal?: AbortSignal): Promise<ACPServiceInfoResponse> {
    const json = await this.#jsonFetch("/acp/v1/info", signal ? { signal } : {});
    return fromJson(ACPServiceInfoResponseSchema, json, { ignoreUnknownFields: true });
  }

  async getUsage(window = "24h", signal?: AbortSignal): Promise<GatewayStatsResponse> {
    const json = await this.#jsonFetch(`/acp/v1/usage?window=${encodeURIComponent(window)}`, signal ? { signal } : {});
    return fromJson(GatewayStatsResponseSchema, json, { ignoreUnknownFields: true });
  }

  async createSession(opts: CreateACPSessionOptions, signal?: AbortSignal): Promise<ACPCreateSessionResponse> {
    const msg = create(ACPCreateSessionRequestSchema, {
      agentId: opts.agentId ?? "",
      cwd: opts.cwd ?? "",
      title: opts.title ?? "",
      gatewayMode: opts.gatewayMode ?? GatewayMode.UNSPECIFIED,
      pinnedProvider: opts.pinnedProvider ?? "",
      pinnedModel: opts.pinnedModel ?? "",
    });
    const json = await this.#jsonFetch("/acp/v1/sessions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(toJson(ACPCreateSessionRequestSchema, msg, { useProtoFieldName: true })),
      ...(signal ? { signal } : {}),
    });
    return fromJson(ACPCreateSessionResponseSchema, json, { ignoreUnknownFields: true });
  }

  async attachSession(
    sessionId: string,
    afterSeq: bigint | number,
    onEvent: (event: ACPEvent) => void,
    signal?: AbortSignal,
  ): Promise<ACPAttachHandle> {
    const info = await this.getInfo(signal);
    const session = info.sessions.find((s) => s.sessionId === sessionId);
    if (!session) {
      throw new Error(`ACP session ${sessionId} not found`);
    }

    const ctl = new AbortController();
    this.#controllers.add(ctl);
    signal?.addEventListener("abort", () => ctl.abort(signal.reason), { once: true });

    const seqStr = String(afterSeq);
    const res = await this.#fetchImpl(this.#url(`/acp/v1/sessions/${encodeURIComponent(sessionId)}/events?after_seq=${seqStr}`), {
      method: "GET",
      headers: this.#headers({ accept: "text/event-stream" }),
      signal: ctl.signal,
    });
    if (!res.ok || !res.body) {
      this.#controllers.delete(ctl);
      throw new Error(`ACP SSE attach failed (${res.status})`);
    }

    const startSeq = typeof afterSeq === "bigint" ? afterSeq : BigInt(afterSeq);
    let maxSeq = startSeq;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    void (async () => {
      let buf = "";
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const lines = buf.split("\n");
          buf = lines.pop() ?? "";
          for (const rawLine of lines) {
            const line = rawLine.trimEnd();
            if (!line.startsWith("data:")) continue;
            const data = line.slice(5).trim();
            if (data === "") continue;
            try {
              const ev = fromJson(ACPEventSchema, JSON.parse(data) as JsonValue, { ignoreUnknownFields: true });
              if (ev.seq > maxSeq) maxSeq = ev.seq;
              onEvent(ev);
            } catch {
              // Ignore malformed SSE event line.
            }
          }
        }
      } catch {
        // Stream aborted or closed.
      } finally {
        this.#controllers.delete(ctl);
      }
    })();

    return {
      session,
      replayedThroughSeq: session.lastSeq > startSeq ? session.lastSeq : startSeq,
      unsubscribe: () => {
        ctl.abort();
        this.#controllers.delete(ctl);
      },
    };
  }

  async sendRPC(sessionId: string, payload: unknown, signal?: AbortSignal): Promise<unknown> {
    const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
    const msg = create(ACPRPCRequestSchema, {
      sessionId,
      jsonrpcPayload: new TextEncoder().encode(raw),
    });
    const json = await this.#jsonFetch(`/acp/v1/sessions/${encodeURIComponent(sessionId)}/rpc`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(toJson(ACPRPCRequestSchema, msg, { useProtoFieldName: true })),
      ...(signal ? { signal } : {}),
    });
    const resp = fromJson(ACPRPCResponseSchema, json, { ignoreUnknownFields: true });
    if (resp.errorMessage !== "") {
      throw new Error(resp.errorMessage);
    }
    if (resp.jsonrpcPayload.length === 0) return undefined;
    return JSON.parse(new TextDecoder().decode(resp.jsonrpcPayload));
  }

  async resolvePermission(
    sessionId: string,
    permissionId: string,
    optionId: string,
    cancelled = false,
    signal?: AbortSignal,
  ): Promise<ACPPermissionResolved> {
    const msg = create(ACPResolvePermissionRequestSchema, {
      sessionId,
      permissionId,
      optionId,
      cancelled,
    });
    const json = await this.#jsonFetch(
      `/acp/v1/sessions/${encodeURIComponent(sessionId)}/permissions/${encodeURIComponent(permissionId)}`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(toJson(ACPResolvePermissionRequestSchema, msg, { useProtoFieldName: true })),
        ...(signal ? { signal } : {}),
      },
    );
    return fromJson(ACPPermissionResolvedSchema, json, { ignoreUnknownFields: true });
  }

  async cancelTurn(sessionId: string, signal?: AbortSignal): Promise<void> {
    await this.#jsonFetch(`/acp/v1/sessions/${encodeURIComponent(sessionId)}/cancel`, {
      method: "POST",
      ...(signal ? { signal } : {}),
    });
  }

  async setRoute(opts: SetACPRouteOptions, signal?: AbortSignal): Promise<ACPSessionSummary> {
    const msg = create(ACPSetSessionRouteRequestSchema, {
      sessionId: opts.sessionId,
      mode: opts.mode ?? GatewayMode.UNSPECIFIED,
      activeProvider: opts.activeProvider ?? "",
      activeModel: opts.activeModel ?? "",
      clearOverride: opts.clearOverride ?? false,
    });
    const json = await this.#jsonFetch(`/acp/v1/sessions/${encodeURIComponent(opts.sessionId)}/route`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(toJson(ACPSetSessionRouteRequestSchema, msg, { useProtoFieldName: true })),
      ...(signal ? { signal } : {}),
    });
    return fromJson(ACPSessionSummarySchema, json, { ignoreUnknownFields: true });
  }

  async closeSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    await this.#jsonFetch(`/acp/v1/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE",
      ...(signal ? { signal } : {}),
    });
  }

  async close(): Promise<void> {
    this.#closed = true;
    for (const ctl of this.#controllers) {
      ctl.abort();
    }
    this.#controllers.clear();
  }
}

/**
 * High-level ACP client wrapping either /mesh/acp/1.0.0 stream or HTTP+SSE
 * fallback, with ergonomic sendPrompt(), getUsage(), and event replay helpers.
 */
export class ACPClient {
  readonly transport: ACPTransport;
  readonly peerId: string;
  readonly targetService: string;
  #promptCounter = 1;

  constructor(transport: ACPTransport, peerId: string, targetService: string) {
    this.transport = transport;
    this.peerId = peerId;
    this.targetService = normalizeACPServiceTarget(targetService);
  }

  get mode(): "stream" | "http" {
    return this.transport.mode;
  }

  get closed(): boolean {
    return this.transport.closed;
  }

  getInfo(signal?: AbortSignal): Promise<ACPServiceInfoResponse> {
    return this.transport.getInfo(signal);
  }

  getUsage(window = "24h", signal?: AbortSignal): Promise<GatewayStatsResponse> {
    return this.transport.getUsage(window, signal);
  }

  createSession(opts: CreateACPSessionOptions = {}, signal?: AbortSignal): Promise<ACPCreateSessionResponse> {
    return this.transport.createSession(opts, signal);
  }

  attachSession(
    sessionId: string,
    afterSeq: bigint | number,
    onEvent: (event: ACPEvent) => void,
    signal?: AbortSignal,
  ): Promise<ACPAttachHandle> {
    return this.transport.attachSession(sessionId, afterSeq, onEvent, signal);
  }

  sendRPC(sessionId: string, payload: unknown, signal?: AbortSignal): Promise<unknown> {
    return this.transport.sendRPC(sessionId, payload, signal);
  }

  sendPrompt(sessionId: string, text: string, signal?: AbortSignal): Promise<unknown> {
    const id = `prompt_${this.#promptCounter++}`;
    return this.sendRPC(
      sessionId,
      {
        jsonrpc: "2.0",
        id,
        method: "session/prompt",
        params: {
          sessionId,
          prompt: [{ type: "text", text }],
        },
      },
      signal,
    );
  }

  resolvePermission(
    sessionId: string,
    permissionId: string,
    optionId: string,
    cancelled = false,
    signal?: AbortSignal,
  ): Promise<ACPPermissionResolved> {
    return this.transport.resolvePermission(sessionId, permissionId, optionId, cancelled, signal);
  }

  cancelTurn(sessionId: string, signal?: AbortSignal): Promise<void> {
    return this.transport.cancelTurn(sessionId, signal);
  }

  setRoute(opts: SetACPRouteOptions, signal?: AbortSignal): Promise<ACPSessionSummary> {
    return this.transport.setRoute(opts, signal);
  }

  closeSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    return this.transport.closeSession(sessionId, signal);
  }

  close(): Promise<void> {
    return this.transport.close();
  }
}

/**
 * WebSocket-like JSON-RPC transport adapter so forked acp-ui web apps can swap
 * their local WebSocket connection to an encrypted Agent Mesh ACP session in
 * one line, while keeping durable after_seq replay and permission approval.
 */
export interface ACPUITransport {
  readonly CONNECTING: 0;
  readonly OPEN: 1;
  readonly CLOSING: 2;
  readonly CLOSED: 3;
  readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent<string>) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: Event) => void) | null;
  addEventListener(type: "open" | "message" | "error" | "close", listener: (ev: Event) => void): void;
  removeEventListener(type: "open" | "message" | "error" | "close", listener: (ev: Event) => void): void;
  send(data: string | Record<string, unknown>): void;
  close(): void;
}

function rewriteSessionIdJSON(raw: string, sessionId: string): string {
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>;
    const params = obj.params;
    if (params !== null && typeof params === "object" && !Array.isArray(params)) {
      (params as Record<string, unknown>).sessionId = sessionId;
      return JSON.stringify(obj);
    }
  } catch {
    // Return raw payload if not JSON object.
  }
  return raw;
}

function extractUserPromptText(raw: string): string {
  try {
    const obj = JSON.parse(raw) as { params?: { prompt?: Array<{ text?: string }> } };
    const blocks = obj.params?.prompt;
    if (!Array.isArray(blocks)) return "";
    return blocks
      .map((b) => (typeof b?.text === "string" ? b.text : ""))
      .filter(Boolean)
      .join("\n");
  } catch {
    return "";
  }
}

function buildPermissionParams(sessionId: string, p: NonNullable<ACPEvent["permission"]>): Record<string, unknown> {
  if (p.rawParamsJson) {
    try {
      const parsed = JSON.parse(p.rawParamsJson) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return { ...parsed, sessionId };
      }
    } catch {
      // Fall back to structured fields.
    }
  }
  const params: Record<string, unknown> = { sessionId };
  if (p.toolCallJson) {
    try {
      params.toolCall = JSON.parse(p.toolCallJson);
    } catch {
      // ignore
    }
  }
  if (p.optionsJson) {
    try {
      params.options = JSON.parse(p.optionsJson);
    } catch {
      // ignore
    }
  }
  return params;
}

export function createACPUITransport(
  client: ACPClient,
  sessionId: string,
  options: { afterSeq?: bigint | number } = {},
): ACPUITransport {
  let handle: ACPAttachHandle | undefined;
  let closed = false;
  let opened = false;
  let replayCutoffSeq = 0n;
  let pendingAtAttach: Set<string> | undefined;
  const bufferedEvents: ACPEvent[] = [];
  const openPermIds = new Set<string>();
  const resolvedPermIds = new Set<string>();
  const listeners: Record<"open" | "message" | "error" | "close", Set<(ev: Event) => void>> = {
    open: new Set(),
    message: new Set(),
    error: new Set(),
    close: new Set(),
  };
  const decoder = new TextDecoder();

  const dispatch = (type: "open" | "message" | "error" | "close", ev: Event) => {
    if (type === "open") transport.onopen?.(ev);
    else if (type === "message") transport.onmessage?.(ev as MessageEvent<string>);
    else if (type === "error") transport.onerror?.(ev);
    else if (type === "close") transport.onclose?.(ev);
    for (const fn of listeners[type]) {
      try {
        fn(ev);
      } catch {
        // Keep transport alive if a listener throws.
      }
    }
  };

  const emitMessage = (payload: string) => {
    if (closed) return;
    dispatch("message", new MessageEvent("message", { data: payload }));
  };

  const emitPermissionRequest = (p: NonNullable<ACPEvent["permission"]>) => {
    if (openPermIds.has(p.permissionId) || resolvedPermIds.has(p.permissionId)) return;
    openPermIds.add(p.permissionId);
    emitMessage(
      JSON.stringify({
        jsonrpc: "2.0",
        id: ACP_UI_PERM_PREFIX + p.permissionId,
        method: "session/request_permission",
        params: buildPermissionParams(sessionId, p),
      }),
    );
  };

  const emitACPEvent = (ev: ACPEvent) => {
    const isHistorical = replayCutoffSeq > 0n && ev.seq > 0n && ev.seq <= replayCutoffSeq;
    if (ev.kind === ACPEventKind.ACP_EVENT_KIND_USER_PROMPT && ev.jsonrpcPayload.length > 0) {
      const text = extractUserPromptText(decoder.decode(ev.jsonrpcPayload));
      if (text !== "") {
        emitMessage(
          JSON.stringify({
            jsonrpc: "2.0",
            method: "session/update",
            params: {
              sessionId,
              update: {
                sessionUpdate: "user_message_chunk",
                content: { type: "text", text },
              },
            },
          }),
        );
      }
    } else if (ev.kind === ACPEventKind.ACP_EVENT_KIND_SESSION_UPDATE && ev.jsonrpcPayload.length > 0) {
      emitMessage(rewriteSessionIdJSON(decoder.decode(ev.jsonrpcPayload), sessionId));
    } else if (ev.kind === ACPEventKind.ACP_EVENT_KIND_PERMISSION_REQUESTED && ev.permission) {
      if (isHistorical && pendingAtAttach && !pendingAtAttach.has(ev.permission.permissionId)) {
        return;
      }
      emitPermissionRequest(ev.permission);
    } else if (ev.kind === ACPEventKind.ACP_EVENT_KIND_PERMISSION_RESOLVED && ev.permission) {
      resolvedPermIds.add(ev.permission.permissionId);
      if (openPermIds.delete(ev.permission.permissionId)) {
        emitMessage(
          JSON.stringify({
            jsonrpc: "2.0",
            method: "$/cancel_request",
            params: { id: ACP_UI_PERM_PREFIX + ev.permission.permissionId },
          }),
        );
      }
    }
  };

  const transport: ACPUITransport = {
    CONNECTING: 0,
    OPEN: 1,
    CLOSING: 2,
    CLOSED: 3,
    readyState: 0,
    onopen: null,
    onmessage: null,
    onerror: null,
    onclose: null,
    addEventListener(type, listener) {
      listeners[type]?.add(listener);
    },
    removeEventListener(type, listener) {
      listeners[type]?.delete(listener);
    },
    send(data) {
      if (closed) return;
      const obj = typeof data === "string" ? (JSON.parse(data) as Record<string, unknown>) : data;
      const id = obj.id;
      const method = obj.method;

      // Client response to a forwarded session/request_permission prompt.
      if (method === undefined && typeof id === "string" && id.startsWith(ACP_UI_PERM_PREFIX)) {
        const permId = id.slice(ACP_UI_PERM_PREFIX.length);
        openPermIds.delete(permId);
        resolvedPermIds.add(permId);
        const result = obj.result as { outcome?: { outcome?: string; optionId?: string } } | undefined;
        const outcome = result?.outcome;
        const cancelled = obj.error !== undefined || outcome?.outcome === "cancelled" || !outcome?.optionId;
        void client
          .resolvePermission(sessionId, permId, outcome?.optionId ?? "", cancelled)
          .catch(() => dispatch("error", new Event("error")));
        return;
      }

      if (method === "$/ping") {
        if (id !== undefined) {
          emitMessage(JSON.stringify({ jsonrpc: "2.0", id, result: {} }));
        }
        return;
      }

      if (method === "initialize") {
        let result: Record<string, unknown> = { protocolVersion: 1, agentCapabilities: { loadSession: true } };
        if (handle?.initializeResultJson) {
          try {
            const parsed = JSON.parse(handle.initializeResultJson) as Record<string, unknown>;
            if (parsed && typeof parsed === "object") {
              result = { ...parsed, agentCapabilities: { ...(parsed.agentCapabilities as object | undefined), loadSession: true } };
            }
          } catch {
            // use default
          }
        }
        emitMessage(JSON.stringify({ jsonrpc: "2.0", id, result }));
        return;
      }
      if (method === "session/new" || method === "session/load") {
        let result: Record<string, unknown> = { sessionId };
        if (handle?.sessionNewResultJson) {
          try {
            const parsed = JSON.parse(handle.sessionNewResultJson) as Record<string, unknown>;
            if (parsed && typeof parsed === "object") {
              result = { ...parsed, sessionId };
            }
          } catch {
            // use default
          }
        }
        emitMessage(JSON.stringify({ jsonrpc: "2.0", id, result }));
        return;
      }
      if (method === "session/cancel") {
        void client.cancelTurn(sessionId).catch(() => dispatch("error", new Event("error")));
        return;
      }

      void client
        .sendRPC(sessionId, obj)
        .then((resp) => {
          if (resp !== undefined) {
            emitMessage(JSON.stringify(resp));
          }
        })
        .catch((err) => {
          if (id !== undefined) {
            emitMessage(
              JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
              }),
            );
          }
        });
    },
    close() {
      if (closed) return;
      closed = true;
      transport.readyState = 3;
      handle?.unsubscribe();
      dispatch("close", new Event("close"));
    },
  };

  void client
    .attachSession(sessionId, options.afterSeq ?? 0n, (ev) => {
      if (!opened) {
        bufferedEvents.push(ev);
        return;
      }
      emitACPEvent(ev);
    })
    .then((h) => {
      if (closed) {
        h.unsubscribe();
        return;
      }
      handle = h;
      replayCutoffSeq = h.replayedThroughSeq > h.session.lastSeq ? h.replayedThroughSeq : h.session.lastSeq;
      pendingAtAttach = new Set(h.session.pendingPermissions.map((p) => p.permissionId));
      opened = true;
      transport.readyState = 1;
      dispatch("open", new Event("open"));

      for (const ev of bufferedEvents) {
        emitACPEvent(ev);
      }
      bufferedEvents.length = 0;
      for (const p of h.session.pendingPermissions) {
        emitPermissionRequest(p);
      }
    })
    .catch(() => {
      transport.readyState = 3;
      dispatch("error", new Event("error"));
      dispatch("close", new Event("close"));
    });

  return transport;
}
