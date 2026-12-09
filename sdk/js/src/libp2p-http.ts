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

// The /libp2p-http protocol (go-libp2p-http): the client that calls inference
// and A2A services on the mesh. Requests and responses are framed by the
// codec in http1.ts on the libp2p stream itself, so bodies stream, an A2A
// message/stream (SSE) works, and none of it needs Node: a member in a
// browser calls the same way.

import type { Connection } from "@libp2p/interface";
import { toBase64 } from "./bytes.ts";
import { ByteReader, HTTPParseError, bodyStream, encodeRequestHead, readResponseHead, responseBodyFraming, sendAll, streamSource } from "./http1.ts";
import { canonicalPeerId } from "./identity.ts";

/** go-libp2p-http's protocol: plain HTTP/1.1 on a stream, one request per stream. */
export const HTTP_PROTOCOL = "/libp2p-http";

/** Headers of the mesh HTTP datapath (api/network.go). */
export const HEADER_MESH_BISCUIT = "x-mesh-biscuit";
export const HEADER_PEER_ID = "x-peer-id";

/**
 * The path prefix of a mesh URL, http://mesh/mesh/<peer-id>/<type>/<name>/<path>:
 * the shape of agentmesh-node's egress proxy and of an agent card rewritten for the
 * mesh, by agentmesh-node or by this SDK. The host is ignored; the peer ID is in the
 * path because URL parsers lowercase the host and a peer ID is case-sensitive.
 */
export const MESH_PATH_PREFIX = "/mesh/";

/** The well-known agent card location (A2A spec / RFC 8615). */
export const AGENT_CARD_PATH = ".well-known/agent-card.json";

const MAX_AGENT_CARD_BYTES = 1 << 20;

/** Largest response body httpRequestOverStream reads whole. */
const MAX_RESPONSE_BODY_BYTES = 8 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 60_000;
const STREAM_CLOSE_TIMEOUT_MS = 2_000;
/**
 * Informational (1xx) heads a mesh fetch reads before the final response.
 * A server sends a 100 Continue, a 103 Early Hints, a few 102 Processing;
 * a peer that keeps sending them never answers and is cut off.
 */
const MAX_INFORMATIONAL_RESPONSES = 10;

/** The request target for a service on a peer: /<type>/<name>/<path>. */
export function meshHTTPTarget(targetService: string, path = ""): string {
  const m = /^(inference|a2a|mcp|egress|acp):\/\/(.+)$/.exec(targetService);
  if (m === null) {
    throw new Error(`service target must look like inference://<name>, got ${JSON.stringify(targetService)}`);
  }
  if (path === "") {
    return `/${m[1]}/${m[2]}`;
  }
  return `/${m[1]}/${m[2]}${path.startsWith("/") ? path : "/" + path}`;
}

/**
 * The URL a fetch bound to a session (session.fetch()) takes for a service
 * on a peer: http://mesh/mesh/<peer-id>/<type>/<name>/<path>.
 */
export function meshURL(peerId: string, targetService: string, path = ""): string {
  return "http://mesh" + MESH_PATH_PREFIX + canonicalPeerId(peerId) + meshHTTPTarget(targetService, path);
}

/** (peer ID, request target) of a mesh URL; the target is what the peer's /libp2p-http takes. */
export function splitMeshURL(url: URL): { peerId: string; target: string } {
  if (!url.pathname.startsWith(MESH_PATH_PREFIX)) {
    throw new TypeError(`a mesh URL looks like http://mesh${MESH_PATH_PREFIX}<peer-id>/<type>/<name>/..., got ${url.toString()}`);
  }
  const [peerId = "", ...rest] = url.pathname.slice(MESH_PATH_PREFIX.length).split("/");
  if (peerId === "" || rest.length < 2 || rest[0] === "" || rest[1] === "") {
    throw new TypeError(`a mesh URL names a peer, a service type and a name, got ${url.toString()}`);
  }
  return { peerId, target: "/" + rest.join("/") + url.search };
}

/** The bare service root counts too: a2a-go treats a pathful base URL as the card location. */
function agentCardService(method: string, target: string): string | undefined {
  const m = /^\/a2a\/([^/?]+)(?:\/(?:\.well-known\/agent-card\.json)?)?(?:\?.*)?$/.exec(target);
  return method === "GET" && m !== null ? `a2a://${m[1]}` : undefined;
}

/**
 * An agent card rebuilt for the mesh, as agentmesh-node's egress proxy serves it:
 * HTTP interfaces resolve under base (meshInterfaceURL), gRPC ones go, signatures no longer match.
 * Streaming stays as declared, this transport streams. The extended card does not: agentmesh-node
 * redacts it, but this transport relays it with the agent's own interface URLs, so the card
 * declares none. Throws when no interface remains.
 */
export function rewriteAgentCard(card: unknown, base: string): Record<string, unknown> {
  if (typeof card !== "object" || card === null || Array.isArray(card)) {
    throw new Error("agent card is not a JSON object");
  }
  const out = { ...(card as Record<string, unknown>) };
  delete out.signatures;
  const interfaces = Array.isArray(out.supportedInterfaces) ? (out.supportedInterfaces as unknown[]) : [];
  const kept = interfaces.filter(carriedOverHTTP).map((iface) => {
    const url = (iface as { url?: unknown }).url;
    return { ...(iface as Record<string, unknown>), url: meshInterfaceURL(base, typeof url === "string" ? url : "") };
  });
  if (kept.length === 0) {
    throw new Error("agent card advertises no supported interface the mesh can carry (JSONRPC or HTTP+JSON); is the agent serving a pre-1.0 A2A card?");
  }
  const capabilities = out.capabilities;
  if (typeof capabilities === "object" && capabilities !== null && !Array.isArray(capabilities) && "extendedAgentCard" in capabilities) {
    // Dropped rather than set false, as agentmesh-node's omitempty encoding leaves it out.
    const rest = { ...(capabilities as Record<string, unknown>) };
    delete rest.extendedAgentCard;
    out.capabilities = rest;
  }
  return { ...out, supportedInterfaces: kept };
}

/**
 * The mesh URL of one agent interface, as agentmesh-node resolves it. The
 * provider's node names an interface it can reach by a reference relative to
 * the service root ("invoke", "a2a/rest", "" for the root), which resolves
 * under base; anything else maps to base itself. A reference that could leave
 * the service (a dot segment, a rooted path, a scheme or a host) also maps to
 * base: a provider must not be able to point the caller at another path on
 * this node. Mirrors Go's url.Parse and URL.EscapedPath for the parts it reads.
 */
export function meshInterfaceURL(base: string, raw: string): string {
  const hash = raw.indexOf("#");
  const beforeFragment = hash < 0 ? raw : raw.slice(0, hash);
  if (hash >= 0 && percentDecode(utf8.encode(raw.slice(hash + 1))) === undefined) {
    return base;
  }
  if (/[\x00-\x1f\x7f]/.test(beforeFragment)) {
    return base;
  }
  const query = beforeFragment.indexOf("?");
  let rawPath = query < 0 ? beforeFragment : beforeFragment.slice(0, query);
  const rawQuery = query < 0 ? "" : beforeFragment.slice(query + 1);
  // A scheme, or for Go a parse error: a colon in the first segment.
  if (rawPath.split("/", 1)[0]!.includes(":")) {
    return base;
  }
  // "//" alone is an empty authority and an empty path; any other authority
  // names a host, a user or a rooted path.
  if (rawPath === "//") {
    rawPath = "";
  }
  const encoded = utf8.encode(rawPath);
  const decoded = percentDecode(encoded);
  if (decoded === undefined) {
    return base;
  }
  const path = latin1(decoded);
  if (path.startsWith("/") || path.split("/").some((seg) => seg === "." || seg === "..")) {
    return base;
  }
  let out = base;
  if (path !== "") {
    out += "/" + escapedPath(rawPath, encoded, decoded);
  }
  if (rawQuery !== "") {
    out += "?" + rawQuery;
  }
  return out;
}

const utf8 = new TextEncoder();
// Bytes Go's url package leaves alone in a path (shouldEscape(c, encodePath) is false).
const PATH_SAFE = new Set(Array.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~$&+,/:;=@", (c) => c.charCodeAt(0)));
// Bytes Go's validEncoded also accepts in an already escaped path.
const PATH_SUB_DELIMS = new Set(Array.from("!'()*[]%", (c) => c.charCodeAt(0)));

function hexValue(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x37;
  if (c >= 0x61 && c <= 0x66) return c - 0x57;
  return -1;
}

/** Percent-decodes bytes, or undefined when a "%" is not followed by two hex digits. */
function percentDecode(bytes: Uint8Array): Uint8Array | undefined {
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0x25) {
      out.push(bytes[i]!);
      continue;
    }
    const hi = hexValue(bytes[i + 1] ?? -1);
    const lo = hexValue(bytes[i + 2] ?? -1);
    if (hi < 0 || lo < 0) {
      return undefined;
    }
    out.push((hi << 4) | lo);
    i += 2;
  }
  return Uint8Array.from(out);
}

/** Go's URL.EscapedPath: the path as written when that is a valid escaping of it, else the default escaping. */
function escapedPath(rawPath: string, encoded: Uint8Array, decoded: Uint8Array): string {
  const escaped = percentEncodePath(decoded);
  if (escaped !== rawPath && encoded.every((c) => PATH_SAFE.has(c) || PATH_SUB_DELIMS.has(c))) {
    return rawPath;
  }
  return latin1(decoded) === "*" ? "*" : escaped;
}

function percentEncodePath(bytes: Uint8Array): string {
  let out = "";
  for (const c of bytes) {
    out += PATH_SAFE.has(c) ? String.fromCharCode(c) : "%" + c.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

/** One char per byte, so that segment checks see the decoded bytes as Go does. */
function latin1(bytes: Uint8Array): string {
  return Array.from(bytes, (c) => String.fromCharCode(c)).join("");
}

/** Whether an interface's binding can traverse the mesh; gRPC needs its own connection. */
function carriedOverHTTP(iface: unknown): boolean {
  const binding = typeof iface === "object" && iface !== null ? (iface as { protocolBinding?: unknown }).protocolBinding : undefined;
  return typeof binding === "string" && ["JSONRPC", "HTTP+JSON"].includes(binding.toUpperCase());
}

/**
 * Impersonates the agent's card endpoint as agentmesh-node's egress proxy does: holds
 * the client's request, fetches the card itself with identity encoding, and
 * answers with it regenerated; the agent's own non-200 is relayed as it is.
 */
async function serveAgentCard(conn: Connection, biscuit: Uint8Array, request: Request, options: HTTPStreamOptions, service: string): Promise<Response> {
  const base = meshURL(conn.remotePeer.toString(), service);
  const headers = new Headers(request.headers);
  headers.delete("accept-encoding");
  // An agent card is a finite JSON document, not a streaming response, so
  // bound both headers and body even when the caller passed no signal.
  const cardSignal = options.signal ?? AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  let response: Response;
  try {
    response = await sendOverStream(conn, biscuit, new Request(`${base}/${AGENT_CARD_PATH}`, { headers, signal: request.signal }), { signal: cardSignal });
  } catch (err) {
    if (options.signal?.aborted || request.signal.aborted) {
      throw err;
    }
    return badGateway(`agent card fetch failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (response.status !== 200) {
    return response;
  }
  let raw: Uint8Array;
  try {
    raw = await readLimited(response.body, MAX_AGENT_CARD_BYTES);
    cardSignal.throwIfAborted();
    request.signal.throwIfAborted();
  } catch (err) {
    if (options.signal?.aborted || request.signal.aborted) {
      throw options.signal?.aborted ? (options.signal.reason ?? err) : (request.signal.reason ?? err);
    }
    return badGateway(`agent card read failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  let card: unknown;
  try {
    card = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return badGateway("agent card is not valid JSON");
  }
  try {
    return new Response(JSON.stringify(rewriteAgentCard(card, base)), { status: 200, headers: { "content-type": "application/json" } });
  } catch (err) {
    return badGateway(err instanceof Error ? err.message : String(err));
  }
}

function badGateway(reason: string): Response {
  return new Response(`Bad Gateway: ${reason}`, { status: 502, headers: { "content-type": "text/plain" } });
}

/** Reads a body up to limit bytes, cancelling and throwing immediately on overflow. */
async function readBounded(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array> {
  if (body === null) {
    return new Uint8Array(0);
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let overflow = false;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      total += next.value.byteLength;
      if (total > limit) {
        overflow = true;
        throw new Error("response body too large");
      }
      chunks.push(next.value);
    }
  } finally {
    if (overflow) {
      await reader.cancel().catch(() => {});
    } else {
      reader.releaseLock();
    }
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}
/** The first limit bytes of a body, the rest dropped, as io.LimitReader bounds the node. */
async function readLimited(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let n = 0;
  if (body !== null) {
    const reader = body.getReader();
    try {
      for (let next = await reader.read(); !next.done && n < limit; next = await reader.read()) {
        const chunk = next.value.subarray(0, limit - n);
        chunks.push(chunk);
        n += chunk.length;
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
  }
  const out = new Uint8Array(n);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

export interface HTTPStreamOptions {
  /** Bounds the whole exchange; without one, the response headers must arrive within a minute and the body is unbounded. */
  signal?: AbortSignal;
}

/**
 * Client side of /libp2p-http, as go-libp2p-http's RoundTripper: one stream
 * per request, plain HTTP/1.1 with Host set to the peer ID and the biscuit in
 * X-Mesh-Biscuit. Resolves once the response headers are in; the body streams
 * after, so an SSE response is consumed as the peer sends it. An agent card
 * is served rewritten for the mesh (rewriteAgentCard), as agentmesh-node serves one.
 */
export async function fetchOverStream(conn: Connection, biscuit: Uint8Array, request: Request, options: HTTPStreamOptions = {}): Promise<Response> {
  const { target } = splitMeshURL(new URL(request.url));
  const service = agentCardService(request.method, target);
  return service === undefined ? sendOverStream(conn, biscuit, request, options) : serveAgentCard(conn, biscuit, request, options, service);
}

async function sendOverStream(conn: Connection, biscuit: Uint8Array, request: Request, options: HTTPStreamOptions): Promise<Response> {
  options.signal?.throwIfAborted();
  request.signal.throwIfAborted();
  const { target } = splitMeshURL(new URL(request.url));
  const peerId = conn.remotePeer.toString();
  // One controller ends the exchange: the caller's signal at any time, the
  // headers timeout only until the response headers are in.
  const ctl = new AbortController();
  let headersIn = false;
  const onOptionsAbort = () => ctl.abort(options.signal?.reason);
  const onRequestAbort = () => ctl.abort(request.signal.reason);
  options.signal?.addEventListener("abort", onOptionsAbort, { once: true });
  request.signal.addEventListener("abort", onRequestAbort, { once: true });
  const removeListeners = () => {
    options.signal?.removeEventListener("abort", onOptionsAbort);
    request.signal.removeEventListener("abort", onRequestAbort);
  };
  let headerTimer: ReturnType<typeof setTimeout> | undefined;
  if (options.signal === undefined) {
    headerTimer = setTimeout(() => {
      if (!headersIn) {
        ctl.abort(new DOMException(`no response headers from ${peerId} within ${REQUEST_TIMEOUT_MS}ms`, "TimeoutError"));
      }
    }, REQUEST_TIMEOUT_MS);
    (headerTimer as { unref?: () => void }).unref?.();
  }
  const signal = ctl.signal;
  let stream;
  try {
    stream = await conn.newStream(HTTP_PROTOCOL, { signal, runOnLimitedConnection: true });
  } catch (err) {
    clearTimeout(headerTimer);
    removeListeners();
    throw signal.aborted ? (signal.reason ?? err) : err;
  }
  const asError = (reason: unknown) => (reason instanceof Error ? reason : new Error(String(reason)));
  const abortStream = () => stream.abort(asError(signal.reason));
  signal.addEventListener("abort", abortStream, { once: true });

  try {
    signal.throwIfAborted();
    const headers = new Headers();
    request.headers.forEach((value, name) => {
      if (name !== "host" && name !== "content-length" && name !== "transfer-encoding" && name !== HEADER_MESH_BISCUIT && name !== HEADER_PEER_ID) {
        headers.set(name, value);
      }
    });
    headers.set("host", peerId);
    headers.set(HEADER_MESH_BISCUIT, toBase64(biscuit));
    const body = request.body === null ? new Uint8Array(0) : new Uint8Array(await request.arrayBuffer());
    headers.set("content-length", String(body.length));
    signal.throwIfAborted();
    await sendAll(stream, encodeRequestHead(request.method, target, headers));
    await sendAll(stream, body);
    const reader = new ByteReader(streamSource(stream, signal));
    let head = await readResponseHead(reader);
    for (let informational = 0; head.status >= 100 && head.status < 200; informational++) {
      if (head.status === 101) {
        throw new HTTPParseError("protocol switching is not supported by mesh fetch");
      }
      if (informational === MAX_INFORMATIONAL_RESPONSES) {
        throw new HTTPParseError(`peer sent more than ${MAX_INFORMATIONAL_RESPONSES} informational responses`);
      }
      head = await readResponseHead(reader);
    }
    headersIn = true;
    clearTimeout(headerTimer);
    signal.throwIfAborted();
    const framing = responseBodyFraming(request.method, head);
    const done = (err?: Error) => {
      signal.removeEventListener("abort", abortStream);
      removeListeners();
      if (err !== undefined) {
        stream.abort(err);
      } else {
        void stream.close({ signal: AbortSignal.timeout(STREAM_CLOSE_TIMEOUT_MS) }).catch(() => stream.abort(new Error("http stream close failed")));
      }
    };
    let responseBody: ReadableStream<Uint8Array> | null = null;
    if (framing.kind === "none") {
      done();
    } else {
      responseBody = bodyStream(reader, framing, done);
    }
    return new Response(responseBody, { status: head.status, statusText: head.statusText, headers: head.headers });
  } catch (err) {
    clearTimeout(headerTimer);
    signal.removeEventListener("abort", abortStream);
    removeListeners();
    stream.abort(asError(err));
    throw signal.aborted ? (signal.reason ?? err) : err;
  }
}

export interface HTTPRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: Uint8Array | string;
  signal?: AbortSignal;
}

export interface HTTPResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  text(): string;
}

/** One request to /<type>/<name>/<path> on a peer, body read whole. */
export async function httpRequestOverStream(
  conn: Connection,
  biscuit: Uint8Array,
  targetService: string,
  path: string,
  options: HTTPRequestOptions = {},
): Promise<HTTPResponse> {
  const signal = options.signal ?? AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const init: RequestInit = { method: options.method ?? "GET", headers: options.headers ?? {}, signal };
  if (options.body !== undefined) {
    init.body = options.body as BodyInit;
  }
  const request = new Request(meshURL(conn.remotePeer.toString(), targetService, path), init);
  const streamOptions: HTTPStreamOptions = { signal };
  const response = await fetchOverStream(conn, biscuit, request, streamOptions);
  const buf = await readBounded(response.body, MAX_RESPONSE_BODY_BYTES);
  const flat: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    flat[key] = value;
  });
  return { status: response.status, headers: flat, body: buf, text: () => new TextDecoder().decode(buf) };
}
