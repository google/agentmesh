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

// Client for the control plane's mesh-protocol surface: protobuf over HTTP
// (api/agentmesh.proto). The operator plane (/admin/*, JSON) is out of scope.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { timestampMs, type Timestamp } from "@bufbuild/protobuf/wkt";
import { enrollChallenge, enrollStatusChallenge, policiesChallenge, refreshChallenge, registerChallenge } from "./challenges.ts";
import {
  BootstrapEnrollRequestSchema,
  BootstrapEnrollResponseSchema,
  ControlPlaneInfoResponseSchema,
  EnrollRequestSchema,
  EnrollResponseSchema,
  EnrollmentStatus,
  KeysResponseSchema,
  PolicyConfigGetResponseSchema,
  TokenRefreshRequestSchema,
  TokenRefreshResponseSchema,
  type BootstrapEnrollResponse,
  type ControlPlaneInfoResponse,
  type KeysResponse,
} from "./gen/agentmesh_pb.ts";
import type { Identity } from "./identity.ts";
import { bytesEqual, toBase64, toBase64Url } from "./bytes.ts";
import { verifyEd25519 } from "./identity.ts";

export const PROTOBUF_CONTENT_TYPE = "application/x-protobuf";
export const HEADER_CHALLENGE_TIMESTAMP = "X-Mesh-Challenge-Ts";
export const HEADER_CHALLENGE_SIGNATURE = "X-Mesh-Challenge-Sig";
export const STALE_CHALLENGE_TIMESTAMP_MESSAGE = "stale or invalid challenge timestamp";

/** The role a plain mesh member enrolls with (api.RoleNode). */
export const ROLE_NODE = "mesh:role:node";

/** How far a signed /keys response's timestamp may drift from our clock. */
export const KEYS_RESPONSE_FRESHNESS_MS = 5 * 60 * 1000;

const ED25519_PUBLIC_KEY_SIZE = 32;
const MAX_RESPONSE_BYTES = 1024 * 1024;
/** Maximum 32-bit signed setTimeout delay in Node.js and browsers (~24.85 days). */
const MAX_TIMEOUT_MS = 2_147_483_647;
/** Upper bound on server-suggested pending-enrollment poll intervals (1 hour). */
const MAX_POLL_INTERVAL_SECONDS = 3600;

/** A non-2xx answer from the control plane. */
export class ControlPlaneError extends Error {
  readonly status: number;
  readonly body: string;

  constructor(path: string, status: number, body: string) {
    super(`control plane ${path}: HTTP ${status}${body ? `: ${body.trim()}` : ""}`);
    this.name = "ControlPlaneError";
    this.status = status;
    this.body = body;
  }
}

/** The control plane answered, and the answer is a refusal. */
export class EnrollmentRejectedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EnrollmentRejectedError";
  }
}

/**
 * The /keys answer is signed by no key this member trusts: every key it
 * holds has left the control plane's set, so its credential cannot be
 * verified or refreshed either.
 */
export class KeysNotTrustedError extends Error {
  constructor() {
    super("keys response is not signed by any trusted control plane key");
    this.name = "KeysNotTrustedError";
  }
}

/** Plaintext http:// to a host that is not loopback; see api.ValidateControlPlaneTransport. */
export class InsecureControlPlaneURLError extends Error {
  constructor(url: string) {
    super(`plaintext http:// control plane URL to a non-loopback host: ${url} (use https://, or set allowInsecure for a network you trust)`);
    this.name = "InsecureControlPlaneURLError";
  }
}

export interface ControlPlaneClientOptions {
  /** Base URL, e.g. https://mesh.example.com. */
  url: string;
  /** Accept plaintext http:// to a non-loopback host. Off by default. */
  allowInsecure?: boolean;
  /** Per-request timeout. */
  timeoutMs?: number;
  /** Injection point for tests. Defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Injection point for clock-skew tests; returns unix milliseconds. Defaults to Date.now. */
  now?: () => number;
}

/** What an approved enrollment hands the caller. */
export interface Enrollment {
  biscuit: Uint8Array;
  /** Unix seconds at which the biscuit expires. */
  expiration: number;
  controlPlanePublicKey: Uint8Array;
  routerAddresses: string[];
}

export interface EnrollBootstrapParams {
  identity: Identity;
  bootstrapToken: string;
  /** Must equal the role the bootstrap token was minted for. Defaults to ROLE_NODE. */
  role?: string;
  labels?: Record<string, string>;
  /** Overrides the control plane's suggested poll interval while pending. */
  pollIntervalMs?: number;
  /** Bounds the wait for an operator to approve a pending enrollment. */
  signal?: AbortSignal;
}

export interface RegisterParams {
  identity: Identity;
  jwt: string;
  role?: string;
  labels?: Record<string, string>;
  signal?: AbortSignal;
}

export interface RefreshParams {
  identity: Identity;
  /** The biscuit currently held; only the last one issued is redeemable. */
  biscuit: Uint8Array;
  /** Optional fresh platform/OIDC JWT for continuous attestation on refresh. */
  jwt?: string | undefined;
}

export interface PolicyRulesParams {
  identity: Identity;
  biscuit: Uint8Array;
  signal?: AbortSignal;
}

export interface RefreshResult {
  biscuit: Uint8Array;
  /** Unix seconds. */
  expiration: number;
}

function isLoopbackHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "");
  return h.toLowerCase() === "localhost" || h === "127.0.0.1" || h === "::1" || /^127\.\d+\.\d+\.\d+$/.test(h);
}

/** Mirrors api.ValidateControlPlaneTransport: https, or http to loopback only. */
export function validateControlPlaneURL(rawUrl: string, allowInsecure = false): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`invalid control plane URL ${JSON.stringify(rawUrl)}`);
  }
  if (u.protocol === "https:") {
    return u;
  }
  if (u.protocol === "http:") {
    if (allowInsecure || isLoopbackHost(u.hostname)) {
      return u;
    }
    throw new InsecureControlPlaneURLError(rawUrl);
  }
  throw new Error(`control plane URL ${JSON.stringify(rawUrl)} must use http:// or https://`);
}

/**
 * Returns the key set if it is fresh and at least one listed key is already
 * trusted and its signature verifies. Mirrors api.VerifyKeysResponse.
 */
export function verifyKeysResponse(resp: KeysResponse, trusted: Uint8Array[], nowMs = Date.now()): Uint8Array[] {
  if (trusted.length === 0) {
    throw new Error("no trusted control plane key to verify /keys against");
  }
  if (resp.signatures.length !== resp.publicKeys.length) {
    throw new Error(`keys response carries ${resp.signatures.length} signatures for ${resp.publicKeys.length} keys`);
  }
  if (resp.signTime === undefined) {
    throw new Error("keys response carries no sign_time");
  }
  const issued = timestampMs(resp.signTime);
  if (Math.abs(nowMs - issued) > KEYS_RESPONSE_FRESHNESS_MS) {
    throw new Error(`keys response sign_time ${new Date(issued).toISOString()} is outside the freshness window`);
  }
  // Each signature covers the set and the signing time, deterministically
  // encoded with the signatures cleared.
  const payload = toBinary(KeysResponseSchema, create(KeysResponseSchema, { publicKeys: resp.publicKeys, signTime: resp.signTime }));
  const keys: Uint8Array[] = [];
  let verified = false;
  resp.publicKeys.forEach((pub, i) => {
    if (pub.length !== ED25519_PUBLIC_KEY_SIZE) {
      throw new Error(`keys response key ${i} has invalid size ${pub.length} (expected ${ED25519_PUBLIC_KEY_SIZE})`);
    }
    keys.push(pub);
    if (verified) {
      return;
    }
    const sig = resp.signatures[i];
    if (sig && trusted.some((t) => bytesEqual(t, pub)) && verifyEd25519(pub, payload, sig)) {
      verified = true;
    }
  });
  if (!verified) {
    throw new KeysNotTrustedError();
  }
  return keys;
}

function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("aborted");
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const clamped = Math.min(MAX_TIMEOUT_MS, Math.max(0, Number.isFinite(ms) ? ms : 0));
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, clamped);
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal as AbortSignal));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function readResponseBytes(resp: Response, limit: number, path: string): Promise<Uint8Array> {
  if (resp.body === null) {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.length > limit) {
      throw new Error(`control plane ${path}: response of ${buf.length} bytes exceeds the ${limit} byte limit`);
    }
    return buf;
  }
  const reader = resp.body.getReader();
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
        throw new Error(`control plane ${path}: response exceeds the ${limit} byte limit`);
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
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export class ControlPlaneClient {
  readonly url: URL;
  readonly #fetch: typeof fetch;
  readonly #timeoutMs: number;
  readonly #now: () => number;

  constructor(options: ControlPlaneClientOptions) {
    this.url = validateControlPlaneURL(options.url, options.allowInsecure ?? false);
    // Unbound: a browser's fetch refuses to run as a method of anything else.
    const f = options.fetch ?? globalThis.fetch;
    this.#fetch = (input, init) => f(input, init);
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#now = options.now ?? (() => Date.now());
  }

  /** GET /info: OIDC settings, router addresses and the ban list. Unauthenticated. */
  async info(signal?: AbortSignal): Promise<ControlPlaneInfoResponse> {
    const body = await this.#request("GET", "/info", undefined, {}, signal);
    return fromBinary(ControlPlaneInfoResponseSchema, body);
  }

  /**
   * GET /keys: every signing key the control plane currently trusts,
   * verified against a key the caller already trusts (the enrollment key).
   */
  async keys(trusted: Uint8Array[], signal?: AbortSignal): Promise<Uint8Array[]> {
    const body = await this.#request("GET", "/keys", undefined, {}, signal);
    return verifyKeysResponse(fromBinary(KeysResponseSchema, body), trusted, this.#now());
  }

  /**
   * POST /enroll with a bootstrap token, then GET /enroll/status until an
   * operator approves the request if the mesh is not on auto-approve. A poll
   * that fails is logged and tried again, as agentmesh-node does; only a refusal
   * or `signal` ends the wait.
   */
  async enrollBootstrap(params: EnrollBootstrapParams): Promise<Enrollment> {
    const { identity, signal } = params;
    signal?.throwIfAborted();
    const role = params.role ?? ROLE_NODE;
    const raw = await this.#requestWithChallenge(
      "POST",
      "/enroll",
      (ts) => {
        const req = create(BootstrapEnrollRequestSchema, {
          bootstrapToken: params.bootstrapToken,
          peerId: identity.peerId,
          publicKey: identity.libp2pPublicKey,
          requestedRole: role,
          labels: params.labels ?? {},
          challengeUnixMs: BigInt(ts),
          challengeSignature: identity.sign(enrollChallenge(identity.peerId, ts)),
        });
        return { body: toBinary(BootstrapEnrollRequestSchema, req) };
      },
      signal,
    );
    let resp = fromBinary(BootstrapEnrollResponseSchema, raw);

    while (resp.status === EnrollmentStatus.PENDING) {
      const suggestedSec = Number.isFinite(resp.pollIntervalSeconds) ? resp.pollIntervalSeconds : 1;
      const clampedSec = Math.min(MAX_POLL_INTERVAL_SECONDS, Math.max(1, suggestedSec));
      const waitMs = Math.min(MAX_TIMEOUT_MS, params.pollIntervalMs ?? clampedSec * 1000);
      await sleep(waitMs, signal);
      try {
        resp = await this.#enrollStatus(identity, signal);
      } catch (err) {
        if (signal?.aborted || isRefusal(err)) {
          throw err;
        }
        console.warn(`enrollment status check for ${identity.peerId} failed, polling again: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return enrollmentFromBootstrapResponse(resp);
  }

  async #enrollStatus(identity: Identity, signal?: AbortSignal): Promise<BootstrapEnrollResponse> {
    const body = await this.#requestWithChallenge(
      "GET",
      `/enroll/status?peer_id=${encodeURIComponent(identity.peerId)}`,
      (ts) => {
        const sig = identity.sign(enrollStatusChallenge(identity.peerId, ts));
        return {
          headers: {
            [HEADER_CHALLENGE_TIMESTAMP]: String(ts),
            [HEADER_CHALLENGE_SIGNATURE]: toBase64Url(sig),
          },
        };
      },
      signal,
    );
    return fromBinary(BootstrapEnrollResponseSchema, body);
  }

  /** POST /register with an OIDC ID token. */
  async register(params: RegisterParams): Promise<Enrollment> {
    const { identity, signal } = params;
    signal?.throwIfAborted();
    const raw = await this.#requestWithChallenge(
      "POST",
      "/register",
      (ts) => {
        const req = create(EnrollRequestSchema, {
          jwt: params.jwt,
          peerId: identity.peerId,
          publicKey: identity.libp2pPublicKey,
          requestedRole: params.role ?? ROLE_NODE,
          labels: params.labels ?? {},
          challengeUnixMs: BigInt(ts),
          challengeSignature: identity.sign(registerChallenge(identity.peerId, ts)),
        });
        return { body: toBinary(EnrollRequestSchema, req) };
      },
      signal,
    );
    const resp = fromBinary(EnrollResponseSchema, raw);
    if (resp.errorMessage) {
      throw new EnrollmentRejectedError(`enrollment failed: ${resp.errorMessage}`);
    }
    return checkedEnrollment({
      biscuit: resp.biscuitToken,
      controlPlanePublicKey: resp.controlPlanePublicKey,
      routerAddresses: resp.routerAddresses,
    }, resp.expireTime);
  }

  /**
   * POST /refresh: trades the biscuit for a fresh one. The old one is
   * spent by this call; callers must persist the result before using it.
   */
  async refresh(params: RefreshParams): Promise<RefreshResult> {
    const { identity } = params;
    const authHeader = `Bearer ${toBase64(params.biscuit)}`;
    const body = await this.#requestWithChallenge("POST", "/refresh", (ts) => {
      const req = create(TokenRefreshRequestSchema, {
        challengeUnixMs: BigInt(ts),
        challengeSignature: identity.sign(refreshChallenge(identity.peerId, ts)),
        peerId: identity.peerId,
        ...(params.jwt ? { jwt: params.jwt } : {}),
      });
      return {
        body: toBinary(TokenRefreshRequestSchema, req),
        headers: { Authorization: authHeader },
      };
    });
    const resp = fromBinary(TokenRefreshResponseSchema, body);
    if (resp.errorMessage) {
      throw new EnrollmentRejectedError(`refresh failed: ${resp.errorMessage}`);
    }
    if (resp.biscuitToken.length === 0) {
      throw new Error("refresh returned an empty biscuit");
    }
    return { biscuit: resp.biscuitToken, expiration: expirationSeconds(resp.expireTime, "refresh") };
  }

  /**
   * GET /policies: the mesh policy as the Datalog rules a provider adds to
   * its authorizer, one per entry, rendered by the control plane. The text
   * is the contract; nothing here derives rules from roles and bindings.
   */
  async policyRules(identity: Identity, biscuit: Uint8Array, signal?: AbortSignal): Promise<string[]>;
  async policyRules(params: PolicyRulesParams): Promise<string[]>;
  async policyRules(identityOrParams: Identity | PolicyRulesParams, maybeBiscuit?: Uint8Array, maybeSignal?: AbortSignal): Promise<string[]> {
    const identity = "identity" in identityOrParams ? identityOrParams.identity : identityOrParams;
    const biscuit = "identity" in identityOrParams ? identityOrParams.biscuit : (maybeBiscuit as Uint8Array);
    const signal = "identity" in identityOrParams ? identityOrParams.signal : maybeSignal;
    const authHeader = `Bearer ${toBase64(biscuit)}`;
    const body = await this.#requestWithChallenge(
      "GET",
      "/policies",
      (ts) => {
        const sig = identity.sign(policiesChallenge(identity.peerId, ts));
        return {
          headers: {
            Authorization: authHeader,
            [HEADER_CHALLENGE_TIMESTAMP]: String(ts),
            [HEADER_CHALLENGE_SIGNATURE]: toBase64Url(sig),
          },
        };
      },
      signal,
    );
    const resp = fromBinary(PolicyConfigGetResponseSchema, body);
    return resp.datalogRules;
  }

  #endpointURL(path: string): URL {
    const basePath = this.url.pathname.replace(/\/+$/, "");
    const suffix = path.startsWith("/") ? path : `/${path}`;
    return new URL(`${basePath}${suffix}`, this.url.origin);
  }

  async #requestWithChallenge(
    method: "GET" | "POST",
    path: string,
    build: (ts: number) => { body?: Uint8Array; headers?: Record<string, string> },
    signal?: AbortSignal,
  ): Promise<Uint8Array> {
    const first = build(this.#now());
    const outcome = await this.#fetchOnce(method, path, first.body, first.headers, signal);
    if (outcome.ok) {
      return outcome.buf;
    }
    const text = new TextDecoder().decode(outcome.buf);
    if (outcome.status === 401 && text.includes(STALE_CHALLENGE_TIMESTAMP_MESSAGE) && outcome.dateHeader) {
      const serverMs = Date.parse(outcome.dateHeader);
      if (Number.isFinite(serverMs) && serverMs > 0) {
        const retry = build(serverMs);
        return this.#request(method, path, retry.body, retry.headers, signal);
      }
    }
    throw new ControlPlaneError(path, outcome.status, text);
  }

  async #fetchOnce(
    method: "GET" | "POST",
    path: string,
    body?: Uint8Array,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
  ): Promise<{ ok: boolean; status: number; buf: Uint8Array; dateHeader: string | null }> {
    signal?.throwIfAborted();
    // The caller's signal cancels the request itself, not only the wait for it.
    const timeout = AbortSignal.timeout(this.#timeoutMs);
    try {
      const init: RequestInit = {
        method,
        headers: { Accept: PROTOBUF_CONTENT_TYPE, ...headers },
        redirect: "error",
        signal: signal === undefined ? timeout : AbortSignal.any([signal, timeout]),
      };
      if (body !== undefined) {
        init.body = new Uint8Array(body);
        init.headers = { ...init.headers, "Content-Type": PROTOBUF_CONTENT_TYPE };
      }
      const resp = await this.#fetch(this.#endpointURL(path), init);
      const buf = await readResponseBytes(resp, MAX_RESPONSE_BYTES, path);
      return { ok: resp.ok, status: resp.status, buf, dateHeader: resp.headers.get("date") };
    } catch (err) {
      if (timeout.aborted && signal?.aborted !== true) {
        throw new Error(`control plane ${path}: timed out after ${this.#timeoutMs}ms`);
      }
      throw err;
    }
  }

  async #request(
    method: "GET" | "POST",
    path: string,
    body?: Uint8Array,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
  ): Promise<Uint8Array> {
    const outcome = await this.#fetchOnce(method, path, body, headers, signal);
    if (!outcome.ok) {
      throw new ControlPlaneError(path, outcome.status, new TextDecoder().decode(outcome.buf));
    }
    return outcome.buf;
  }
}

/**
 * Whether the control plane answered with a status that asking again does not
 * change; 429 and 5xx pass, and so does a request that got no answer.
 */
function isRefusal(err: unknown): boolean {
  return err instanceof ControlPlaneError && err.status < 500 && err.status !== 429;
}

function enrollmentFromBootstrapResponse(resp: BootstrapEnrollResponse): Enrollment {
  switch (resp.status) {
    case EnrollmentStatus.APPROVED:
      return checkedEnrollment({
        biscuit: resp.biscuitToken,
        controlPlanePublicKey: resp.controlPlanePublicKey,
        routerAddresses: resp.routerAddresses,
      }, resp.expireTime);
    case EnrollmentStatus.REJECTED:
      throw new EnrollmentRejectedError(`enrollment rejected: ${resp.errorMessage || "no reason given"}`);
    default:
      throw new Error(`unexpected enrollment status ${resp.status}: ${resp.errorMessage}`);
  }
}

function checkedEnrollment(e: Omit<Enrollment, "expiration">, expireTime: Timestamp | undefined): Enrollment {
  if (e.biscuit.length === 0) {
    throw new Error("received empty biscuit token");
  }
  if (e.controlPlanePublicKey.length !== ED25519_PUBLIC_KEY_SIZE) {
    throw new Error(`received invalid control plane public key size: ${e.controlPlanePublicKey.length} bytes (expected ${ED25519_PUBLIC_KEY_SIZE})`);
  }
  return { ...e, expiration: expirationSeconds(expireTime, "enrollment") };
}

/** A biscuit of unknown lifetime cannot be kept fresh; the control plane must say when it expires. */
function expirationSeconds(expireTime: Timestamp | undefined, what: string): number {
  if (expireTime === undefined) {
    throw new Error(`${what} response carries no expire_time`);
  }
  return Math.floor(timestampMs(expireTime) / 1000);
}
