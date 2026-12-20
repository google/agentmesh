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

import type { MessageInitShape } from "@bufbuild/protobuf";
import type { Connection } from "@libp2p/interface";
import { timestampMs } from "@bufbuild/protobuf/wkt";
import { TopicValidatorResult } from "@libp2p/gossipsub";
import { peerIdFromString } from "@libp2p/peer-id";
import { isMultiaddr, multiaddr, type Multiaddr } from "@multiformats/multiaddr";
import {
  GOAWAY_PROTOCOL,
  ROUTER_SHUN_DURATION_MS,
  authenticateWithPeer,
  goAwayReasonName,
  goAwayStreamHandler,
} from "./auth.ts";
import { normalizeACPServiceTarget, openACPStream, type ACPStream, type ACPStreamOptions } from "./acp.ts";
import { ROLE_ROUTER, attenuateBiscuit, requirePublish, requireRole, sealBiscuit, sealBiscuitForWire, type VerifiedBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { encodeAuthFrame } from "./credential.ts";
import { canonicalPeerId } from "./identity.ts";
import { findPeer, findProviders, isServiceType, parseServiceTarget, serviceKey, type DirectoryRouter } from "./discovery.ts";
import type { PeerRecord, RouterGoAway, RouterInfo, TaskAuthorizationRuleSchema } from "./gen/agentmesh_pb.ts";
import { createMeshHost, type MeshHost, type MeshHostOptions } from "./host.ts";
import { listMCPTools, openMCPSession, requireEgressLabels, type MCPSession, type MCPSessionOptions } from "./mcp.ts";
import type { AgentMesh, ControlPlaneSync } from "./mesh.ts";
import { fetchOverStream, httpRequestOverStream, meshURL, splitMeshURL, type HTTPRequestOptions, type HTTPResponse } from "./libp2p-http.ts";
import { BanSet, GOSSIP_EVENTS_TOPIC, MeshEvent_Type, verifyMeshEvent } from "./sync.ts";

/** Default number of routers a member attaches to at join. */
export const DEFAULT_ROUTERS = 2;
/** Default backoff delays before replacing a dropped held router. */
export const ROUTER_REDIAL_BACKOFFS_MS: readonly number[] = [2_000, 4_000, 8_000];

export interface JoinOptions extends MeshHostOptions {
  /**
   * The routers to join through, `/…/p2p/<router>` multiaddrs, instead of
   * the ones the credential lists. A peer behind a router not named here is
   * still reached: connect() finds it through the routers' DHT and
   * authenticates with the router that relays for it.
   */
  routerAddresses?: string[];
  /**
   * Number of routers to hold at a time (agentmesh-node's --routers).
   * Defaults to DEFAULT_ROUTERS (2).
   */
  routers?: number;
  /**
   * Required router labels (agentmesh-node's --router-selector): every pair must
   * match the router's labels in ControlPlaneInfoResponse.routers.
   */
  routerSelector?: Record<string, string>;
  /**
   * Preferred router labels (agentmesh-node's --router-prefer): routers matching
   * more pairs are chosen ahead of others before comparing load.
   */
  routerPrefer?: Record<string, string>;
  /**
   * Backoff delays (ms) when redialing a held router whose connection dropped
   * before shunning it and failing over to another router from the catalog.
   * Defaults to ROUTER_REDIAL_BACKOFFS_MS ([2000, 4000, 8000]).
   */
  routerRedialBackoffsMs?: readonly number[];
  /**
   * Refresh the credential this long before it expires. A credential that
   * lives less than twice this long is refreshed halfway through its
   * remaining life instead, see refreshDelayMs.
   */
  refreshLeadMs?: number;
  /** Retry a failed refresh after this long. */
  refreshRetryMs?: number;
  /**
   * How often keys, bans and router addresses are pulled from the control
   * plane (agentmesh-node's --control-plane-sync-interval). Gossip events bring a
   * pull forward; 0 disables the loop.
   */
  controlPlaneSyncIntervalMs?: number;
  /** Upper bound of the random delay before a pull an event triggered. */
  controlPlaneSyncJitterMs?: number;
  /**
   * How often the held routers are checked: a router that restarted or
   * trimmed the connection dropped it, and this is how long the member goes
   * at most without it before it redials or replaces it.
   */
  routerCheckIntervalMs?: number;
  /**
   * agentmesh-node's egress.require_labels for an SDK member: every provider this
   * session calls must attest all of these pairs, on top of a call's
   * requiredLabels. Held on every call, MCP and HTTP alike; no call waives it.
   */
  egressRequireLabels?: Record<string, string>;
  /**
   * Bounds the whole join: the control plane sync, and the dial and auth
   * handshake with every router tried. Without one the
   * join is bounded by JOIN_TIMEOUT_MS (60s). A join that stops throws an
   * error naming each router tried and the step it was in.
   */
  signal?: AbortSignal;
}

export interface AdmittedRouter {
  peerId: string;
  /**
   * The address the connection to the router was made on, resolved: a
   * `/ip4` or `/ip6` address ending in `/p2p/<router>`. Relay addresses
   * are built on it. The control plane may hand a router out as
   * `/dnsaddr/<host>/p2p/<router>`; js-libp2p resolves such an address to
   * the TXT records themselves and drops what follows it, so a
   * `/dnsaddr/.../p2p-circuit/p2p/<peer>` address reaches nobody.
   */
  addr: Multiaddr;
  credential: VerifiedBiscuit;
}

/** One router candidate from the control plane's /info catalog. */
export interface RouterCandidate {
  peerId: string;
  addresses: Multiaddr[];
  labels: Record<string, string>;
  connections: number;
  connectionLimit: number;
}

/** A peer the DHT names as offering a service. */
export interface DiscoveredProvider {
  peerId: string;
  /** Addresses the provider advertised; may be empty when the record carried none. */
  addrs: string[];
}

/**
 * How a caller names the peer it wants to reach: a provider `discover`
 * returned, a peer id, or a multiaddr. For a provider or a peer id the SDK
 * dials the addresses the peer advertised and the relayed path through
 * every router that admitted this member, so the caller never assembles a
 * `/p2p-circuit` address. A multiaddr is dialed as given.
 */
export type Peer = DiscoveredProvider | string | Multiaddr;

/** A tool call's outcome, as MCP reports it. */
export interface ToolCallResult {
  isError: boolean;
  /** Text content blocks, in order; other block types are left out. */
  text: string[];
  /** The raw MCP result. */
  raw: unknown;
}

// Matches the router's directoryRequestTimeout (20s) and lets two held routers
// each use discovery's 10s REQUEST_TIMEOUT_MS, aligned with Go and Python.
const DISCOVERY_TIMEOUT_MS = 20_000;
/** Bounds the DHT walk connect() falls back to for a peer no admitted router relays. */
const PEER_ROUTING_TIMEOUT_MS = 10_000;
/** Bounds a single dial step inside connect() even when an outer signal has a longer lifetime. */
const DIAL_STEP_TIMEOUT_MS = 10_000;
/** Bounds connect() when the caller passes no signal. */
export const CONNECT_TIMEOUT_MS = 30_000;
/** Bounds a graceful hangUp before libp2p aborts the underlying connection. */
const HANGUP_TIMEOUT_MS = 2_000;

const DEFAULT_REFRESH_LEAD_MS = 60 * 60 * 1000;
const DEFAULT_REFRESH_RETRY_MS = 30 * 1000;
const MIN_REFRESH_DELAY_MS = 2_000;

/**
 * How long to wait before refreshing a credential that expires in
 * remainingMs. The lead never takes more than half of the remaining life, so
 * a credential that lives less than twice the lead (a short --biscuit-ttl, or
 * a biscuit capped at the end of its OIDC session) is refreshed at its
 * half-life, as agentmesh-node does, rather than at once and then again every
 * MIN_REFRESH_DELAY_MS. With a lead of 0 the credential is refreshed as it
 * expires.
 */
export function refreshDelayMs(remainingMs: number, leadMs: number): number {
  const dueMs = remainingMs > 2 * leadMs ? remainingMs - leadMs : remainingMs / 2;
  return Math.max(MIN_REFRESH_DELAY_MS, dueMs);
}
/** agentmesh-node's --control-plane-sync-interval default, and its 2s first pull. */
const DEFAULT_CONTROL_PLANE_SYNC_MS = 15 * 60 * 1000;
const FIRST_CONTROL_PLANE_SYNC_MS = 2_000;
const DEFAULT_CONTROL_PLANE_SYNC_JITTER_MS = 2_000;
const DEFAULT_ROUTER_CHECK_MS = 30 * 1000;
/**
 * Bounds a join whose caller passed no signal: each step has a timeout of
 * its own, but a join tries them in turn over every router it is offered.
 */
export const JOIN_TIMEOUT_MS = 60_000;
/**
 * Bounds the control plane sync a join starts with. The sync is best effort,
 * so a control plane that does not answer in time leaves the join to go on
 * with the stored credential instead of using up the whole join.
 */
export const JOIN_SYNC_TIMEOUT_MS = 5_000;
/** How long a provider's positive egress verdict is kept; agentmesh-node's labelGateTTL. */
const EGRESS_VERDICT_TTL_MS = 5 * 60 * 1000;
/** Maximum cached (peerId, targetService) egress verdicts before evicting expired/oldest entries. */
const MAX_EGRESS_VERDICTS = 1024;
/** Maximum distinct unjoined relay routers dialed concurrently from a single directory lookup. */
const MAX_PENDING_RELAYS = 16;
/** Maximum 32-bit signed setTimeout delay in Node.js and browsers (~24.85 days). */
const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * A member that is on the mesh: a libp2p host authenticated with at least
 * one router, keeping its credential fresh. Close it to leave.
 */
export class MeshSession {
  readonly mesh: AgentMesh;
  readonly node: MeshHost;
  readonly routers: AdmittedRouter[];
  /** Peers the control plane has banned; connections to and from them are refused. */
  readonly banned: BanSet;
  /** Count of /mesh/goaway/1.0.0 frames received from held routers, keyed by reason name (DRAINING, OVERLOADED, REASON_UNSPECIFIED). */
  readonly goAwayReceived: Map<string, number>;
  /** Routers currently shunned (after a go-away or failed redial), mapped to the unix ms when the shun expires. */
  readonly shunnedRouters: Map<string, number>;
  #refreshTimer: ReturnType<typeof setTimeout> | undefined;
  #syncTimer: ReturnType<typeof setTimeout> | undefined;
  #routerTimer: ReturnType<typeof setInterval> | undefined;
  #syncing: Promise<ControlPlaneSync> | undefined;
  #refreshing: Promise<void> | undefined;
  /** A triggered pull is due and its timer has not fired yet. */
  #syncTriggered = false;
  /** Counts sync timers fired; only the latest schedules the next periodic pull. */
  #syncRuns = 0;
  #keepingRouters: Promise<void> | undefined;
  #keepRoutersPending = false;
  readonly #heldRouterIds: Set<string>;
  readonly #targetRouters: number;
  readonly #routerSelector: Record<string, string> | undefined;
  readonly #routerPrefer: Record<string, string> | undefined;
  readonly #pinnedRouterAddresses: string[] | undefined;
  readonly #redialBackoffsMs: readonly number[];
  readonly #refreshLeadMs: number;
  readonly #refreshRetryMs: number;
  readonly #syncIntervalMs: number;
  readonly #syncJitterMs: number;
  readonly #policyRulesRef: { current: string[] | undefined };
  readonly #egressRequireLabels: Record<string, string> | undefined;
  /** Peers verified as enrolled and holding the floor, until when; misses are never kept. */
  readonly #egressVerdicts: Map<string, Date>;
  readonly #taskBiscuit: Uint8Array | undefined;
  #sealedTaskBiscuit: Uint8Array | undefined;
  readonly #isTaskView: boolean;
  readonly #closeController = new AbortController();
  #closed = false;

  constructor(
    mesh: AgentMesh,
    node: MeshHost,
    routers: AdmittedRouter[],
    banned: BanSet,
    options: JoinOptions,
    taskBiscuit?: Uint8Array,
    sharedState?: {
      heldRouterIds: Set<string>;
      goAwayReceived: Map<string, number>;
      shunnedRouters: Map<string, number>;
      policyRulesRef: { current: string[] | undefined };
      egressVerdicts: Map<string, Date>;
    },
    sealedTaskBiscuit?: Uint8Array,
  ) {
    this.mesh = mesh;
    this.node = node;
    this.routers = routers;
    this.banned = banned;
    this.goAwayReceived = sharedState?.goAwayReceived ?? new Map<string, number>();
    this.shunnedRouters = sharedState?.shunnedRouters ?? new Map<string, number>();
    this.#heldRouterIds = sharedState?.heldRouterIds ?? new Set(routers.map((r) => r.peerId));
    this.#policyRulesRef = sharedState?.policyRulesRef ?? { current: undefined };
    this.#egressVerdicts = sharedState?.egressVerdicts ?? new Map<string, Date>();
    this.#targetRouters = options.routers !== undefined && options.routers > 0 ? options.routers : DEFAULT_ROUTERS;
    this.#routerSelector = options.routerSelector;
    this.#routerPrefer = options.routerPrefer;
    this.#pinnedRouterAddresses = options.routerAddresses;
    this.#redialBackoffsMs = options.routerRedialBackoffsMs ?? ROUTER_REDIAL_BACKOFFS_MS;
    this.#refreshLeadMs = options.refreshLeadMs ?? DEFAULT_REFRESH_LEAD_MS;
    this.#refreshRetryMs = options.refreshRetryMs ?? DEFAULT_REFRESH_RETRY_MS;
    this.#syncIntervalMs = options.controlPlaneSyncIntervalMs ?? DEFAULT_CONTROL_PLANE_SYNC_MS;
    this.#syncJitterMs = options.controlPlaneSyncJitterMs ?? DEFAULT_CONTROL_PLANE_SYNC_JITTER_MS;
    this.#egressRequireLabels = options.egressRequireLabels;
    this.#taskBiscuit = taskBiscuit;
    this.#sealedTaskBiscuit = sealedTaskBiscuit;
    this.#isTaskView = taskBiscuit !== undefined;
    if (!this.#isTaskView) {
      this.#scheduleRefresh();
      this.#listenForEvents();
      this.#keepRouterAdmissions();
      if (this.#syncIntervalMs > 0) {
        this.#scheduleSync(Math.min(FIRST_CONTROL_PLANE_SYNC_MS, this.#syncIntervalMs));
      }
      this.#routerTimer = setInterval(() => void this.keepRouters().catch(() => {}), options.routerCheckIntervalMs ?? DEFAULT_ROUTER_CHECK_MS);
      this.#routerTimer.unref?.();
    }
  }

  get peerId(): string {
    return this.node.peerId.toString();
  }

  /**
   * The sealed Biscuit presented on outbound service calls (task-attenuated
   * when derived via attenuate()). Always sealed so downstream peers cannot
   * append tar_block attenuations offline.
   */
  get biscuit(): Uint8Array {
    return this.#sealedTaskBiscuit ?? this.mesh.wireBiscuit;
  }

  /** Local unsealed source Biscuit used solely for local .attenuate() / .seal(). */
  #unsealedBiscuit(): Uint8Array {
    return this.#taskBiscuit ?? this.mesh.credential.biscuit;
  }

  /** Returns the sealed Biscuit for P2P wire transmission, sealing lazily if needed. */
  async #wireBiscuit(): Promise<Uint8Array> {
    if (this.#sealedTaskBiscuit !== undefined) {
      return this.#sealedTaskBiscuit;
    }
    if (this.#taskBiscuit !== undefined) {
      this.#sealedTaskBiscuit = await sealBiscuitForWire(this.#taskBiscuit, this.mesh.credential.controlPlaneKeys);
      return this.#sealedTaskBiscuit;
    }
    return this.mesh.wireBiscuit;
  }

  /**
   * Returns a task-scoped MeshSession view sharing the underlying libp2p host
   * whose outbound MCP and HTTP service calls carry a Biscuit attenuated offline
   * in memory with rule (and sealed on the wire).
   */
  async attenuate(rule: MessageInitShape<typeof TaskAuthorizationRuleSchema>): Promise<MeshSession> {
    const nextBiscuit = await attenuateBiscuit(this.#unsealedBiscuit(), rule, this.mesh.credential.controlPlaneKeys);
    const wireCopy = await sealBiscuitForWire(nextBiscuit, this.mesh.credential.controlPlaneKeys);
    return this.#deriveWithBiscuit(nextBiscuit, wireCopy);
  }

  /**
   * Returns a MeshSession view whose outbound Biscuit is sealed so downstream
   * holders cannot append any further blocks.
   */
  async seal(): Promise<MeshSession> {
    const sealed = await sealBiscuit(this.#unsealedBiscuit(), this.mesh.credential.controlPlaneKeys);
    return this.#deriveWithBiscuit(sealed, sealed);
  }

  #deriveWithBiscuit(taskBiscuit: Uint8Array, sealedTaskBiscuit: Uint8Array): MeshSession {
    const opts: JoinOptions = {
      refreshLeadMs: this.#refreshLeadMs,
      refreshRetryMs: this.#refreshRetryMs,
      controlPlaneSyncIntervalMs: 0,
      controlPlaneSyncJitterMs: this.#syncJitterMs,
      routers: this.#targetRouters,
      routerRedialBackoffsMs: this.#redialBackoffsMs,
      ...(this.#routerSelector !== undefined ? { routerSelector: this.#routerSelector } : {}),
      ...(this.#routerPrefer !== undefined ? { routerPrefer: this.#routerPrefer } : {}),
      ...(this.#pinnedRouterAddresses !== undefined ? { routerAddresses: this.#pinnedRouterAddresses } : {}),
      ...(this.#egressRequireLabels !== undefined ? { egressRequireLabels: this.#egressRequireLabels } : {}),
    };
    return new MeshSession(
      this.mesh,
      this.node,
      this.routers,
      this.banned,
      opts,
      taskBiscuit,
      {
        heldRouterIds: this.#heldRouterIds,
        goAwayReceived: this.goAwayReceived,
        shunnedRouters: this.shunnedRouters,
        policyRulesRef: this.#policyRulesRef,
        egressVerdicts: this.#egressVerdicts,
      },
      sealedTaskBiscuit,
    );
  }

  /**
   * The URL a fetch bound to this session (fetch()) takes for a service on a
   * peer: http://mesh/mesh/<peer-id>/<type>/<name>/<path>, the shape of
   * agentmesh-node's egress proxy and of an agent card it rewrote.
   */
  static meshURL(peerId: string, targetService: string, path = ""): string {
    return meshURL(peerId, targetService, path);
  }

  /** Whether peerId is currently one of the routers this member holds. */
  isHeldRouter(peerId: string): boolean {
    try {
      return this.#heldRouterIds.has(canonicalPeerId(peerId));
    } catch {
      return false;
    }
  }

  /** Handles a /mesh/goaway/1.0.0 message from a held router: shuns it, detaches it, and tops up from the catalog. */
  async handleGoAway(peerId: string, msg: RouterGoAway, retryAfterMs: number): Promise<void> {
    let canonical: string;
    try {
      canonical = canonicalPeerId(peerId);
    } catch {
      return;
    }
    if (!this.#heldRouterIds.has(canonical)) {
      return;
    }
    const reason = goAwayReasonName(msg.reason);
    this.goAwayReceived.set(reason, (this.goAwayReceived.get(reason) ?? 0) + 1);
    this.#shunRouter(canonical, retryAfterMs);
    await this.#detachRouter(canonical);
    await this.keepRouters().catch(() => {});
  }

  #shunRouter(peerId: string, durationMs: number): void {
    this.shunnedRouters.set(peerId, Date.now() + durationMs);
  }

  #isRouterShunned(peerId: string, nowMs = Date.now()): boolean {
    const expiry = this.shunnedRouters.get(peerId);
    if (expiry === undefined) {
      return false;
    }
    if (expiry <= nowMs) {
      this.shunnedRouters.delete(peerId);
      return false;
    }
    return true;
  }

  async #detachRouter(peerId: string): Promise<void> {
    this.#heldRouterIds.delete(peerId);
    for (let idx = this.routers.findIndex((r) => r.peerId === peerId); idx !== -1; idx = this.routers.findIndex((r) => r.peerId === peerId)) {
      this.routers.splice(idx, 1);
    }
    await this.#hangUp(peerId);
  }

  /** Hangs up a peer with a bounded graceful close so a half-open connection cannot wedge the caller. */
  async #hangUp(peerId: string): Promise<void> {
    try {
      await this.node.hangUp(peerIdFromString(peerId), { signal: AbortSignal.timeout(HANGUP_TIMEOUT_MS) });
    } catch {
      // Not connected, already disconnected, or timed out waiting for graceful close.
    }
  }

  #upsertHeldRouter(router: AdmittedRouter): void {
    this.#heldRouterIds.add(router.peerId);
    const idx = this.routers.findIndex((r) => r.peerId === router.peerId);
    if (idx !== -1) {
      this.routers[idx] = router;
    } else {
      this.routers.push(router);
    }
  }

  #candidatesForHolding(): RouterCandidate[] {
    if (this.#pinnedRouterAddresses !== undefined) {
      return candidatesFromRouterInfos([], this.#pinnedRouterAddresses, this.mesh.routers);
    }
    return candidatesFromRouterInfos(this.mesh.routers, this.mesh.credential.routerAddresses);
  }

  #wantRouters(): number {
    const candidates = this.#candidatesForHolding();
    let matched = 0;
    for (const c of candidates) {
      if (!this.banned.has(c.peerId) && matchesLabels(c.labels, this.#routerSelector)) {
        matched++;
      }
    }
    if (matched > 0 && matched < this.#targetRouters) {
      return matched;
    }
    return this.#targetRouters;
  }

  #candidateAddressesFor(peerId: string, fallback: Multiaddr): Multiaddr[] {
    for (const c of candidatesFromRouterInfos(this.mesh.routers, this.mesh.credential.routerAddresses)) {
      if (c.peerId === peerId && c.addresses.length > 0) {
        return c.addresses;
      }
    }
    const listed = this.mesh.credential.routerAddresses
      .map((a) => {
        try {
          return multiaddr(a);
        } catch {
          return undefined;
        }
      })
      .filter((ma): ma is Multiaddr => ma !== undefined && targetPeerOf(ma) === peerId);
    return listed.length > 0 ? listed : [fallback];
  }

  /**
   * A router forgets the admission with the connection it came on, so every
   * new connection to a router runs the handshake again, whichever dial
   * opened it: a circuit through the router opens one when none is open.
   */
  #keepRouterAdmissions(): void {
    this.node.addEventListener("connection:open", (evt) => {
      const conn = evt.detail;
      const remoteId = conn.remotePeer.toString();
      if (this.#closed || this.banned.has(remoteId) || !this.routers.some((r) => r.peerId === remoteId)) {
        return;
      }
      void this.#authenticateRouter(conn).catch(() => {});
    });
  }

  /** Handshakes in flight by connection id: one per connection, whoever asks first. */
  readonly #routerHandshakes = new Map<string, Promise<VerifiedBiscuit>>();

  /**
   * Runs the handshake on a router connection once: the connection:open
   * listener and an explicit admission both call this, and the second waits
   * for the first instead of running a second handshake. The signal applies
   * to a handshake this call starts; one already running keeps its own.
   */
  #authenticateRouter(conn: Connection, signal?: AbortSignal): Promise<VerifiedBiscuit> {
    const pending = this.#routerHandshakes.get(conn.id);
    if (pending !== undefined) {
      return pending;
    }
    const run = authenticateWithPeer(conn, this.mesh.authFrame(), this.mesh.credential.controlPlaneKeys, signal).finally(() => {
      this.#routerHandshakes.delete(conn.id);
    });
    this.#routerHandshakes.set(conn.id, run);
    return run;
  }

  /** The held routers as the directory client asks them, each with its open connection. */
  #directoryRouters(): DirectoryRouter[] {
    return this.routers.map((r) => ({
      peerId: r.peerId,
      connection: () => this.node.getConnections(peerIdFromString(r.peerId)).find((c) => c.status === "open"),
    }));
  }

  /**
   * Maintains held routers: when a held router's connection drops, redials
   * it first (2s, 4s, 8s by default) using its current address from the
   * catalog; if it does not recover or refuses auth, shuns it and tops up
   * from the catalog. Runs on routerCheckIntervalMs and immediately after a
   * /mesh/goaway/1.0.0 frame.
   */
  keepRouters(): Promise<void> {
    if (this.#keepingRouters !== undefined) {
      this.#keepRoutersPending = true;
      return this.#keepingRouters;
    }
    const run = async (): Promise<void> => {
      do {
        this.#keepRoutersPending = false;
        await this.#maintainRouters();
      } while (this.#keepRoutersPending && !this.#closed);
    };
    this.#keepingRouters = run().finally(() => {
      this.#keepingRouters = undefined;
    });
    return this.#keepingRouters;
  }

  async #maintainRouters(): Promise<void> {
    const held = this.routers.filter((r) => this.#heldRouterIds.has(r.peerId));
    for (const r of held) {
      if (this.#closed) {
        return;
      }
      if (this.banned.has(r.peerId) || this.#isRouterShunned(r.peerId)) {
        await this.#detachRouter(r.peerId);
        continue;
      }
      const isConnected = this.node
        .getConnections(peerIdFromString(r.peerId))
        .some((c) => c.status === "open" && !c.remoteAddr.toString().includes("/p2p-circuit"));
      if (isConnected) {
        continue;
      }
      let reconnected = false;
      for (const backoffMs of [0, ...this.#redialBackoffsMs]) {
        if (this.#closed || this.banned.has(r.peerId) || this.#isRouterShunned(r.peerId)) {
          break;
        }
        if (backoffMs > 0) {
          await sleepUnref(backoffMs, this.#closeController.signal);
        }
        if (this.#closed || this.banned.has(r.peerId) || this.#isRouterShunned(r.peerId)) {
          break;
        }
        const addrs = this.#candidateAddressesFor(r.peerId, r.addr);
        let conn: Connection;
        try {
          conn = await this.node.dial(addrs, { signal: boundSignal(this.#closeController.signal, DIAL_STEP_TIMEOUT_MS) });
        } catch {
          continue;
        }
        try {
          const credential = await this.#authenticateRouter(conn, this.#closeController.signal);
          requireRole(credential, ROLE_ROUTER);
          this.#upsertHeldRouter({ peerId: r.peerId, addr: connectedAddress(conn, r.peerId), credential });
          reconnected = true;
          break;
        } catch {
          // Router refused auth after connecting; fail over immediately.
          break;
        }
      }
      if (!reconnected && !this.#closed) {
        this.#shunRouter(r.peerId, ROUTER_SHUN_DURATION_MS);
        await this.#detachRouter(r.peerId);
      }
    }

    if (!this.#closed && this.#heldRouterIds.size < this.#wantRouters()) {
      await this.topUpRouters(this.#closeController.signal);
    }
  }

  /**
   * Attaches additional routers from the catalog until this
   * session holds wantRouters() routers or no more eligible candidates remain.
   */
  async topUpRouters(signal?: AbortSignal): Promise<string[]> {
    const failures: string[] = [];
    // A function, not a narrowed value: the signal aborts across the awaits below.
    const aborted = () => signal?.aborted === true;
    const want = this.#wantRouters();
    const candidates = this.#candidatesForHolding();
    const tried = new Set<string>();
    while (!this.#closed && this.#heldRouterIds.size < want) {
      if (aborted()) {
        return failures;
      }
      const need = want - this.#heldRouterIds.size;
      const exclude = new Set<string>([...this.#heldRouterIds, ...tried, ...this.banned.peers()]);
      const picks = selectRouters(candidates, need, {
        ...(this.#routerSelector !== undefined ? { selector: this.#routerSelector } : {}),
        ...(this.#routerPrefer !== undefined ? { prefer: this.#routerPrefer } : {}),
        attached: exclude,
        shunned: this.shunnedRouters,
      });
      if (picks.length === 0) {
        break;
      }
      let progress = false;
      const attemptSignal = signal !== undefined ? AbortSignal.any([signal, this.#closeController.signal]) : this.#closeController.signal;
      for (const cand of picks) {
        tried.add(cand.peerId);
      }
      const admitted: Array<AdmittedRouter | undefined> = new Array(picks.length);
      await Promise.all(
        picks.map(async (cand, idx) => {
          // A router not dialed yet is not tried under a signal that has
          // already aborted: it would fail at once and be shunned for nothing.
          if (aborted() || this.#closed) {
            return;
          }
          // Each step has a timeout of its own; the failure names the one the
          // router was in, so a join that hangs says where.
          let step = `dial ${cand.addresses.map(String).join(", ")}`;
          try {
            const conn = await this.node.dial(cand.addresses, { signal: boundSignal(attemptSignal, DIAL_STEP_TIMEOUT_MS) });
            step = "auth handshake";
            const credential = await this.#authenticateRouter(conn, attemptSignal);
            requireRole(credential, ROLE_ROUTER);
            admitted[idx] = { peerId: cand.peerId, addr: connectedAddress(conn, cand.peerId), credential };
            progress = true;
          } catch (err) {
            failures.push(`${cand.peerId}: ${step}: ${errorText(err)}`);
            await this.#hangUp(cand.peerId);
            // A router cut off by the signal did not fail on its own, so it is
            // not shunned.
            if (aborted() || this.#closed) {
              return;
            }
            this.#shunRouter(cand.peerId, ROUTER_SHUN_DURATION_MS);
          }
        }),
      );
      // Commit admitted routers in picks order so preference and load ordering
      // from selectRouters survives concurrent dialing.
      for (const router of admitted) {
        if (router !== undefined && !this.#closed) {
          this.#upsertHeldRouter(router);
        }
      }
      if (aborted() || this.#closed) {
        return failures;
      }
      if (!progress && picks.length < need) {
        break;
      }
    }
    return failures;
  }

  /**
   * Connects to a peer; see Peer for how it is named. Returns the
   * connection, reused if one is already open. A banned peer is refused
   * here and by the connection gater. A peer named by ID that no admitted
   * router relays for is looked up in the routers' DHT, and failing that
   * tried through every router the control plane lists that this member
   * has not joined through; a relay opens a circuit only for a source it
   * authenticated, so each such router is admitted first. Which router each
   * side joined through does not decide whether they can talk.
   */
  async connect(peer: Peer, signal?: AbortSignal): Promise<Connection> {
    const { peerId, addrs } = this.dialTargets(peer);
    if (peerId !== undefined && this.banned.has(peerId)) {
      throw new Error(`peer ${peerId} is banned by the control plane`);
    }
    const connectSignal = signal ?? AbortSignal.timeout(CONNECT_TIMEOUT_MS);
    try {
      return await this.node.dial(addrs, { signal: boundSignal(connectSignal, DIAL_STEP_TIMEOUT_MS) });
    } catch (err) {
      if (peerId === undefined || (typeof peer === "string" && peer.startsWith("/")) || isMultiaddr(peer) || connectSignal.aborted) {
        throw err;
      }
      // Each path's reason is kept, as in the Python SDK: a later path's error alone hides why the peer itself did not answer.
      const failures = [`${addrs.join(" ")}: ${errorText(err)}`];
      const routed = await this.#routedAddresses(peerId, failures, connectSignal);
      if (routed.length > 0 && !connectSignal.aborted) {
        try {
          return await this.node.dial(routed, { signal: boundSignal(connectSignal, DIAL_STEP_TIMEOUT_MS) });
        } catch (routedErr) {
          failures.push(`${routed.join(" ")}: ${errorText(routedErr)}`);
        }
      }
      if (!connectSignal.aborted) {
        const viaUnjoined = await this.#connectViaUnjoinedRouters(peerId, failures, connectSignal);
        if (viaUnjoined !== undefined) {
          return viaUnjoined;
        }
      }
      throw new Error(`cannot reach ${peerId}:\n  ${failures.join("\n  ")}`);
    }
  }

  /**
   * Lists routers the control plane advertises that this member has not
   * admitted yet, grouped by router peer ID so multi-transport routers are
   * dialed once instead of serially per raw multiaddr entry.
   */
  #unjoinedRouterGroups(peerId: string): Array<{ peerId: string; addrs: Multiaddr[] }> {
    const byRouter = new Map<string, { addrs: Multiaddr[]; seen: Set<string> }>();
    const addRaw = (text: string) => {
      let addr: Multiaddr;
      try {
        addr = multiaddr(text);
      } catch {
        return;
      }
      const router = targetPeerOf(addr);
      if (router === undefined || router === peerId || this.banned.has(router) || this.routers.some((r) => r.peerId === router)) {
        return;
      }
      let entry = byRouter.get(router);
      if (entry === undefined) {
        entry = { addrs: [], seen: new Set() };
        byRouter.set(router, entry);
      }
      const key = addr.toString();
      if (!entry.seen.has(key)) {
        entry.seen.add(key);
        entry.addrs.push(addr);
      }
    };
    for (const text of this.mesh.credential.routerAddresses) {
      addRaw(text);
    }
    for (const r of this.mesh.routers) {
      for (const text of r.addresses) {
        addRaw(text);
      }
    }
    return [...byRouter.entries()].map(([id, entry]) => ({ peerId: id, addrs: entry.addrs }));
  }

  /**
   * Races admitting and dialing a circuit to peerId through every unjoined
   * router the control plane lists concurrently; the first router that reaches
   * peerId cancels the rest, matching the Python SDK's _connect_through.
   */
  async #connectViaUnjoinedRouters(peerId: string, failures: string[], signal: AbortSignal): Promise<Connection | undefined> {
    const groups = this.#unjoinedRouterGroups(peerId);
    if (groups.length === 0) {
      return undefined;
    }
    const race = new AbortController();
    const attemptSignal = AbortSignal.any([signal, race.signal]);
    const attemptFailures: string[] = [];
    const attempts = groups.map(async (group) => {
      const label = group.addrs.map(String).join(" ");
      let admitted: AdmittedRouter;
      try {
        admitted = await this.#admitRouter(group.addrs, attemptSignal);
      } catch (err) {
        if (!race.signal.aborted) {
          attemptFailures.push(`${label}: admit: ${errorText(err)}`);
        }
        throw err;
      }
      const circuit = admitted.addr.encapsulate(`/p2p-circuit/p2p/${peerId}`);
      try {
        const conn = await this.node.dial(circuit, { signal: boundSignal(attemptSignal, DIAL_STEP_TIMEOUT_MS) });
        race.abort(new Error("reached peer via another router"));
        return conn;
      } catch (err) {
        if (!race.signal.aborted) {
          attemptFailures.push(`${circuit}: ${errorText(err)}`);
        }
        throw err;
      }
    });
    try {
      return await Promise.any(attempts);
    } catch {
      failures.push(...attemptFailures);
      return undefined;
    }
  }

  /**
   * The addresses the directory knows for a peer, its relayed ones through
   * routers this member has admitted by then: a relay opens a circuit only
   * for a source it authenticated, so a router met this way is dialed and
   * passed the handshake first, and joins the admitted set.
   */
  async #routedAddresses(peerId: string, failures: string[], signal?: AbortSignal): Promise<Multiaddr[]> {
    const lookup = boundSignal(signal, PEER_ROUTING_TIMEOUT_MS);
    let found: PeerRecord | undefined;
    try {
      found = await findPeer(this.#directoryRouters(), peerId, lookup);
    } catch (err) {
      failures.push(`directory lookup: ${errorText(err)}`);
      return [];
    }
    if (found === undefined) {
      return [];
    }
    const out: Multiaddr[] = [];
    const pendingRelays = new Map<string, Multiaddr[]>();
    for (const text of found.addrs) {
      let ma: Multiaddr;
      try {
        ma = multiaddr(text);
      } catch {
        continue;
      }
      const circuit = text.indexOf("/p2p-circuit");
      if (circuit === -1) {
        let target: string | undefined;
        try {
          target = targetPeerOf(ma);
        } catch {
          continue;
        }
        if (target !== undefined && target !== peerId) {
          continue;
        }
        out.push(target === undefined ? ma.encapsulate(`/p2p/${peerId}`) : ma);
        continue;
      }
      let relayAddr: Multiaddr;
      let relay: string | undefined;
      try {
        relayAddr = multiaddr(text.slice(0, circuit));
        relay = targetPeerOf(relayAddr);
      } catch {
        continue;
      }
      if (relay === undefined || this.banned.has(relay)) {
        continue;
      }
      const held = this.routers.find((r) => r.peerId === relay);
      if (held !== undefined) {
        out.push(held.addr.encapsulate(`/p2p-circuit/p2p/${peerId}`));
        continue;
      }
      const list = pendingRelays.get(relay);
      if (list !== undefined) {
        list.push(relayAddr);
      } else if (pendingRelays.size < MAX_PENDING_RELAYS) {
        pendingRelays.set(relay, [relayAddr]);
      }
    }
    if (pendingRelays.size > 0) {
      await Promise.all(
        [...pendingRelays.values()].map(async (relayAddrs) => {
          try {
            const admitted = await this.#admitRouter(relayAddrs, signal);
            out.push(admitted.addr.encapsulate(`/p2p-circuit/p2p/${peerId}`));
          } catch (err) {
            failures.push(`${relayAddrs.map(String).join(" ")}: admit: ${errorText(err)}`);
          }
        }),
      );
    }
    return out;
  }

  /** Dials a router, runs the handshake and, its role verified, adds it to the admitted set. */
  async #admitRouter(addrs: Multiaddr | Multiaddr[], signal?: AbortSignal): Promise<AdmittedRouter> {
    const conn = await this.node.dial(addrs, { signal: boundSignal(signal, DIAL_STEP_TIMEOUT_MS) });
    const peerId = conn.remotePeer.toString();
    let credential: VerifiedBiscuit;
    try {
      credential = await this.#authenticateRouter(conn, signal);
      requireRole(credential, ROLE_ROUTER);
    } catch (err) {
      if (!this.routers.some((r) => r.peerId === peerId)) {
        await this.#hangUp(peerId);
      }
      throw err;
    }
    const router = { peerId, addr: connectedAddress(conn, peerId), credential };
    if (!this.routers.some((r) => r.peerId === peerId)) {
      this.routers.push(router);
    }
    return router;
  }

  /** The addresses connect() dials for a peer, in the order libp2p tries them. */
  dialTargets(peer: Peer): { peerId: string | undefined; addrs: Multiaddr[] } {
    if (typeof peer === "string" && !peer.startsWith("/")) {
      const peerId = canonicalPeerId(peer);
      return { peerId, addrs: this.relayedAddresses(peerId) };
    }
    if (typeof peer === "string" || isMultiaddr(peer)) {
      const ma = typeof peer === "string" ? multiaddr(peer) : peer;
      return { peerId: targetPeerOf(ma), addrs: [ma] };
    }
    const peerId = canonicalPeerId(peer.peerId);
    const advertised: Multiaddr[] = [];
    for (const text of peer.addrs) {
      let ma: Multiaddr;
      let target: string | undefined;
      try {
        ma = multiaddr(text);
        target = targetPeerOf(ma);
      } catch {
        continue;
      }
      if (target !== undefined && target !== peerId) {
        continue;
      }
      advertised.push(target === undefined ? ma.encapsulate(`/p2p/${peerId}`) : ma);
    }
    return { peerId, addrs: [...advertised, ...this.relayedAddresses(peerId)] };
  }

  /** `<router>/p2p-circuit/p2p/<peer>` through every router that admitted this member. */
  relayedAddresses(peerId: string): Multiaddr[] {
    return this.routers.filter((r) => !this.banned.has(r.peerId)).map((r) => r.addr.encapsulate(`/p2p-circuit/p2p/${peerId}`));
  }

  /** Connects to a peer and runs the mutual auth handshake, returning its verified credential. */
  async authenticate(peer: Peer, signal?: AbortSignal): Promise<VerifiedBiscuit> {
    const conn = await this.connect(peer, signal);
    return authenticateWithPeer(conn, this.mesh.authFrame(), this.mesh.credential.controlPlaneKeys, signal);
  }

  /**
   * Asks the directory for peers offering a service: `"mcp://calc"`, the
   * same string callTool and request take, or a type alone (`"mcp"`) for
   * every service of that type, or (type, name). A router this member holds
   * answers; bounded by the timeout.
   */
  async discover(service: string, name?: string, options: { timeoutMs?: number; limit?: number } = {}): Promise<DiscoveredProvider[]> {
    const target = service.includes("://") ? parseServiceTarget(service) : { type: service, name };
    if (!isServiceType(target.type)) {
      throw new Error(`service type must be mcp, inference, a2a, egress or acp, got ${JSON.stringify(target.type)}`);
    }
    const key = await serviceKey(target.type, target.name);
    const signal = AbortSignal.timeout(options.timeoutMs ?? DISCOVERY_TIMEOUT_MS);
    const limit = options.limit ?? 20;
    const found = new Map<string, DiscoveredProvider>();
    for (const record of await findProviders(this.#directoryRouters(), key, limit, signal)) {
      if (record.peerId === this.peerId) {
        continue;
      }
      const entry = found.get(record.peerId) ?? { peerId: record.peerId, addrs: [] };
      for (const text of record.addrs) {
        if (!entry.addrs.includes(text)) {
          entry.addrs.push(text);
        }
      }
      found.set(record.peerId, entry);
    }
    return [...found.values()].slice(0, limit);
  }

  /**
   * Opens an MCP session with a provider for targetService ("mcp://<name>",
   * or "" for the provider's own catalog tools).
   */
  async openMCP(peer: Peer, targetService: string, options: MCPSessionOptions = {}): Promise<MCPSession> {
    const conn = await this.connect(peer, options.signal);
    const wireBiscuit = await this.#wireBiscuit();
    return openMCPSession(conn, encodeAuthFrame(wireBiscuit, targetService), this.mesh.credential.controlPlaneKeys, { ...options, policyRules: this.policyRules }, this.#egressRequireLabels);
  }

  /**
   * Opens a raw authenticated /mesh/acp/1.0.0 bidirectional pass-through stream
   * to a command-backed ACP service (acp://<name>). For HTTP+SSE ACP services
   * (such as agentmesh-node acp serve or meshnet.ListenACP), use session.fetch()
   * directly against http://agentmesh.local/mesh/<peer_id>/acp/<name>/...
   */
  async openACPStream(peer: Peer, serviceNameOrURI: string, options: ACPStreamOptions = {}): Promise<ACPStream> {
    const targetService = normalizeACPServiceTarget(serviceNameOrURI);
    const conn = await this.connect(peer, options.signal);
    const wireBiscuit = await this.#wireBiscuit();
    return openACPStream(
      conn,
      encodeAuthFrame(wireBiscuit, targetService),
      this.mesh.credential.controlPlaneKeys,
      { ...options, policyRules: this.policyRules },
      this.#egressRequireLabels,
    );
  }

  /** Lists the tools a provider serves for a service. */
  async listTools(peer: Peer, targetService: string, options: MCPSessionOptions = {}): Promise<{ name: string; description?: string }[]> {
    const mcp = await this.openMCP(peer, targetService, options);
    try {
      const tools = await listMCPTools(mcp.client, options.signal);
      return tools.map((t) => (t.description !== undefined ? { name: t.name, description: t.description } : { name: t.name }));
    } finally {
      await mcp.close();
    }
  }

  /** Calls one tool on a provider's service. */
  async callTool(peer: Peer, targetService: string, tool: string, args: Record<string, unknown> = {}, options: MCPSessionOptions = {}): Promise<ToolCallResult> {
    const mcp = await this.openMCP(peer, targetService, options);
    try {
      const result = await mcp.client.callTool(
        { name: tool, arguments: args },
        undefined,
        options.signal === undefined ? undefined : { signal: options.signal },
      );
      const content = Array.isArray(result.content) ? (result.content as Array<{ type: string; text?: string }>) : [];
      return {
        isError: result.isError === true,
        text: content.filter((c) => c.type === "text" && typeof c.text === "string").map((c) => c.text as string),
        raw: result,
      };
    } finally {
      await mcp.close();
    }
  }

  /** Refreshes now and reschedules; exposed so a caller can force it. */
  async refresh(): Promise<void> {
    await this.#refreshCredential();
    if (!this.#isTaskView) {
      this.#scheduleRefresh();
    }
  }

  /**
   * Trades the credential for a fresh one and shows it to every router this
   * member is connected to. A router admits a peer until the biscuit it was
   * shown expires, whatever the connection does; a refreshed credential it
   * never sees leaves it refusing this member's relay circuits once the old
   * one lapses, with every connection still open.
   */
  #refreshCredential(): Promise<void> {
    this.#refreshing = (async () => {
      await this.mesh.refresh();
      await this.#readmitRouters();
    })();
    return this.#refreshing;
  }

  /**
   * Runs the handshake again on the open connection to each admitted
   * router; the router records the expiry of the credential it is shown.
   * A router without an open connection is left to keepRouters and the
   * connection:open listener, which handshake on the next connection.
   */
  async #readmitRouters(): Promise<void> {
    await Promise.all(
      this.routers.map(async (r) => {
        const conn = this.node.getConnections(peerIdFromString(r.peerId)).find((c) => c.status === "open");
        if (conn === undefined) {
          return;
        }
        try {
          await this.#authenticateRouter(conn);
        } catch {
          // The router keeps the admission it has until the old credential lapses.
        }
      }),
    );
  }

  /**
   * Pulls keys, bans, router addresses and the mesh policy from the control
   * plane now, then applies them: a newly
   * banned peer is hung up on. Concurrent
   * calls share one pull. Errors of individual parts are in the result, not
   * thrown.
   */
  sync(): Promise<ControlPlaneSync> {
    this.#syncing ??= this.#syncOnce().finally(() => {
      this.#syncing = undefined;
    });
    return this.#syncing;
  }

  async #syncOnce(): Promise<ControlPlaneSync> {
    const signal = this.#closeController.signal;
    const result = await this.mesh.syncControlPlane(signal);
    if (result.keysChanged) {
      this.#egressVerdicts.clear();
    }
    if (this.#closed) {
      return result;
    }
    if (result.refreshed) {
      await this.#readmitRouters();
    }
    if (result.bannedPeerIds !== undefined) {
      const { banned } = this.banned.reconcile(canonicalPeerIds(result.bannedPeerIds), result.fetchedAt);
      await Promise.all(banned.map((peerId) => this.#evict(peerId)));
    }
    if (this.#closed) {
      return result;
    }
    if (this.#heldRouterIds.size < this.#wantRouters()) {
      await this.topUpRouters(signal).catch(() => {});
    }
    if (!this.#closed) {
      void this.keepRouters().catch(() => {});
    }
    if (this.#closed) {
      return result;
    }
    // The policy is what grants a provider the service it serves (requirePublish).
    try {
      await this.syncPolicy(signal);
    } catch (err) {
      if (!this.#closed) {
        result.errors.push(`policy: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return result;
  }

  /** Asks for a pull soon, after a random delay so a fleet told at once does not pull at once. */
  triggerSync(): void {
    // A triggered pull already due covers this event too, like a one-slot
    // channel: a burst of events does not keep pushing its timer back.
    if (this.#closed || this.#syncTriggered) {
      return;
    }
    this.#syncTriggered = true;
    this.#scheduleSync(Math.floor(Math.random() * (this.#syncJitterMs + 1)));
  }

  #scheduleSync(delayMs: number): void {
    clearTimeout(this.#syncTimer);
    const clampedDelay = Math.min(MAX_TIMEOUT_MS, Math.max(0, Number.isFinite(delayMs) ? delayMs : 0));
    this.#syncTimer = setTimeout(() => {
      this.#syncTriggered = false;
      const run = ++this.#syncRuns;
      // A pull in flight may have read the control plane before this one was
      // asked for, so it is not shared: this one starts when it ends.
      (this.#syncing ?? Promise.resolve())
        .catch(() => {})
        .then(() => (this.#closed ? undefined : this.sync()))
        .catch(() => {})
        .finally(() => {
          // A trigger that came in meanwhile keeps its own, earlier timer, and
          // a pull queued behind this one schedules the next when it ends.
          if (!this.#closed && this.#syncIntervalMs > 0 && !this.#syncTriggered && run === this.#syncRuns) {
            // Stretched by up to a tenth so a fleet started together does not pull together.
            this.#scheduleSync(this.#syncIntervalMs + Math.floor(Math.random() * (this.#syncIntervalMs / 10 + 1)));
          }
        });
    }, clampedDelay);
    this.#syncTimer.unref?.();
  }

  #purgeEgressVerdictsForPeer(peerId: string): void {
    const prefix = `${peerId}|`;
    for (const key of this.#egressVerdicts.keys()) {
      if (key.startsWith(prefix)) {
        this.#egressVerdicts.delete(key);
      }
    }
  }

  #recordEgressVerdict(key: string, expiry: Date, nowMs: number): void {
    this.#egressVerdicts.delete(key);
    if (this.#egressVerdicts.size >= MAX_EGRESS_VERDICTS) {
      for (const [k, exp] of this.#egressVerdicts) {
        if (exp.getTime() <= nowMs) {
          this.#egressVerdicts.delete(k);
        }
      }
      while (this.#egressVerdicts.size >= MAX_EGRESS_VERDICTS) {
        const oldest = this.#egressVerdicts.keys().next().value;
        if (oldest === undefined) {
          break;
        }
        this.#egressVerdicts.delete(oldest);
      }
    }
    this.#egressVerdicts.set(key, expiry);
  }

  /** Drops a banned peer's connections, router admission, and cached verdicts. */
  async #evict(peerId: string): Promise<void> {
    let canonical = peerId;
    try {
      canonical = canonicalPeerId(peerId);
    } catch {
      // Non-canonical input; still drop any matching verdicts/connections.
    }
    this.#purgeEgressVerdictsForPeer(canonical);
    await this.#detachRouter(canonical);
  }

  /**
   * The control plane's gossip events, relayed by the routers. The topic
   * validator drops anything not signed by a trusted control plane key, so
   * a peer whose libp2p key signed the envelope still cannot get an
   * unsigned event through; a stale event is ignored, not penalized.
   */
  #listenForEvents(): void {
    const pubsub = this.node.services.pubsub;
    pubsub.topicValidators.set(GOSSIP_EVENTS_TOPIC, (_peer, message) => {
      if (message.type !== "signed") {
        return TopicValidatorResult.Reject;
      }
      return verifyMeshEvent(message.data, this.mesh.credential.controlPlaneKeys) !== undefined ? TopicValidatorResult.Accept : TopicValidatorResult.Reject;
    });
    pubsub.addEventListener("message", (evt) => {
      if (evt.detail.topic !== GOSSIP_EVENTS_TOPIC) {
        return;
      }
      const event = verifyMeshEvent(evt.detail.data, this.mesh.credential.controlPlaneKeys);
      if (event === undefined) {
        return;
      }
      switch (event.type) {
        case MeshEvent_Type.BANNED:
          // Not persisted: a restarted member picks the ban back up from /info.
          if (this.banned.add(event.peerId, timestampMs(event.eventTime))) {
            void this.#evict(event.peerId);
          }
          break;
        case MeshEvent_Type.KEY_ROTATION:
          if (event.newPublicKey.length === 32) {
            this.mesh.addTrustedKey(event.newPublicKey);
          }
          this.triggerSync();
          break;
        case MeshEvent_Type.POLICY_UPDATE:
          this.triggerSync();
          break;
      }
    });
    pubsub.subscribe(GOSSIP_EVENTS_TOPIC);
  }

  /**
   * The mesh policy rules this member checks providers against, as the
   * control plane rendered them (PolicyConfigGetResponse.datalog_rules).
   * Empty until the first control plane sync or syncPolicy().
   */
  get policyRules(): string[] {
    return this.#policyRulesRef.current ?? [];
  }

  /** Re-reads the mesh policy from the control plane. */
  async syncPolicy(signal?: AbortSignal): Promise<void> {
    this.#policyRulesRef.current = await this.mesh.controlPlane.policyRules(this.mesh.identity, this.mesh.credential.biscuit, signal);
    this.#egressVerdicts.clear();
  }

  /**
   * Calls an inference or A2A service on a provider over /libp2p-http, the
   * way agentmesh-node's egress proxy does for /mesh/<peer>/<type>/<name>/<path>.
   */
  async request(peer: Peer, targetService: string, path: string, options: HTTPRequestOptions = {}): Promise<HTTPResponse> {
    const conn = await this.#egressConnection(peer, targetService, options.signal);
    const wireBiscuit = await this.#wireBiscuit();
    return httpRequestOverStream(conn, wireBiscuit, targetService, path, options);
  }

  /**
   * The connection an HTTP call goes out on, its peer verified as an enrolled
   * node holding the floor and granted the service before anything is sent
   * (agentmesh-node's VerifyProvider).
   */
  async #egressConnection(peer: Peer, targetService: string, signal?: AbortSignal): Promise<Connection> {
    const conn = await this.connect(peer, signal);
    const remotePeerId = conn.remotePeer.toString();
    if (this.banned.has(remotePeerId)) {
      throw new Error(`peer ${remotePeerId} is banned by the control plane`);
    }
    const verdict = `${remotePeerId}|${targetService}`;
    const nowMs = Date.now();
    const until = this.#egressVerdicts.get(verdict);
    if (until !== undefined) {
      if (until.getTime() > nowMs) {
        // Refresh insertion order for bounded LRU eviction.
        this.#egressVerdicts.delete(verdict);
        this.#egressVerdicts.set(verdict, until);
        return conn;
      }
      this.#egressVerdicts.delete(verdict);
    }
    const provider = await authenticateWithPeer(conn, this.mesh.authFrame(), this.mesh.credential.controlPlaneKeys, signal);
    // Only nodes host services; a router's or an admin's credential is a member, not a provider.
    requireRole(provider, ROLE_NODE);
    await requirePublish(provider, targetService, this.policyRules);
    requireEgressLabels(provider, this.#egressRequireLabels);
    const verifiedAtMs = Date.now();
    const providerExpMs = provider.expiration instanceof Date ? provider.expiration.getTime() : verifiedAtMs + EGRESS_VERDICT_TTL_MS;
    const verdictExpiryMs = Math.min(verifiedAtMs + EGRESS_VERDICT_TTL_MS, providerExpMs);
    if (verdictExpiryMs > verifiedAtMs) {
      this.#recordEgressVerdict(verdict, new Date(verdictExpiryMs), verifiedAtMs);
    }
    return conn;
  }

  /**
   * A `fetch` bound to the mesh, for clients built on fetch such as the A2A
   * SDK's (`fetchImpl`): a request to http://mesh/mesh/<peer-id>/<type>/<name>/<path>
   * is carried to that peer over /libp2p-http with this member's credential.
   * Response bodies stream, so message/stream works. See MeshSession.meshURL.
   */
  fetch(): typeof fetch {
    return async (input, init) => {
      const request = new Request(input, init);
      const { peerId, target } = splitMeshURL(new URL(request.url));
      const targetPath = target.split("?", 1)[0] ?? target;
      const [svcType = "", svcName = ""] = targetPath.slice(1).split("/");
      const callerSignal = init?.signal ?? undefined;
      // new Request() always creates a non-aborted signal even when the caller
      // passed none; combine with CONNECT_TIMEOUT_MS so connect() keeps its
      // own timeout while still honoring an abort on an input Request's signal.
      const connectSignal = callerSignal ?? AbortSignal.any([request.signal, AbortSignal.timeout(CONNECT_TIMEOUT_MS)]);
      const conn = await this.#egressConnection(peerId, `${svcType}://${svcName}`, connectSignal);
      const streamOptions: { signal?: AbortSignal } = {};
      if (callerSignal !== undefined) {
        streamOptions.signal = callerSignal;
      }
      const wireBiscuit = await this.#wireBiscuit();
      return fetchOverStream(conn, wireBiscuit, request, streamOptions);
    };
  }

  #scheduleRefresh(): void {
    if (this.#closed || this.#isTaskView) {
      return;
    }
    clearTimeout(this.#refreshTimer);
    const remainingMs = this.mesh.credential.expiration * 1000 - Date.now();
    this.#armRefreshTimer(Date.now() + refreshDelayMs(remainingMs, this.#refreshLeadMs));
  }

  #armRefreshTimer(dueAtMs: number): void {
    const delay = Math.min(MAX_TIMEOUT_MS, Math.max(0, dueAtMs - Date.now()));
    this.#refreshTimer = setTimeout(() => {
      if (this.#closed) {
        return;
      }
      // Delays longer than MAX_TIMEOUT_MS (~24.85 days) wake early to prevent
      // 32-bit timer overflow; wait on until the refresh is actually due. The
      // due time is kept rather than recomputed, which would halve a
      // short-lived credential's wait again on every wake.
      if (dueAtMs - Date.now() > MIN_REFRESH_DELAY_MS) {
        this.#armRefreshTimer(dueAtMs);
        return;
      }
      this.#refreshCredential().then(
        () => this.#scheduleRefresh(),
        () => {
          if (!this.#closed) {
            const retryDelay = Math.min(MAX_TIMEOUT_MS, Math.max(0, this.#refreshRetryMs));
            this.#refreshTimer = setTimeout(() => this.#scheduleRefresh(), retryDelay);
            this.#refreshTimer.unref?.();
          }
        },
      );
    }, delay);
    // A pending refresh must not keep an otherwise finished process alive.
    this.#refreshTimer.unref?.();
  }

  async close(): Promise<void> {
    this.#closed = true;
    this.#closeController.abort();
    clearTimeout(this.#refreshTimer);
    clearTimeout(this.#syncTimer);
    clearInterval(this.#routerTimer);
    if (!this.#isTaskView) {
      await this.node.stop();
    }
    // A refresh or pull in flight saves the credential when it lands; once
    // close() returns, nothing this session started writes the state again.
    await Promise.allSettled([this.#refreshing, this.#syncing]);
  }
}

export interface SelectRoutersOptions {
  selector?: Record<string, string>;
  prefer?: Record<string, string>;
  attached?: ReadonlySet<string>;
  shunned?: ReadonlyMap<string, number>;
  nowMs?: number;
  random?: () => number;
}

/**
 * Builds router candidates from ControlPlaneInfoResponse.routers, falling back
 * to router_addresses when routers is empty (an older control plane). When
 * routerMetadata is provided alongside explicit fallbackAddresses, labels and
 * load from routerMetadata are attached by peerId.
 */
export function candidatesFromRouterInfos(
  routers: readonly RouterInfo[],
  fallbackAddresses: readonly string[],
  routerMetadata: readonly RouterInfo[] = [],
): RouterCandidate[] {
  if (routers.length > 0) {
    const out: RouterCandidate[] = [];
    for (const r of routers) {
      let peerId: string | undefined;
      if (r.peerId !== "") {
        try {
          peerId = canonicalPeerId(r.peerId);
        } catch {
          peerId = undefined;
        }
      }
      const addrs: Multiaddr[] = [];
      for (const raw of r.addresses) {
        let ma: Multiaddr;
        try {
          ma = multiaddr(raw);
        } catch {
          continue;
        }
        const target = targetPeerOf(ma);
        if (peerId === undefined && target !== undefined) {
          peerId = target;
        }
        if (peerId !== undefined && (target === undefined || target === peerId)) {
          addrs.push(target === undefined ? ma.encapsulate(`/p2p/${peerId}`) : ma);
        }
      }
      if (peerId === undefined || addrs.length === 0) {
        continue;
      }
      out.push({
        peerId,
        addresses: addrs,
        labels: { ...r.labels },
        connections: r.connections,
        connectionLimit: r.connectionLimit,
      });
    }
    return out;
  }

  const metaByPeer = new Map<string, RouterInfo>();
  for (const r of routerMetadata) {
    if (r.peerId !== "") {
      try {
        metaByPeer.set(canonicalPeerId(r.peerId), r);
      } catch {
        // Ignore malformed peer IDs.
      }
    }
  }

  const byId = new Map<string, RouterCandidate>();
  for (const raw of fallbackAddresses) {
    let ma: Multiaddr;
    try {
      ma = multiaddr(raw);
    } catch {
      continue;
    }
    const peerId = targetPeerOf(ma);
    if (peerId === undefined) {
      continue;
    }
    const existing = byId.get(peerId);
    if (existing !== undefined) {
      existing.addresses.push(ma);
    } else {
      const meta = metaByPeer.get(peerId);
      byId.set(peerId, {
        peerId,
        addresses: [ma],
        labels: meta !== undefined ? { ...meta.labels } : {},
        connections: meta?.connections ?? 0,
        connectionLimit: meta?.connectionLimit ?? 0,
      });
    }
  }
  return [...byId.values()];
}

function matchesLabels(routerLabels: Record<string, string>, selector: Record<string, string> | undefined): boolean {
  if (selector === undefined) {
    return true;
  }
  for (const [k, v] of Object.entries(selector)) {
    if (routerLabels[k] !== v) {
      return false;
    }
  }
  return true;
}

function countMatchingLabels(routerLabels: Record<string, string>, prefer: Record<string, string> | undefined): number {
  if (prefer === undefined) {
    return 0;
  }
  let n = 0;
  for (const [k, v] of Object.entries(prefer)) {
    if (routerLabels[k] === v) {
      n++;
    }
  }
  return n;
}

function routerLoad(c: RouterCandidate): number {
  if (c.connectionLimit <= 0) {
    return 0.5;
  }
  const load = c.connections / c.connectionLimit;
  if (load < 0) {
    return 0;
  }
  if (load > 1) {
    return 1;
  }
  return load;
}

/**
 * Picks up to k routers from candidates, mirroring agentmesh-node's selectRouters:
 * filters by selector, excludes already-attached and currently-shunned routers,
 * and orders by matching prefer labels (descending) then load + jitter (ascending).
 */
export function selectRouters(candidates: readonly RouterCandidate[], k: number, options: SelectRoutersOptions = {}): RouterCandidate[] {
  if (k <= 0) {
    return [];
  }
  const nowMs = options.nowMs ?? Date.now();
  const rand = options.random ?? Math.random;
  const scored: Array<{ candidate: RouterCandidate; preferScore: number; load: number }> = [];
  for (const c of candidates) {
    if (options.attached?.has(c.peerId) === true) {
      continue;
    }
    const shunExpiry = options.shunned?.get(c.peerId);
    if (shunExpiry !== undefined && shunExpiry > nowMs) {
      continue;
    }
    if (!matchesLabels(c.labels, options.selector)) {
      continue;
    }
    scored.push({
      candidate: c,
      preferScore: countMatchingLabels(c.labels, options.prefer),
      load: routerLoad(c) + rand() * 0.05,
    });
  }
  scored.sort((a, b) => {
    if (a.preferScore !== b.preferScore) {
      return b.preferScore - a.preferScore;
    }
    return a.load - b.load;
  });
  return scored.slice(0, k).map((s) => s.candidate);
}

/**
 * Implements AgentMesh.join(); lives here to keep mesh.ts free of libp2p.
 * timeoutMs bounds a join whose caller passed no signal.
 */
export async function joinMesh(mesh: AgentMesh, options: JoinOptions = {}, timeoutMs = JOIN_TIMEOUT_MS): Promise<MeshSession> {
  const signal = options.signal ?? AbortSignal.timeout(timeoutMs);
  // Why the join stopped: the caller's reason, or its own timeout.
  const stopReason = () => (options.signal !== undefined ? errorText(signal.reason) : `timed out after ${timeoutMs}ms`);
  // The pull agentmesh-node makes before it starts: a member resuming from its
  // state directory after a key rotation would otherwise verify the routers,
  // which already hold credentials under the new key, against the keys it
  // persisted, and the sync that would have brought the new key runs only
  // once joined. Best effort; the stored credential serves when the control
  // plane cannot be reached.
  let preJoinSync: ControlPlaneSync | undefined;
  try {
    preJoinSync = await mesh.syncControlPlane(AbortSignal.any([signal, AbortSignal.timeout(JOIN_SYNC_TIMEOUT_MS)]));
  } catch {
    // Joining goes on with what the credential holds, unless the caller
    // stopped the join while the control plane kept it waiting.
    if (signal.aborted) {
      throw new Error(`join stopped while syncing with the control plane: ${stopReason()}`);
    }
  }
  const rawAddrs = options.routerAddresses ?? mesh.credential.routerAddresses;
  if (rawAddrs.length === 0 && mesh.routers.length === 0) {
    throw new Error(options.routerAddresses === undefined ? "credential lists no router addresses; the control plane had no active router at enrollment" : "routerAddresses names no router");
  }
  // Validate explicit routerAddresses up front so malformed multiaddrs fail fast.
  for (const a of rawAddrs) {
    multiaddr(a);
  }

  const banned = new BanSet();
  if (preJoinSync?.bannedPeerIds !== undefined) {
    banned.reconcile(canonicalPeerIds(preJoinSync.bannedPeerIds), preJoinSync.fetchedAt);
  }
  const node = await createMeshHost(mesh.identity, { ...options, banned });
  let session: MeshSession | undefined;
  try {
    // A held router is reached directly and opens a go-away only on a direct
    // connection, so the handler keeps refusing relayed (limited) ones.
    await node.handle(
      GOAWAY_PROTOCOL,
      goAwayStreamHandler({
        isHeldRouter: (peerId) => session?.isHeldRouter(peerId) === true,
        onGoAway: (peerId, msg, retryAfterMs) => session?.handleGoAway(peerId, msg, retryAfterMs),
      }),
    );

    session = new MeshSession(mesh, node, [], banned, options);
    const failures = await session.topUpRouters(signal);
    // One admitted router is enough to be on the mesh; only the caller's own
    // signal turns that into a failure.
    if (options.signal?.aborted === true || session.routers.length === 0) {
      const detail = failures.length > 0 ? `:\n  ${failures.join("\n  ")}` : "";
      throw new Error(signal.aborted ? `join stopped: ${stopReason()}${detail}` : `no router admitted this member${detail}`);
    }
    return session;
  } catch (err) {
    if (session !== undefined) {
      await session.close().catch(() => {});
    } else {
      await Promise.resolve(node.stop()).catch(() => {});
    }
    throw err;
  }
}

// libp2p fails a dial to several addresses with one AggregateError whose message names none of the reasons.
function errorText(err: unknown): string {
  if (err instanceof AggregateError) {
    return err.errors.map(errorText).join("; ");
  }
  return err instanceof Error ? err.message : String(err);
}

/** Combines an optional outer abort signal with a per-step timeout. */
function boundSignal(outer: AbortSignal | undefined, ms: number): AbortSignal {
  const timeout = AbortSignal.timeout(ms);
  return outer === undefined ? timeout : AbortSignal.any([outer, timeout]);
}

/** Sleeps without keeping the process alive, resolving early if signal aborts. */
function sleepUnref(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/** The peer a multiaddr ends at, in canonical form: its trailing `/p2p/<id>`, or undefined for a relay address with no target yet. */
function targetPeerOf(ma: Multiaddr): string | undefined {
  const last = ma.getComponents().at(-1);
  return last?.name === "p2p" && last.value !== undefined ? canonicalPeerId(last.value) : undefined;
}

/** The remote address of a connection, ending in `/p2p/<peerId>`. */
function connectedAddress(conn: Connection, peerId: string): Multiaddr {
  return targetPeerOf(conn.remoteAddr) === undefined ? conn.remoteAddr.encapsulate(`/p2p/${peerId}`) : conn.remoteAddr;
}

/** Canonicalizes a list from the control plane, dropping entries that are not peer IDs. */
function canonicalPeerIds(ids: string[]): string[] {
  const out: string[] = [];
  for (const id of ids) {
    try {
      out.push(canonicalPeerId(id));
    } catch {
      // Not a peer ID; it can match nothing, so it bans nothing.
    }
  }
  return out;
}
