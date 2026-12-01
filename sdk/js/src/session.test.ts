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

// A mesh in one process: a fake control plane behind fetch, a fake router
// (js-libp2p with a relay server and the auth handshake) and a peer that
// reaches the member through the router. The real router and control
// plane are exercised by tests/integration/sdk_join_test.go.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { durationFromMs, timestampFromMs } from "@bufbuild/protobuf/wkt";
import { yamux } from "@chainsafe/libp2p-yamux";
import { circuitRelayServer, circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { privateKeyFromProtobuf } from "@libp2p/crypto/keys";
import { peerIdFromString } from "@libp2p/peer-id";
import { identify, identifyPush } from "@libp2p/identify";
import type { Libp2p } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { lpStream } from "@libp2p/utils";
import { DIRECTORY_PROTOCOL, peerKey, serviceKey } from "./discovery.ts";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolResultSchema, ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import { multiaddr } from "@multiformats/multiaddr";
import { createLibp2p } from "libp2p";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { AUTH_HANDLER_OPTIONS, AUTH_HANDSHAKE_TIMEOUT_MS, AUTH_PROTOCOL, AuthRejectedError, GOAWAY_MAX_RETRY_AFTER_MS, GOAWAY_PROTOCOL, ROUTER_SHUN_DURATION_MS, authenticateWithPeer, authStreamHandler, clampGoAwayRetryAfterMs } from "./auth.ts";
import { BiscuitVerificationError, ROLE_ROUTER, loadBiscuit, verifyPeerBiscuit } from "./biscuit.ts";
import { nodesCatalogChallenge } from "./challenges.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { encodeAuthFrame } from "./credential.ts";
import { NodeCatalogReportSchema, PolicyConfigGetResponseSchema, type NodeCatalogReport } from "./gen/agentmesh_pb.ts";
import { BootstrapEnrollRequestSchema, BootstrapEnrollResponseSchema, ControlPlaneInfoResponseSchema, EnrollmentStatus, KeysResponseSchema, AuthFrameSchema, DirectoryRequestSchema, DirectoryResponseSchema, PeerRecordSchema, RouterGoAwaySchema, RouterGoAway_Reason, RouterInfoSchema, TokenRefreshRequestSchema, TokenRefreshResponseSchema, type RouterInfo } from "./gen/agentmesh_pb.ts";
import { Identity, verifyEd25519 } from "./identity.ts";
import { HTTP_HANDLER_OPTIONS, HTTP_PROTOCOL, a2aEndpoint, httpIngressHandler } from "./libp2p-http.ts";
import { LabelsNotSatisfiedError, openMCPSession } from "./mcp.ts";
import { AgentMesh } from "./mesh.ts";
import { JOIN_SYNC_TIMEOUT_MS, JOIN_TIMEOUT_MS, MeshSession, candidatesFromRouterInfos, joinMesh, selectRouters, type JoinOptions } from "./session.ts";

type Wasm = Awaited<ReturnType<typeof loadBiscuit>>;
type KeyPair = InstanceType<Wasm["KeyPair"]>;

let wasm: Wasm;
// The control plane's signing key, as an Identity so a test can sign /keys
// with it and as the biscuit key pair that mints credentials.
const cpIdentity = Identity.generate();
let cpKeyPair: KeyPair;
let cpKey: Uint8Array;
let router: Libp2p;
let routerAddr: string;
let routerBiscuit: Uint8Array;

/** The biscuit key pair of an Identity: the same Ed25519 key under both libraries. */
function biscuitKeyPair(identity: Identity): KeyPair {
  return wasm.KeyPair.fromPrivateKey(wasm.PrivateKey.fromBytes(identity.toLibp2pPrivateKey().subarray(4, 36), wasm.SignatureAlgorithm.Ed25519));
}

function mint(peerId: string, role: string, expiration = "2035-01-01T00:00:00Z", labels: Record<string, string> = {}, signer: KeyPair = cpKeyPair): Uint8Array {
  const b = wasm.Biscuit.builder();
  b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
  b.addFact(wasm.Fact.fromString(`client_peer_id(${JSON.stringify(peerId)})`));
  b.addFact(wasm.Fact.fromString(`expiration(${expiration})`));
  b.addFact(wasm.Fact.fromString(`role(${JSON.stringify(role)})`));
  if (role === ROLE_NODE) {
    // The node role of these meshes serves everything.
    b.addFact(wasm.Fact.fromString("granted_publish_all_types(true)"));
  }
  for (const [k, v] of Object.entries(labels)) {
    b.addFact(wasm.Fact.fromString(`label(${JSON.stringify(k)}, ${JSON.stringify(v)})`));
  }
  return b.build(signer.getPrivateKey()).toBytes();
}

// What the control plane renders for a policy granting the node role every
// A2A service, mcp://calc and the catalog on any target, and nothing else.
const POLICY_RULES = [
  `granted_service_all("a2a") <- role("mesh:role:node")`,
  `granted_service_all("mesh:system") <- role("mesh:role:node")`,
  `granted_service_exact("mcp", "calc") <- role("mesh:role:node")`,
  `granted_service_exact("system", "mesh.catalog") <- role("mesh:role:node")`,
  `target_unrestricted(true) <- role("mesh:role:node")`,
];

/** Every POST /nodes/catalog the fake control plane took. */
const catalogReports: Array<{ authorization: string; ts: number; sig: Uint8Array; report: NodeCatalogReport }> = [];
/**
 * When set, the next POST /nodes/catalog is held until release(); a report
 * that arrives while it is held overtook it, is taken first and releases it.
 */
let heldReport: { gate: Promise<void>; release(): void; arrived: boolean } | undefined;

function holdNextReport(): { gate: Promise<void>; release(): void; arrived: boolean } {
  let release = (): void => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  return { gate, release: () => release(), arrived: false };
}
/** How many GET /policies the fake control plane answers with 500 before it answers again. */
let policyFailures = 0;

function proto(bytes: Uint8Array): Response {
  return new Response(Buffer.from(bytes), { status: 200, headers: { "Content-Type": "application/x-protobuf" } });
}

/**
 * Approves every enrollment with a biscuit bound to the requesting peer.
 * /info lists routerAddresses as they are at the time of the request, so a
 * test that changes the array has the member pull the change.
 */
function fakeControlPlane(routerAddresses: string[], routers: RouterInfo[] = []): typeof fetch {
  return (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const req = new Request(input, init);
    const path = new URL(req.url).pathname;
    if (req.method === "POST" && path === "/enroll") {
      const enroll = fromBinary(BootstrapEnrollRequestSchema, new Uint8Array(await req.arrayBuffer()));
      return proto(
        toBinary(
          BootstrapEnrollResponseSchema,
          create(BootstrapEnrollResponseSchema, {
            status: EnrollmentStatus.APPROVED,
            biscuitToken: mint(enroll.peerId, ROLE_NODE),
            controlPlanePublicKey: cpKey,
            routerAddresses,
            expireTime: timestampFromMs(Date.now() + 3600_000),
          }),
        ),
      );
    }
    if (req.method === "GET" && path === "/keys") {
      // Unsigned: the client keeps the enrollment key when /keys cannot be verified.
      return proto(toBinary(KeysResponseSchema, create(KeysResponseSchema, { publicKeys: [cpKey], signTime: timestampFromMs(Date.now()) })));
    }
    if (req.method === "GET" && path === "/info") {
      return proto(toBinary(ControlPlaneInfoResponseSchema, create(ControlPlaneInfoResponseSchema, { routerAddresses: [...routerAddresses], routers: [...routers] })));
    }
    if (req.method === "GET" && path === "/policies") {
      if (policyFailures > 0) {
        policyFailures--;
        return new Response("policy store unavailable", { status: 500 });
      }
      return proto(toBinary(PolicyConfigGetResponseSchema, create(PolicyConfigGetResponseSchema, { datalogRules: POLICY_RULES })));
    }
    if (req.method === "POST" && path === "/nodes/catalog") {
      const body = new Uint8Array(await req.arrayBuffer());
      const hold = heldReport;
      const first = hold !== undefined && !hold.arrived;
      if (first) {
        hold.arrived = true;
        await hold.gate;
      }
      catalogReports.push({
        authorization: req.headers.get("authorization") ?? "",
        ts: Number(req.headers.get("x-mesh-challenge-ts")),
        sig: Buffer.from(req.headers.get("x-mesh-challenge-sig") ?? "", "base64url"),
        report: fromBinary(NodeCatalogReportSchema, body),
      });
      if (!first) {
        hold?.release();
      }
      return new Response(null, { status: 204 });
    }
    return new Response(`no route for ${req.method} ${path}`, { status: 404 });
  }) as typeof fetch;
}

/**
 * A control plane whose /keys and /info, once stall() is called, take the
 * request and never answer until it is aborted. paths lists every request
 * made after stall(), in order.
 */
function stallingControlPlane(routes: typeof fetch): { fetch: typeof fetch; stall(): void; paths: string[] } {
  let stalled = false;
  const paths: string[] = [];
  const stalling = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const path = new URL(new Request(input, init).url).pathname;
    if (!stalled) {
      return routes(input, init);
    }
    paths.push(path);
    if (path !== "/keys" && path !== "/info") {
      return routes(input, init);
    }
    return new Promise<Response>((_, reject) => {
      const signal = init?.signal;
      if (signal === undefined || signal === null) {
        reject(new Error(`${path} was sent without a signal and would never end`));
        return;
      }
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    });
  }) as typeof fetch;
  return { fetch: stalling, stall: () => { stalled = true; }, paths };
}

/** A libp2p host that takes the auth stream and never writes back: a router whose handshake neither completes nor fails. */
async function silentRouter(): Promise<Libp2p> {
  const node = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  await node.handle(AUTH_PROTOCOL, () => {});
  return node;
}

before(async () => {
  wasm = await loadBiscuit();
  cpKeyPair = biscuitKeyPair(cpIdentity);
  cpKey = cpIdentity.publicKeyRaw;
  assert.equal(Buffer.from(cpKey).toString("hex"), cpKeyPair.getPublicKey().toString().replace(/^ed25519\//, ""));

  router = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    // identifyPush on the receiving side, as a Go router has it: a member's
    // relay address arrives after it connected.
    services: { identify: identify(), identifyPush: identifyPush(), relay: circuitRelayServer({ reservations: { applyDefaultLimit: false } }) },
    // Every member here dials from loopback; the per-host inbound rate limit would refuse the later ones.
    connectionManager: { inboundConnectionThreshold: Infinity },
  });
  routerBiscuit = mint(router.peerId.toString(), ROLE_ROUTER);
  await router.handle(
    AUTH_PROTOCOL,
    authStreamHandler({ ownBiscuit: () => routerBiscuit, trustedKeys: () => [cpKey] }),
  );
  routerAddr = `${(router.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString()}`;
  assert.match(routerAddr, /\/p2p\/12D3Koo/);
});

after(async () => {
  await router.stop();
});

test("join authenticates with the router, reserves a relay slot and answers peers", async () => {
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const session = await mesh.join({ refreshLeadMs: 0 });
  try {
    assert.equal(session.routers.length, 1);
    assert.equal(session.routers[0]?.peerId, router.peerId.toString());
    assert.ok(session.routers[0]?.credential.roles.includes(ROLE_ROUTER));
    assert.ok(session.relayAddresses.length > 0, "no relayed address after the reservation");
    const relayed = session.relayAddresses.find((ma) => ma.toString().startsWith(routerAddr));
    assert.ok(relayed, `relayed address ${session.relayAddresses.map(String).join(",")} does not go through ${routerAddr}`);

    // The router learned the member's addresses when it connected, before
    // the reservation; the member pushes the relay address to it once it
    // has one, so a lookup that reaches this router finds the member. The
    // router keeps a peer's address without the peer's own /p2p suffix.
    const pushed = `${routerAddr}/p2p-circuit`;
    const deadline = Date.now() + 5_000;
    let known: string[] = [];
    while (Date.now() < deadline && !known.includes(pushed)) {
      known = (await router.peerStore.get(peerIdFromString(mesh.peerId))).addresses.map((a) => a.multiaddr.toString());
      if (!known.includes(pushed)) await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(known.includes(pushed), `the router holds ${JSON.stringify(known)} for the member, not its address through the router ${pushed}`);

    // A peer reaches the member through the router and both sides verify each other.
    const peerIdentity = Identity.generate();
    const peerBiscuit = mint(peerIdentity.peerId, ROLE_NODE);
    const peer = await createLibp2p({
      privateKey: privateKeyFromProtobuf(peerIdentity.toLibp2pPrivateKey()),
      transports: [tcp(), circuitRelayTransport()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify() },
    });
    try {
      const conn = await peer.dial(relayed);
      assert.equal(conn.remotePeer.toString(), mesh.peerId);
      const frame = toBinary(AuthFrameSchema, create(AuthFrameSchema, { biscuit: peerBiscuit }));
      const memberCredential = await authenticateWithPeer(conn, frame, [cpKey]);
      assert.equal(memberCredential.peerId, mesh.peerId);
      assert.deepEqual(memberCredential.roles, [ROLE_NODE]);
      assert.equal(session.authenticatedPeers.get(peerIdentity.peerId)?.toISOString(), "2035-01-01T00:00:00.000Z");

      // A forged credential gets no answer, only a closed stream.
      const forged = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
      const fb = wasm.Biscuit.builder();
      fb.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerIdentity.peerId)})`));
      fb.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
      const forgedFrame = toBinary(AuthFrameSchema, create(AuthFrameSchema, { biscuit: fb.build(forged.getPrivateKey()).toBytes() }));
      await assert.rejects(authenticateWithPeer(conn, forgedFrame, [cpKey]));
    } finally {
      await peer.stop();
    }
  } finally {
    await session.close();
  }
});

test("a router handed out as /dnsaddr still relays to peers", async () => {
  // The testnets advertise their routers as /dnsaddr/<host>/p2p/<id>, one
  // TXT lookup away from the addresses. A stub resolver answers with the
  // real router's addresses, as the records would.
  const dnsaddr = `/dnsaddr/router.test/p2p/${router.peerId.toString()}`;
  const dns = {
    query: async (domain: string) => {
      assert.equal(domain, "_dnsaddr.router.test");
      return { Answer: router.getMultiaddrs().map((ma) => ({ name: domain, type: 16, TTL: 60, data: `dnsaddr=${ma.toString()}` })) };
    },
  } as unknown as NonNullable<Parameters<typeof createLibp2p>[0]>["dns"];

  const agent = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const agentSession = await agent.join({ refreshLeadMs: 0 });
  const caller = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([dnsaddr]) });
  const callerSession = await caller.join({ refreshLeadMs: 0, dns });
  try {
    // The router is known by the address the connection was made on: the
    // relay address for a peer is dialable as it stands.
    const routerAddrs = callerSession.routers.map((r) => r.addr.toString());
    assert.deepEqual(routerAddrs, [routerAddr]);
    assert.ok(callerSession.relayAddresses.some((ma) => ma.toString().startsWith(routerAddr)), `reserved on ${callerSession.relayAddresses.map(String).join(",")}`);
    const targets = callerSession.dialTargets(agent.peerId).addrs.map(String);
    assert.deepEqual(targets, [`${routerAddr}/p2p-circuit/p2p/${agent.peerId}`]);

    const verified = await callerSession.authenticate(agent.peerId);
    assert.equal(verified.peerId, agent.peerId);
  } finally {
    await callerSession.close();
    await agentSession.close();
  }
});

test("a dropped router connection is authenticated and reserved again", async () => {
  // A router that restarts or trims the connection forgets the admission
  // and drops the reservation with it; js-libp2p does not ask a configured
  // relay again. The member notices within the check interval, runs the
  // handshake again and holds a relayed address once more.
  const handshakes: string[] = [];
  const strict = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const strictBiscuit = mint(strict.peerId.toString(), ROLE_ROUTER);
    await strict.handle(
      AUTH_PROTOCOL,
      authStreamHandler({ ownBiscuit: () => strictBiscuit, trustedKeys: () => [cpKey], onAuthenticated: (peerId) => handshakes.push(peerId) }),
    );
    const addr = (strict.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([addr]) });
    const session = await mesh.join({ refreshLeadMs: 0, relayCheckIntervalMs: 200 });
    try {
      assert.deepEqual(handshakes, [mesh.peerId]);
      const reserved = session.relayAddresses.map(String);
      assert.equal(reserved.length, 1);

      await strict.hangUp(session.node.peerId);
      const deadline = Date.now() + 10_000;
      while (session.relayAddresses.length > 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 20));
      }
      assert.equal(session.relayAddresses.length, 0, "the reservation should go with the connection");

      while ((session.relayAddresses.length === 0 || handshakes.length < 2) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.deepEqual(session.relayAddresses.map(String), reserved, "the relayed address is back");
      // Once on the connection js-libp2p reopened, once ahead of the new
      // reservation; both are the member, and both after the drop.
      assert.ok(handshakes.length >= 2, "the member authenticated again before reserving");
      assert.ok(handshakes.every((p) => p === mesh.peerId));

      // And a peer reaches the member through the router as before.
      const peer = await createLibp2p({
        transports: [tcp(), circuitRelayTransport()],
        connectionEncrypters: [tls()],
        streamMuxers: [yamux()],
        services: { identify: identify() },
      });
      try {
        const conn = await peer.dial(multiaddr(reserved[0] as string));
        assert.equal(conn.remotePeer.toString(), mesh.peerId);
      } finally {
        await peer.stop();
      }
    } finally {
      await session.close();
    }
  } finally {
    await strict.stop();
  }
});

test("a router the control plane lists elsewhere is reserved on there", async () => {
  // A router rescheduled keeps its key and comes back on another address. In
  // a mesh that hands out literal addresses there is no name to re-resolve:
  // the router is known only through the control plane's list, refreshed by
  // every pull. The member must dial the address that list names now, not
  // the one it was admitted on, and keep it for the circuits it opens.
  const identity = Identity.generate();
  const handshakes: { before: string[]; after: string[] } = { before: [], after: [] };
  const startRouter = async (name: "before" | "after") => {
    const node = await createLibp2p({
      privateKey: privateKeyFromProtobuf(identity.toLibp2pPrivateKey()),
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify(), relay: circuitRelayServer() },
    });
    const biscuit = mint(identity.peerId, ROLE_ROUTER);
    await node.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => biscuit, trustedKeys: () => [cpKey], onAuthenticated: (p) => handshakes[name].push(p) }));
    return { node, addr: (node.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString() };
  };
  const before = await startRouter("before");
  const after = await startRouter("after");
  try {
    const listed = [before.addr];
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(listed) });
    const session = await mesh.join({ refreshLeadMs: 0, relayCheckIntervalMs: 200 });
    try {
      assert.deepEqual(session.routers.map((r) => r.addr.toString()), [before.addr]);
      assert.deepEqual(handshakes, { before: [mesh.peerId], after: [] });

      // The control plane lists the router where it is now; the member pulls that. Then the old pod goes.
      listed.splice(0, listed.length, after.addr);
      await session.sync();
      assert.deepEqual(mesh.credential.routerAddresses, [after.addr]);
      await before.node.stop();

      const deadline = Date.now() + 10_000;
      while (!session.relayAddresses.some((ma) => ma.toString().startsWith(after.addr)) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.deepEqual(session.relayAddresses.map(String), [`${after.addr}/p2p-circuit/p2p/${mesh.peerId}`]);
      // On the connection's open and ahead of the reservation, as after any drop; both the member.
      assert.ok(handshakes.after.length >= 1 && handshakes.after.every((p) => p === mesh.peerId), `handshakes ${handshakes.after.join(",")}`);
      assert.deepEqual(session.routers.map((r) => r.addr.toString()), [after.addr]);
      const target = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
      assert.deepEqual(session.dialTargets(target).addrs.map(String), [`${after.addr}/p2p-circuit/p2p/${target}`]);
    } finally {
      await session.close();
    }
  } finally {
    await after.node.stop();
    await Promise.resolve(before.node.stop()).catch(() => {});
  }
});

test("a member on one router reaches a member on another", async () => {
  // The caller joined through router A only and the agent reserved on router
  // B only; the credential lists both, as the control plane's does. The
  // caller must not depend on having joined through the agent's router:
  // it admits B on the way and dials the circuit.
  const routerB = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const routerBBiscuit = mint(routerB.peerId.toString(), ROLE_ROUTER);
    const handshakesB: string[] = [];
    await routerB.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBBiscuit, trustedKeys: () => [cpKey], onAuthenticated: (p) => handshakesB.push(p) }));
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const both = [routerAddr, routerBAddr];

    const agent = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(both) });
    const agentSession = await agent.join({ refreshLeadMs: 0, routerAddresses: [routerBAddr] });
    const caller = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(both) });
    const callerSession = await caller.join({ refreshLeadMs: 0, routerAddresses: [routerAddr], reserveRelay: false });
    try {
      assert.deepEqual(agentSession.routers.map((r) => r.peerId), [routerB.peerId.toString()]);
      assert.deepEqual(callerSession.routers.map((r) => r.peerId), [router.peerId.toString()]);
      assert.deepEqual(handshakesB, [agent.peerId]);

      const verified = await callerSession.authenticate(agent.peerId, AbortSignal.timeout(15_000));
      assert.equal(verified.peerId, agent.peerId);
      // Router B admitted the caller on the way and stays admitted.
      assert.deepEqual(handshakesB, [agent.peerId, caller.peerId]);
      assert.deepEqual(callerSession.routers.map((r) => r.peerId).sort(), [router.peerId.toString(), routerB.peerId.toString()].sort());
    } finally {
      await callerSession.close();
      await agentSession.close();
    }
  } finally {
    await routerB.stop();
  }
});

test("a peer no path reaches is reported with the reason each path failed", async () => {
  // The member holds two routers, as by default, and neither relays to the
  // offline peer. The directory then lists only an address this member has
  // no transport for, and a third listed router refuses the member. Each
  // reason must reach the caller, not only the last one.
  const offline = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
  const routerB = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  const strict = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  const directory = (stream: Parameters<Parameters<Libp2p["handle"]>[1]>[0]) => {
    void (async () => {
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      const req = fromBinary(DirectoryRequestSchema, (await lp.read()).subarray());
      const resp = create(DirectoryResponseSchema, {});
      if (req.request.case === "findPeer") {
        resp.peer = create(PeerRecordSchema, { peerId: offline, addrs: [`/ip4/127.0.0.1/udp/9/quic-v1/p2p/${offline}`] });
      }
      await lp.write(toBinary(DirectoryResponseSchema, resp));
      await stream.close();
    })();
  };
  try {
    const routerBBiscuit = mint(routerB.peerId.toString(), ROLE_ROUTER);
    await routerB.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBBiscuit, trustedKeys: () => [cpKey] }));
    const otherKey = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
    const other = new Uint8Array(Buffer.from(otherKey.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
    await strict.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBiscuit, trustedKeys: () => [other] }));
    await router.handle(DIRECTORY_PROTOCOL, directory);
    await routerB.handle(DIRECTORY_PROTOCOL, directory);
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const strictAddr = (strict.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr, routerBAddr, strictAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr, routerBAddr], reserveRelay: false });
    try {
      assert.equal(session.routers.length, 2);
      await assert.rejects(session.connect(offline, AbortSignal.timeout(10_000)), (err: Error) => {
        assert.match(err.message, new RegExp(`cannot reach ${offline}`));
        assert.equal(err.message.match(/NO_RESERVATION/g)?.length, 2, `each held router's answer is kept: ${err.message}`);
        assert.match(err.message, /no valid addresses/, "the directory path's failure is reported too");
        assert.match(err.message, new RegExp(`${strictAddr}: admit: `), "the router that refused the member is reported too");
        return true;
      });
    } finally {
      await session.close();
    }
  } finally {
    await router.unhandle(DIRECTORY_PROTOCOL);
    await strict.stop();
    await routerB.stop();
  }
});

test("a directory that fails the lookup is reported with the relay's answer", async () => {
  const offline = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
  await router.handle(DIRECTORY_PROTOCOL, (stream) => {
    void (async () => {
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      await lp.read();
      await lp.write(toBinary(DirectoryResponseSchema, create(DirectoryResponseSchema, { error: "directory unavailable" })));
      await stream.close();
    })();
  });
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr], reserveRelay: false });
  try {
    await assert.rejects(session.connect(offline, AbortSignal.timeout(10_000)), (err: Error) => {
      assert.match(err.message, /NO_RESERVATION/);
      assert.match(err.message, /directory lookup: .*directory unavailable/);
      return true;
    });
  } finally {
    await session.close();
    await router.unhandle(DIRECTORY_PROTOCOL);
  }
});

test("discovery asks a held router over the directory protocol and connects to no other", async () => {
  // A member keeps no DHT: a lookup is one request to a router it holds,
  // which answers from the routers' directory. A second listed router is
  // never connected to for it.
  const otherRouter = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const otherAddr = (otherRouter.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const provider = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
    const asked: string[] = [];
    await router.handle(DIRECTORY_PROTOCOL, (stream) => {
      void (async () => {
        const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
        const req = fromBinary(DirectoryRequestSchema, (await lp.read()).subarray());
        asked.push(req.request.case ?? "");
        const resp = create(DirectoryResponseSchema, {});
        if (req.request.case === "findProviders") {
          resp.providers = [create(PeerRecordSchema, { peerId: provider, addrs: [`${routerAddr}/p2p-circuit/p2p/${provider}`] })];
        } else if (req.request.case === "findPeer" && req.request.value.peerId === provider) {
          resp.peer = create(PeerRecordSchema, { peerId: provider, addrs: [`${routerAddr}/p2p-circuit/p2p/${provider}`] });
        }
        await lp.write(toBinary(DirectoryResponseSchema, resp));
        await stream.close();
      })();
    });
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr, otherAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr], reserveRelay: false });
    try {
      const found = await session.discover("mcp", undefined, { timeoutMs: 5_000 });
      assert.deepEqual(found, [{ peerId: provider, addrs: [`${routerAddr}/p2p-circuit/p2p/${provider}`] }]);
      assert.deepEqual(session.dialTargets(provider).addrs.map(String), [`${routerAddr}/p2p-circuit/p2p/${provider}`], "the provider is reached through the held router");
      assert.deepEqual(asked, ["findProviders"]);
      const connected = session.node.getConnections().map((c) => c.remotePeer.toString());
      assert.ok(!connected.includes(otherRouter.peerId.toString()), "the member connected to a router it does not hold");
    } finally {
      await session.close();
      await router.unhandle(DIRECTORY_PROTOCOL);
    }
  } finally {
    await otherRouter.stop();
  }
});

test("a member announces where it is reached under its peer key and withdraws it on close", async () => {
  // A member with a relay reservation announces its relayed addresses so
  // that a peer on other routers finds it by ID; a member that reserves
  // nothing has nothing to announce.
  const requests: Array<{ op: string; key: Uint8Array; addrs: string[] }> = [];
  await router.handle(DIRECTORY_PROTOCOL, (stream) => {
    void (async () => {
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      const req = fromBinary(DirectoryRequestSchema, (await lp.read()).subarray());
      const value = req.request.value as { key?: Uint8Array; addrs?: string[] } | undefined;
      requests.push({ op: req.request.case ?? "", key: value?.key ?? new Uint8Array(), addrs: value?.addrs ?? [] });
      await lp.write(toBinary(DirectoryResponseSchema, create(DirectoryResponseSchema, {})));
      await stream.close();
    })();
  });
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0 });
    const relayed = session.relayAddresses.map(String).sort();
    assert.ok(relayed.length > 0, "no relayed address after the reservation");
    const key = await peerKey(session.peerId);
    assert.deepEqual(
      requests.map((r) => r.op),
      ["provide"],
    );
    assert.equal(Buffer.from(requests[0]?.key ?? []).toString("hex"), Buffer.from(key).toString("hex"));
    assert.deepEqual(requests[0]?.addrs, relayed);
    await session.close();
    assert.deepEqual(
      requests.map((r) => r.op),
      ["provide", "withdraw"],
    );
    assert.equal(Buffer.from(requests[1]?.key ?? []).toString("hex"), Buffer.from(key).toString("hex"));

    requests.length = 0;
    const silent = await mesh.join({ refreshLeadMs: 0, reserveRelay: false });
    await silent.close();
    assert.deepEqual(requests, [], "a member with no relayed address announces nothing");
  } finally {
    await router.unhandle(DIRECTORY_PROTOCOL);
  }
});

test("a peer record the router refuses is retried at the next announcement, not at every relay check", async () => {
  const refused = new Set<string>();
  const requests = await recordDirectory(refused);
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const ownKey = Buffer.from(await peerKey(mesh.peerId)).toString("hex");
  refused.add(`provide:${ownKey}`);
  const session = await mesh.join({ refreshLeadMs: 0 });
  try {
    await until(() => requests.length > 0, "the member never announced");
    assert.deepEqual(requests, [{ op: "provide", key: ownKey, service: "" }]);
    requests.length = 0;
    await session.keepRelay();
    assert.deepEqual(requests, [], "a relay check with unchanged addresses announced again");
    await assert.rejects(session.announce(), /does not grant/);
    assert.deepEqual(requests, [{ op: "provide", key: ownKey, service: "" }], "the next announcement did not try the peer record again");
  } finally {
    await session.close();
    await router.unhandle(DIRECTORY_PROTOCOL);
  }
});

/**
 * A stateful Streamable HTTP MCP server on loopback with add, sub and echo,
 * as a phone's sensor server or any third-party one: it answers only
 * requests that carry its bearer token.
 */
async function calcServer(): Promise<{ url: string; close(): Promise<void>; hold(): () => void; held(): number; open(): number }> {
  // While held, requests wait for the release; held counts those that arrived.
  let gate: Promise<void> | undefined;
  let held = 0;
  // A session stays open until its client sends DELETE.
  const sessions = new Map<string, StreamableHTTPServerTransport>();
  const server = createServer(async (req, res) => {
    if (req.headers.authorization !== "Bearer secret") {
      res.writeHead(401).end();
      return;
    }
    if (gate !== undefined) {
      held++;
      await gate;
    }
    const id = req.headers["mcp-session-id"];
    let transport = typeof id === "string" ? sessions.get(id) : undefined;
    if (transport === undefined) {
      if (typeof id === "string") {
        res.writeHead(404).end();
        return;
      }
      const mcp = new McpServer({ name: "calc", version: "0.0.1" });
      mcp.registerTool("add", { inputSchema: { a: z.number(), b: z.number() } }, async ({ a, b }) => ({ content: [{ type: "text", text: String(a + b) }] }));
      mcp.registerTool("sub", { inputSchema: { a: z.number(), b: z.number() } }, async ({ a, b }) => ({ content: [{ type: "text", text: String(a - b) }] }));
      mcp.registerTool("echo", { inputSchema: { n: z.number() } }, async ({ n }) => ({ content: [{ type: "text", text: "y".repeat(n) }] }));
      const created: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
        enableJsonResponse: true,
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid) => void sessions.set(sid, created),
        onsessionclosed: (sid) => void sessions.delete(sid),
      });
      transport = created;
      await mcp.connect(transport);
    }
    await transport.handleRequest(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    open: () => sessions.size,
    url: `http://127.0.0.1:${port}/mcp`,
    close: () => {
      server.closeAllConnections();
      return new Promise((resolve) => server.close(() => resolve()));
    },
    hold: () => {
      let release = (): void => {};
      gate = new Promise((resolve) => (release = resolve));
      held = 0;
      return () => {
        gate = undefined;
        release();
      };
    },
    held: () => held,
  };
}

/** Waits for cond, polling, and fails naming what never happened. */
async function until(cond: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!cond()) {
    assert.ok(Date.now() < deadline, what);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/**
 * Records every directory request the router takes: its operation, key and
 * service. A provide naming a service in refused is answered with the
 * error a router gives a member the policy does not let publish it.
 */
async function recordDirectory(
  refused = new Set<string>(),
  hold: { gate?: Promise<void> | undefined; held: number } = { held: 0 },
): Promise<Array<{ op: string; key: string; service: string }>> {
  const requests: Array<{ op: string; key: string; service: string }> = [];
  await router.handle(DIRECTORY_PROTOCOL, (stream) => {
    void (async () => {
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      const req = fromBinary(DirectoryRequestSchema, (await lp.read()).subarray());
      const value = req.request.value as { key?: Uint8Array; service?: string } | undefined;
      const service = value?.service ?? "";
      const op = req.request.case ?? "";
      const key = Buffer.from(value?.key ?? []).toString("hex");
      requests.push({ op, key, service });
      // hold.gate, when set, holds the next service provide until it resolves.
      if (op === "provide" && service !== "" && hold.gate !== undefined) {
        const gate = hold.gate;
        hold.gate = undefined;
        hold.held++;
        await gate;
      }
      const error = refused.has(service) || refused.has(`${op}:${key}`) ? `credential does not grant serving ${service}` : "";
      await lp.write(toBinary(DirectoryResponseSchema, create(DirectoryResponseSchema, { error })));
      await stream.close();
    })();
  });
  return requests;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

test("publishMCP announces mcp://<name> once its server answers and the router accepts, and withdraws it on unpublish and close", async () => {
  const refused = new Set<string>();
  const hold: { gate?: Promise<void> | undefined; held: number } = { held: 0 };
  const requests = await recordDirectory(refused, hold);
  const calc = await calcServer();
  const auth = { headers: { Authorization: "Bearer secret" } };
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0 });
    const [calcKey, calc2Key, typeKey] = [hex(await serviceKey("mcp", "calc")), hex(await serviceKey("mcp", "calc2")), hex(await serviceKey("mcp"))];
    const ownKey = hex(await peerKey(session.peerId));
    requests.length = 0;
    try {
      // A bad name or URL is refused; a URL with credentials would be logged with them.
      await assert.rejects(session.publishMCP("mesh.catalog", calc.url, auth), /service name/);
      await assert.rejects(session.publishMCP("calc", "http://user:secret@127.0.0.1:1/mcp"), /carries credentials/);
      await assert.rejects(mesh.join({ catalogReportIntervalMs: 0 }), /catalogReportIntervalMs must be positive/);
      // Past 2^31-1 ms, setTimeout fires at once: the member would report without pause.
      await assert.rejects(mesh.join({ catalogReportIntervalMs: 2e9 }).then((s) => s.close()), /catalogReportIntervalMs must be positive and at most/);

      // Without its token the server refuses initialize: kept, not announced. Two publishes at once both are.
      assert.deepEqual(await Promise.all([session.publishMCP("calc", calc.url), session.publishMCP("calc2", calc.url)]), ["mcp://calc", "mcp://calc2"]);
      assert.equal(requests.length, 0, `announced ${JSON.stringify(requests)} for a server that does not answer`);

      // A router that refuses the record leaves the service kept; the policy change that grants it announces it.
      refused.add("mcp://calc");
      assert.equal(await session.publishMCP("calc", calc.url, auth), "mcp://calc");
      assert.deepEqual(requests, [{ op: "provide", key: calcKey, service: "mcp://calc" }]);
      // A router that refuses the peer record does not hold back the services: it is provided last.
      refused.clear();
      refused.add(`provide:${ownKey}`);
      requests.length = 0;
      POLICY_RULES.push(`granted_service_exact("mcp", "calc2") <- role("mesh:role:node")`);
      try {
        await session.syncPolicy();
      } finally {
        POLICY_RULES.pop();
      }
      await until(() => requests.length >= 3, "the policy change announced too little");
      assert.deepEqual(requests, [
        { op: "provide", key: calcKey, service: "mcp://calc" },
        { op: "provide", key: typeKey, service: "mcp://calc" },
        { op: "provide", key: ownKey, service: "" },
      ]);
      refused.clear();

      // The record by type stays while another service of the type is published.
      await session.publishMCP("calc2", calc.url, auth);
      requests.length = 0;
      await session.unpublishMCP("calc");
      assert.deepEqual(requests, [{ op: "withdraw", key: calcKey, service: "" }]);

      // An unpublish while an announcement probes the server is not undone by that announcement.
      requests.length = 0;
      const release = calc.hold();
      const announcing = session.announce();
      await until(() => calc.held() > 0, "the announcement never probed calc2");
      await session.unpublishMCP("calc2");
      release();
      await announcing;
      // The peer record is provided after the services, so it may land between or after the withdrawals.
      const services = (): typeof requests => requests.filter((r) => r.key !== ownKey);
      assert.deepEqual(services(), [
        { op: "withdraw", key: calc2Key, service: "" },
        { op: "withdraw", key: typeKey, service: "" },
      ]);

      // An unpublish while an announcement writes the records lands after them, so the records end withdrawn.
      await session.publishMCP("calc2", calc.url, auth);
      requests.length = 0;
      let releaseProvide = (): void => {};
      hold.gate = new Promise((resolve) => (releaseProvide = resolve));
      hold.held = 0;
      const announcingAgain = session.announce();
      await until(() => hold.held > 0, "the announcement never provided calc2");
      const unpublishing = session.unpublishMCP("calc2");
      releaseProvide();
      await Promise.all([announcingAgain, unpublishing]);
      assert.deepEqual(services(), [
        { op: "provide", key: calc2Key, service: "mcp://calc2" },
        { op: "provide", key: typeKey, service: "mcp://calc2" },
        { op: "withdraw", key: calc2Key, service: "" },
        { op: "withdraw", key: typeKey, service: "" },
      ]);

      // A server that stops answering is withheld at the next announcement; the member's own record is not.
      await session.publishMCP("calc2", calc.url, auth);
      requests.length = 0;
      await calc.close();
      await session.announce();
      assert.deepEqual(requests, [{ op: "provide", key: ownKey, service: "" }]);

      // A withdrawal the router fails is logged, and the record by type is still withdrawn.
      requests.length = 0;
      refused.add(`withdraw:${calc2Key}`);
      await session.unpublishMCP("calc2");
      refused.clear();
      assert.deepEqual(requests, [
        { op: "withdraw", key: calc2Key, service: "" },
        { op: "withdraw", key: typeKey, service: "" },
      ]);
    } finally {
      await session.close();
    }

    // Leaving withdraws every record and tells the control plane the member serves nothing.
    // A catalog report in flight at close lands before the empty one, so the control plane keeps no stale list.
    const restarted = await calcServer();
    const reportHold = holdNextReport();
    heldReport = reportHold;
    const reportsBefore = catalogReports.length;
    const again = await mesh.join({ refreshLeadMs: 0, catalogReportIntervalMs: 50 });
    try {
      await again.publishMCP("calc", restarted.url, auth);
      await until(() => reportHold.arrived, "no catalog report reached the control plane");
      requests.length = 0;
      // The empty report waits for the held one, so close gives up waiting after its bound; the release lets both land.
      await again.close();
      reportHold.release();
      await until(() => catalogReports.length - reportsBefore >= 2, "the empty catalog report never arrived");
      assert.deepEqual(
        requests.map((r) => `${r.op} ${r.key}`).sort(),
        [`withdraw ${calcKey}`, `withdraw ${typeKey}`, `withdraw ${hex(await peerKey(again.peerId))}`].sort(),
      );
      assert.deepEqual(catalogReports.slice(reportsBefore).map((r) => r.report.services.length), [1, 0]);
    } finally {
      heldReport = undefined;
      await restarted.close();
    }
  } finally {
    await calc.close();
    await router.unhandle(DIRECTORY_PROTOCOL);
  }
});

test("a published MCP server answers authorized callers, its catalog and the control plane", async () => {
  await recordDirectory();
  const calc = await calcServer();
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  // No background pull: the test decides which policy read fails.
  const member = await mesh.join({ refreshLeadMs: 0, catalogReportIntervalMs: 50, controlPlaneSyncIntervalMs: 0 });
  const callerMesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const caller = await callerMesh.join({ refreshLeadMs: 0, reserveRelay: false });
  try {
    // A first publish whose policy read fails rejects and leaves nothing behind: the next one serves.
    policyFailures = 1;
    await assert.rejects(member.publishMCP("calc", calc.url, { headers: { Authorization: "Bearer secret" } }), /HTTP 500/);
    await member.publishMCP("calc", calc.url, { headers: { Authorization: "Bearer secret" }, description: "adds and subtracts" });

    assert.deepEqual((await caller.callTool(member.peerId, "mcp://calc", "add", { a: 2, b: 3 })).text, ["5"]);

    // agentmesh-node reads the catalog as encoding/json of []*api.ServiceInfo: the type is a number.
    const listed = await caller.callTool(member.peerId, "system://mesh.catalog", "list_local_services", { type: "MCP" });
    assert.deepEqual(JSON.parse(listed.text[0] ?? ""), [{ type: 1, name: "calc", description: "adds and subtracts" }]);

    // A task that allows add is refused sub, and the server never sees it.
    const task = await caller.attenuate({ name: "tasks/add-only", rules: [{ allowedServices: ["mcp://calc"], operation: { allowedTools: ["add"] } }] });
    assert.deepEqual((await task.callTool(member.peerId, "mcp://calc", "add", { a: 1, b: 1 })).text, ["2"]);
    await assert.rejects(task.callTool(member.peerId, "mcp://calc", "sub", { a: 1, b: 1 }), /task authorization denied tool "sub"/);
    // A "Name" member names sub to a case-insensitive server, so the call is refused, as api.MCPToolCallName refuses it.
    const raw = await task.openMCP(member.peerId, "mcp://calc");
    try {
      const aliased = { method: "tools/call", params: { name: "add", Name: "sub", arguments: { a: 1, b: 1 } } };
      await assert.rejects(raw.client.request(aliased as Parameters<typeof raw.client.request>[0], CallToolResultSchema), (err: unknown) => err instanceof McpError && err.code === ErrorCode.InvalidParams);
    } finally {
      await raw.close();
    }

    // One stream carries more than 4 MiB each way, and one message over 4 MiB.
    const big = await caller.openMCP(member.peerId, "mcp://calc");
    try {
      const pad = "x".repeat(1 << 20);
      for (let i = 0; i < 5; i++) {
        assert.deepEqual((await big.client.callTool({ name: "add", arguments: { a: i, b: 1, pad } })).content, [{ type: "text", text: String(i + 1) }]);
        assert.deepEqual((await big.client.callTool({ name: "echo", arguments: { n: 1 << 20 } })).content, [{ type: "text", text: "y".repeat(1 << 20) }]);
      }
      const echoed = (await big.client.callTool({ name: "echo", arguments: { n: 5 << 20 } })).content as Array<{ text: string }>;
      assert.equal(echoed[0]?.text.length, 5 << 20);
    } finally {
      await big.close();
    }

    // A caller the policy grants nothing is refused at the handshake.
    const outsider = Identity.generate();
    const peer = await createLibp2p({
      privateKey: privateKeyFromProtobuf(outsider.toLibp2pPrivateKey()),
      transports: [tcp(), circuitRelayTransport()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify() },
    });
    try {
      const conn = await peer.dial(member.relayAddresses[0] as ReturnType<typeof multiaddr>);
      const frame = encodeAuthFrame(mint(outsider.peerId, "mesh:role:viewer"), "mcp://calc");
      await assert.rejects(openMCPSession(conn, frame, [cpKey]), (err: unknown) => err instanceof AuthRejectedError && /not authorized/.test(err.message));
    } finally {
      await peer.stop();
    }

    // The control plane gets the catalog, signed by the member.
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && !catalogReports.some((r) => r.authorization === `Bearer ${Buffer.from(mesh.credential.biscuit).toString("base64")}`)) {
      await new Promise((r) => setTimeout(r, 20));
    }
    const report = catalogReports.find((r) => r.authorization === `Bearer ${Buffer.from(mesh.credential.biscuit).toString("base64")}`);
    assert.ok(report, "the member reported no catalog");
    assert.ok(verifyEd25519(mesh.identity.publicKeyRaw, nodesCatalogChallenge(mesh.peerId, report.ts), report.sig), "the catalog report's challenge is not signed by the member");
    assert.deepEqual(report.report.services.map((s) => ({ type: s.type, name: s.name, description: s.description })), [{ type: 1, name: "calc", description: "adds and subtracts" }]);

    // An unpublished service is no longer served.
    await member.unpublishMCP("calc");
    await assert.rejects(caller.callTool(member.peerId, "mcp://calc", "add", { a: 2, b: 3 }));

    // Every probe and every caller's stream ended its session on the server.
    await until(() => calc.open() === 0, "the member left sessions open on the MCP server");
  } finally {
    await caller.close();
    await member.close();
    await calc.close();
    await router.unhandle(DIRECTORY_PROTOCOL);
  }
});

test("close waits for a pull in flight, so nothing saves the state after it", async () => {
  const stateDir = await mkdtemp(join(tmpdir(), "agentmesh-session-"));
  const base = fakeControlPlane([routerAddr]);
  let infoCalls = 0;
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let pullStarted!: () => void;
  const pulling = new Promise<void>((resolve) => (pullStarted = resolve));
  // The first /info is join's own pull; the second is the session's, held until released.
  const gated: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    if (new URL(new Request(input, init).url).pathname === "/info" && ++infoCalls === 2) {
      pullStarted();
      await released;
    }
    return base(input, init);
  }) as typeof fetch;
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", stateDir, fetch: gated });
    const session = await mesh.join({ refreshLeadMs: 0, reserveRelay: false, controlPlaneSyncIntervalMs: 10 });
    await pulling;
    let closed = false;
    const closing = session.close().then(() => (closed = true));
    await Promise.race([closing, new Promise((resolve) => setTimeout(resolve, 200))]);
    assert.equal(closed, false, "close() returned while the pull it started was still going to save");
    release();
    await closing;

    await AgentMesh.forget(stateDir);
    await assert.rejects(AgentMesh.load({ stateDir }), /no identity/);
  } finally {
    release();
    await rm(stateDir, { recursive: true, force: true });
  }
});

test("close waits for a credential refresh in flight, so nothing saves the state after it", async () => {
  const stateDir = await mkdtemp(join(tmpdir(), "agentmesh-session-"));
  const base = fakeControlPlane([routerAddr]);
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let refreshStarted!: () => void;
  const refreshing = new Promise<void>((resolve) => (refreshStarted = resolve));
  const gated: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const req = new Request(input, init);
    if (req.method === "POST" && new URL(req.url).pathname === "/refresh") {
      const { peerId } = fromBinary(TokenRefreshRequestSchema, new Uint8Array(await req.arrayBuffer()));
      refreshStarted();
      await released;
      return proto(toBinary(TokenRefreshResponseSchema, create(TokenRefreshResponseSchema, { biscuitToken: mint(peerId, ROLE_NODE), expireTime: timestampFromMs(Date.now() + 7200_000) })));
    }
    return base(input, init);
  }) as typeof fetch;
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", stateDir, fetch: gated });
    // A lead longer than the credential's hour makes the first refresh due at once.
    const session = await mesh.join({ refreshLeadMs: 2 * 3600_000, reserveRelay: false, controlPlaneSyncIntervalMs: 600_000 });
    await refreshing;
    let closed = false;
    const closing = session.close().then(() => (closed = true));
    await Promise.race([closing, new Promise((resolve) => setTimeout(resolve, 200))]);
    assert.equal(closed, false, "close() returned while the refresh it started was still going to save");
    release();
    await closing;

    await AgentMesh.forget(stateDir);
    await assert.rejects(AgentMesh.load({ stateDir }), /no identity/);
  } finally {
    release();
    await rm(stateDir, { recursive: true, force: true });
  }
});

test("a resumed member adopts a rotated key before admitting routers", async () => {
  // The control plane rotated its signing key while this member was not
  // running: the routers already hold credentials under the new key, and
  // the state directory holds only the key the member enrolled under. join
  // pulls /keys, signed by the retiring key too, before it authenticates a
  // router.
  const rotatedIdentity = Identity.generate();
  const rotated = biscuitKeyPair(rotatedIdentity);
  const rotatedKey = rotatedIdentity.publicKeyRaw;
  const controlPlaneAfterRotation: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const req = new Request(input, init);
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && path === "/keys") {
      const unsigned = create(KeysResponseSchema, { publicKeys: [cpKey, rotatedKey], signTime: timestampFromMs(Date.now()) });
      const payload = toBinary(KeysResponseSchema, unsigned);
      return proto(toBinary(KeysResponseSchema, create(KeysResponseSchema, { ...unsigned, signatures: [cpIdentity.sign(payload), rotatedIdentity.sign(payload)] })));
    }
    if (req.method === "POST" && path === "/refresh") {
      const { peerId } = fromBinary(TokenRefreshRequestSchema, new Uint8Array(await req.arrayBuffer()));
      return proto(toBinary(TokenRefreshResponseSchema, create(TokenRefreshResponseSchema, { biscuitToken: mint(peerId, ROLE_NODE, undefined, {}, rotated), expireTime: timestampFromMs(Date.now() + 7200_000) })));
    }
    return new Response(`no route for ${req.method} ${path}`, { status: 404 });
  }) as typeof fetch;

  const rotatedRouter = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  const rotatedRouterBiscuit = mint(rotatedRouter.peerId.toString(), ROLE_ROUTER, undefined, {}, rotated);
  await rotatedRouter.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => rotatedRouterBiscuit, trustedKeys: () => [cpKey, rotatedKey] }));
  const rotatedRouterAddr = (rotatedRouter.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
  const stateDir = await mkdtemp(join(tmpdir(), "agentmesh-session-"));
  try {
    // Enrolled before the rotation: the credential on disk trusts one key.
    const before = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", stateDir, fetch: fakeControlPlane([rotatedRouterAddr]) });
    assert.deepEqual(before.credential.controlPlaneKeys, [cpKey]);

    // Resumed after it, with the routers now under the new key.
    const resumed = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", stateDir, fetch: controlPlaneAfterRotation });
    assert.deepEqual(resumed.credential.biscuit, before.credential.biscuit);
    const session = await resumed.join({ reserveRelay: false, refreshLeadMs: 0 });
    try {
      assert.deepEqual(
        session.routers.map((r) => r.peerId),
        [rotatedRouter.peerId.toString()],
      );
      assert.deepEqual(
        resumed.credential.controlPlaneKeys.map((k) => Buffer.from(k).toString("hex")).sort(),
        [cpKey, rotatedKey].map((k) => Buffer.from(k).toString("hex")).sort(),
      );
      assert.notDeepEqual(resumed.credential.biscuit, before.credential.biscuit);
    } finally {
      await session.close();
    }
  } finally {
    await rotatedRouter.stop();
    await rm(stateDir, { recursive: true, force: true });
  }
});

test("join fails closed when the router is not a router", async () => {
  // A relay whose credential lacks the router role must not admit us to the mesh.
  const impostor = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const impostorBiscuit = mint(impostor.peerId.toString(), ROLE_NODE);
    await impostor.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => impostorBiscuit, trustedKeys: () => [cpKey] }));
    const addr = (impostor.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([addr]) });
    await assert.rejects(mesh.join(), /lacks expected role "mesh:role:router"/);
  } finally {
    await impostor.stop();
  }
});

test("join reports a router that refuses the handshake", async () => {
  const strict = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  try {
    // Trusts a different control plane, so our credential never verifies.
    const otherKey = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
    const other = new Uint8Array(Buffer.from(otherKey.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
    await strict.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBiscuit, trustedKeys: () => [other] }));
    const addr = (strict.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([addr]) });
    await assert.rejects(mesh.join(), /no router admitted this member/);
  } finally {
    await strict.stop();
  }
});

test("a join bounded by its signal names the router whose handshake never answered", async () => {
  const silent = await silentRouter();
  try {
    const addr = (silent.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([addr]) });
    const started = Date.now();
    await assert.rejects(mesh.join({ signal: AbortSignal.timeout(500) }), (err: Error) => {
      assert.match(err.message, new RegExp(`${silent.peerId.toString()}: auth handshake: `), `got ${JSON.stringify(err.message)}, want the router and the step it hung in`);
      return true;
    });
    const took = Date.now() - started;
    assert.ok(took < AUTH_HANDSHAKE_TIMEOUT_MS, `join took ${took}ms, want the join's signal to end it before the ${AUTH_HANDSHAKE_TIMEOUT_MS}ms handshake timeout`);
  } finally {
    await silent.stop();
  }
});

test("a join stopped by its signal while syncing sends nothing more to the control plane", async () => {
  const cp = stallingControlPlane(fakeControlPlane([routerAddr]));
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: cp.fetch });
  cp.stall();
  const started = Date.now();
  await assert.rejects(mesh.join({ signal: AbortSignal.timeout(500) }), (err: Error) => {
    assert.match(err.message, /^join stopped while syncing with the control plane: /, `got ${JSON.stringify(err.message)}, want the step the join stopped in`);
    assert.doesNotMatch(err.message, /127\.0\.0\.1:1/, `got ${JSON.stringify(err.message)}, want no control plane URL in the error`);
    return true;
  });
  const took = Date.now() - started;
  assert.ok(took < JOIN_SYNC_TIMEOUT_MS, `join took ${took}ms, want the caller's signal to end it before the ${JOIN_SYNC_TIMEOUT_MS}ms sync timeout`);
  // The aborted /keys request ends the sync: no /info, no refresh.
  assert.deepEqual(cp.paths, ["/keys"], "requests after the control plane stalled");
});

test("a join goes on with the stored credential when the control plane does not answer", async () => {
  const cp = stallingControlPlane(fakeControlPlane([routerAddr]));
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: cp.fetch });
  cp.stall();
  const started = Date.now();
  const session = await mesh.join({ refreshLeadMs: 0, reserveRelay: false, controlPlaneSyncIntervalMs: 0 });
  try {
    const took = Date.now() - started;
    assert.ok(took < JOIN_TIMEOUT_MS, `join took ${took}ms, want the sync to give up after about ${JOIN_SYNC_TIMEOUT_MS}ms`);
    assert.ok(session.isHeldRouter(router.peerId.toString()), `held routers ${session.routers.map((r) => r.peerId).join(",")}, want the router from the stored credential`);
  } finally {
    await session.close();
  }
});

test("a top-up whose signal has aborted tries no router and shuns none", async () => {
  const second = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
    connectionManager: { inboundConnectionThreshold: Infinity },
  });
  const secondId = second.peerId.toString();
  const secondBiscuit = mint(secondId, ROLE_ROUTER);
  await second.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => secondBiscuit, trustedKeys: () => [cpKey] }));
  const secondAddr = (second.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
  const listed = [routerAddr];
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(listed) });
    const session = await mesh.join({ refreshLeadMs: 0, reserveRelay: false, controlPlaneSyncIntervalMs: 0 });
    try {
      // The control plane now lists a router the session has not tried.
      listed.push(secondAddr);
      await mesh.syncControlPlane();

      const failures = await session.topUpRouters(AbortSignal.abort(new Error("join over")));
      assert.deepEqual(failures, [], "an aborted top-up reports no router it did not try");
      assert.equal(session.shunnedRouters.has(secondId), false, `${secondId} was shunned by a top-up that never tried it`);

      // The router was eligible all along: the same top-up without the signal holds it.
      assert.deepEqual(await session.topUpRouters(), []);
      assert.ok(session.isHeldRouter(secondId), `held routers ${session.routers.map((r) => r.peerId).join(",")}, want ${secondId} among them`);
    } finally {
      await session.close();
    }
  } finally {
    await second.stop();
  }
});

test("a join that runs out of its own time keeps the router that admitted it", async () => {
  const silent = await silentRouter();
  try {
    const silentId = silent.peerId.toString();
    const silentAddr = (silent.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    // The idle router is tried first, the silent one second.
    const routers = [
      create(RouterInfoSchema, { peerId: router.peerId.toString(), addresses: [routerAddr], connections: 0, connectionLimit: 100 }),
      create(RouterInfoSchema, { peerId: silentId, addresses: [silentAddr], connections: 90, connectionLimit: 100 }),
    ];
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr, silentAddr], routers) });
    const started = Date.now();
    const session = await joinMesh(mesh, { refreshLeadMs: 0, reserveRelay: false, controlPlaneSyncIntervalMs: 0 }, 2_000);
    try {
      const took = Date.now() - started;
      assert.ok(took < AUTH_HANDSHAKE_TIMEOUT_MS, `join took ${took}ms, want its own timeout to end it before the ${AUTH_HANDSHAKE_TIMEOUT_MS}ms handshake timeout`);
      assert.deepEqual(session.routers.map((r) => r.peerId), [router.peerId.toString()], "held routers");
      assert.equal(session.shunnedRouters.has(silentId), false, `${silentId} was shunned for a handshake the join's timeout cut off`);
    } finally {
      await session.close();
    }
  } finally {
    await silent.stop();
  }
});

test("an explicit rejection is reported with its reason", async () => {
  const reason = new AuthRejectedError("12D3KooWtest", "peer is revoked");
  assert.match(reason.message, /12D3KooWtest.*peer is revoked/);
  // The verifier does not depend on libp2p; a token for another peer is refused before any network I/O.
  await assert.rejects(verifyPeerBiscuit(routerBiscuit, "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB", [cpKey]), /not bound to peer/);
});

test("an egress floor stated at join is held on the HTTP path, and the provider is verified with or without one", async () => {
  // A provider answering /mesh/auth and /libp2p-http as a member does, with
  // whatever credential mintFor gives it; the handshakes it answers are counted.
  const handshakes: string[] = [];
  const serve = async (mintFor: (peerId: string) => Uint8Array): Promise<Libp2p> => {
    const identity = Identity.generate();
    const biscuit = mintFor(identity.peerId);
    const host = await createLibp2p({
      privateKey: privateKeyFromProtobuf(identity.toLibp2pPrivateKey()),
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify() },
    });
    await host.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => biscuit, trustedKeys: () => [cpKey], onAuthenticated: (peerId) => handshakes.push(peerId) }), AUTH_HANDLER_OPTIONS);
    await host.handle(HTTP_PROTOCOL, httpIngressHandler(a2aEndpoint({ handler: () => Response.json({ ok: true }) }), { ownBiscuit: () => biscuit, trustedKeys: () => [cpKey], policyRules: () => POLICY_RULES }), HTTP_HANDLER_OPTIONS);
    return host;
  };
  const provider = await serve((peerId) => mint(peerId, ROLE_NODE, undefined, { region: "eu" }));
  // Enrolled nowhere: a credential no trusted key signed.
  const forged = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
  const impostor = await serve((peerId) => {
    const b = wasm.Biscuit.builder();
    b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
    b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
    return b.build(forged.getPrivateKey()).toBytes();
  });
  // Enrolled and attesting the floor, but not a node: a router hosts no service.
  const notANode = await serve((peerId) => mint(peerId, ROLE_ROUTER, undefined, { region: "eu" }));
  const addrOf = (host: Libp2p) => (host.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
  const sessions: MeshSession[] = [];
  const join = async (options: JoinOptions): Promise<MeshSession> => {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, reserveRelay: false, ...options });
    sessions.push(session);
    return session;
  };
  try {
    const held = await join({ egressRequireLabels: { region: "eu" } });
    const missed = await join({ egressRequireLabels: { region: "eu", team: "platform" } });
    const plain = await join({});
    const card = MeshSession.meshURL(provider.peerId.toString(), "a2a://agent", "/card");
    // Met: one handshake verifies the provider; the verdict is kept for the next calls.
    assert.equal((await held.request(addrOf(provider), "a2a://agent", "/card")).status, 200);
    assert.equal((await held.request(addrOf(provider), "a2a://agent", "/card")).status, 200);
    assert.equal((await held.fetch()(card)).status, 200);
    assert.deepEqual(handshakes, [held.peerId]);

    // Missed: every path refuses, and a refusal is not kept: each call asks again.
    await assert.rejects(missed.request(addrOf(provider), "a2a://agent", "/card"), LabelsNotSatisfiedError);
    await assert.rejects(missed.fetch()(card), LabelsNotSatisfiedError);
    assert.deepEqual(handshakes, [held.peerId, missed.peerId, missed.peerId]);

    // No floor: no gate, but the provider is verified all the same.
    assert.equal((await plain.request(addrOf(provider), "a2a://agent", "/card")).status, 200);
    await assert.rejects(plain.request(addrOf(impostor), "a2a://agent", "/card"), BiscuitVerificationError);
    // A banned provider is refused before any handshake.
    plain.banned.add(provider.peerId.toString(), Date.now());
    await assert.rejects(plain.request(addrOf(provider), "a2a://agent", "/card"), /banned/);
    // Only nodes host services, as agentmesh-node's checkPeerLabels requires.
    await assert.rejects(held.request(addrOf(notANode), "a2a://agent", "/card"), /lacks expected role "mesh:role:node"/);
  } finally {
    await Promise.all([...sessions.map((s) => s.close()), provider.stop(), impostor.stop(), notANode.stop()]);
  }
});

test("session.attenuate and session.seal narrow outbound requests across hops and forbid further attenuation", async () => {
  const identity = Identity.generate();
  const providerBiscuit = mint(identity.peerId, ROLE_NODE);
  const provider = await createLibp2p({
    privateKey: privateKeyFromProtobuf(identity.toLibp2pPrivateKey()),
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  await provider.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => providerBiscuit, trustedKeys: () => [cpKey] }), AUTH_HANDLER_OPTIONS);
  await provider.handle(
    HTTP_PROTOCOL,
    httpIngressHandler(a2aEndpoint({ handler: () => Response.json({ ok: true }) }), {
      ownBiscuit: () => providerBiscuit,
      trustedKeys: () => [cpKey],
      policyRules: () => POLICY_RULES,
    }),
    HTTP_HANDLER_OPTIONS,
  );
  const providerAddr = (provider.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const credAtt = await mesh.credential.attenuate!({
    name: "tasks/cred-hop",
    rules: [{ allowedServices: ["a2a://agent"], operation: { allowedMethods: ["GET"], allowedPaths: ["/v1/*"] } }],
  });
  const credSealed = await credAtt.seal!();
  await assert.rejects(
    credSealed.attenuate!({ name: "tasks/after-seal", rules: [{ allowedServices: ["a2a://agent"] }] }),
    BiscuitVerificationError,
  );

  const session = await mesh.join({ refreshLeadMs: 0, reserveRelay: false });
  try {
    const hop1 = await session.attenuate({
      name: "tasks/hop-1",
      rules: [{ allowedServices: ["a2a://agent"], operation: { allowedMethods: ["GET", "POST"], allowedPaths: ["/v1/*"] } }],
    });
    const hop2 = await (
      await hop1.attenuate({
        name: "tasks/hop-2",
        rules: [{ allowedServices: ["a2a://agent"], operation: { allowedMethods: ["GET"], allowedPaths: ["/v1/allowed"] } }],
      })
    ).seal();

    assert.equal((await hop2.request(providerAddr, "a2a://agent", "/v1/allowed")).status, 200);
    assert.equal((await hop2.request(providerAddr, "a2a://agent", "/v1/denied")).status, 403);
    assert.equal((await hop2.request(providerAddr, "a2a://agent", "/v1/allowed", { method: "POST" })).status, 403);
    await assert.rejects(
      hop2.attenuate({ name: "tasks/hop-3", rules: [{ allowedServices: ["a2a://agent"] }] }),
      BiscuitVerificationError,
    );
    await hop2.close();
    // Closing the derived task view leaves the parent session open.
    assert.equal((await session.request(providerAddr, "a2a://agent", "/v2/anything")).status, 200);
  } finally {
    await Promise.all([session.close(), provider.stop()]);
  }
});

test("selectRouters filters by selector, orders by prefer and load, and clampGoAwayRetryAfterMs bounds durations", () => {
  const infos: RouterInfo[] = [
    create(RouterInfoSchema, {
      peerId: "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
      addresses: ["/ip4/127.0.0.1/tcp/5001/p2p/12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"],
      labels: { region: "us-west", zone: "b" },
      connections: 80,
      connectionLimit: 100,
    }),
    create(RouterInfoSchema, {
      peerId: "12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC",
      addresses: ["/ip4/127.0.0.1/tcp/5002/p2p/12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC"],
      labels: { region: "us-west", zone: "a" },
      connections: 90,
      connectionLimit: 100,
    }),
    create(RouterInfoSchema, {
      peerId: "12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
      addresses: ["/ip4/127.0.0.1/tcp/5003/p2p/12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD"],
      labels: { region: "us-west", zone: "b" },
      connections: 10,
      connectionLimit: 100,
    }),
    create(RouterInfoSchema, {
      peerId: "12D3KooWD4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSE",
      addresses: ["/ip4/127.0.0.1/tcp/5004/p2p/12D3KooWD4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSE"],
      labels: { region: "eu-west", zone: "a" },
      connections: 1,
      connectionLimit: 100,
    }),
  ];
  const catalog = candidatesFromRouterInfos(infos, []);
  assert.equal(catalog.length, 4);

  // Filter to region=us-west, prefer zone=a first, then lower load (10/100 before 80/100).
  const picked = selectRouters(catalog, 10, {
    selector: { region: "us-west" },
    prefer: { zone: "a" },
    random: () => 0,
  });
  assert.deepEqual(
    picked.map((c) => c.peerId),
    [
      "12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC",
      "12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
      "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
    ],
  );

  // Shunned routers are excluded.
  const withoutPreferred = selectRouters(catalog, 10, {
    selector: { region: "us-west" },
    prefer: { zone: "a" },
    shunned: new Map([["12D3KooWB4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSC", Date.now() + 60_000]]),
    random: () => 0,
  });
  assert.deepEqual(
    withoutPreferred.map((c) => c.peerId),
    [
      "12D3KooWC4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSD",
      "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB",
    ],
  );

  // Fallback to routerAddresses when routers is empty.
  const fallback = candidatesFromRouterInfos([], ["/ip4/127.0.0.1/tcp/5001/p2p/12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"]);
  assert.equal(fallback.length, 1);
  assert.equal(fallback[0]?.peerId, "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB");

  // Non-canonical CIDv1 peerId in RouterInfo is canonicalized at the boundary.
  const cidv1 = "bafzaajaiaejcaa5ba677htqqxyoxbxiy45f4bglh4tldbg5fbvpr3xegmqjfkmny";
  const cidCandidates = candidatesFromRouterInfos(
    [create(RouterInfoSchema, { peerId: cidv1, addresses: ["/ip4/127.0.0.1/tcp/5001"] })],
    [],
  );
  assert.equal(cidCandidates.length, 1);
  assert.equal(cidCandidates[0]?.peerId, "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB");

  // Retry-after clamping: default 5m when absent/non-positive, cap at 1h.
  assert.equal(clampGoAwayRetryAfterMs(create(RouterGoAwaySchema, {})), ROUTER_SHUN_DURATION_MS);
  assert.equal(clampGoAwayRetryAfterMs(create(RouterGoAwaySchema, { retryAfter: durationFromMs(0) })), ROUTER_SHUN_DURATION_MS);
  assert.equal(clampGoAwayRetryAfterMs(create(RouterGoAwaySchema, { retryAfter: durationFromMs(-1000) })), ROUTER_SHUN_DURATION_MS);
  assert.equal(clampGoAwayRetryAfterMs(create(RouterGoAwaySchema, { retryAfter: durationFromMs(600_000) })), 600_000);
  assert.equal(clampGoAwayRetryAfterMs(create(RouterGoAwaySchema, { retryAfter: durationFromMs(7_200_000) })), GOAWAY_MAX_RETRY_AFTER_MS);
});

test("join holds two routers chosen by load and labels, handles /mesh/goaway/1.0.0, and redials before failing over", async () => {
  const startRouterHost = async () => {
    const host = await createLibp2p({
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify(), relay: circuitRelayServer() },
      connectionManager: { inboundConnectionThreshold: Infinity },
    });
    const peerId = host.peerId.toString();
    const biscuit = mint(peerId, ROLE_ROUTER);
    const handshakes: string[] = [];
    await host.handle(
      AUTH_PROTOCOL,
      authStreamHandler({ ownBiscuit: () => biscuit, trustedKeys: () => [cpKey], onAuthenticated: (p) => handshakes.push(p) }),
    );
    const addr = (host.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    return { host, peerId, addr, handshakes };
  };

  const r1 = await startRouterHost();
  const r2 = await startRouterHost();
  const r3 = await startRouterHost();
  try {
    // r1 (low load, preferred) and r2 (medium load) should be chosen over r3 (high load).
    const routerInfos: RouterInfo[] = [
      create(RouterInfoSchema, { peerId: r3.peerId, addresses: [r3.addr], labels: { region: "us", tier: "backup" }, connections: 90, connectionLimit: 100 }),
      create(RouterInfoSchema, { peerId: r1.peerId, addresses: [r1.addr], labels: { region: "us", tier: "primary" }, connections: 50, connectionLimit: 100 }),
      create(RouterInfoSchema, { peerId: r2.peerId, addresses: [r2.addr], labels: { region: "us", tier: "backup" }, connections: 10, connectionLimit: 100 }),
    ];
    const allAddrs = [r3.addr, r1.addr, r2.addr];
    const mesh = await AgentMesh.enroll({
      controlPlaneUrl: "http://127.0.0.1:1",
      bootstrapToken: "sbt",
      fetch: fakeControlPlane(allAddrs, routerInfos),
    });
    const session = await mesh.join({
      refreshLeadMs: 0,
      routers: 2,
      routerSelector: { region: "us" },
      routerPrefer: { tier: "primary" },
      relayCheckIntervalMs: 200,
      routerRedialBackoffsMs: [30, 60],
    });
    try {
      // Only r1 and r2 were authenticated and reserved on at join; r3 is untouched in the catalog.
      assert.deepEqual(
        session.routers.map((r) => r.peerId).sort(),
        [r1.peerId, r2.peerId].sort(),
      );
      assert.deepEqual(r3.handshakes, []);
      assert.equal(session.relayAddresses.length, 2);
      assert.ok(session.relayAddresses.some((ma) => ma.toString().startsWith(r1.addr)));
      assert.ok(session.relayAddresses.some((ma) => ma.toString().startsWith(r2.addr)));

      // A go-away from a peer we do NOT hold (r3) is ignored.
      await session.handleGoAway(r3.peerId, create(RouterGoAwaySchema, { reason: RouterGoAway_Reason.DRAINING }), 600_000);
      assert.equal(session.goAwayReceived.size, 0);

      // Now r1 opens a /mesh/goaway/1.0.0 stream over its existing connection to the member.
      const r1Conns = r1.host.getConnections(session.node.peerId);
      assert.ok(r1Conns.length > 0, "r1 should have an active connection to the member");
      const stream = await r1Conns[0]!.newStream(GOAWAY_PROTOCOL);
      const goAwayBytes = toBinary(
        RouterGoAwaySchema,
        create(RouterGoAwaySchema, { reason: RouterGoAway_Reason.DRAINING, retryAfter: durationFromMs(600_000) }),
      );
      await lpStream(stream).write(goAwayBytes);
      await stream.close();

      // Wait for the member to drop r1, shun it, and top up with r3 from the catalog.
      const deadline = Date.now() + 10_000;
      while (
        (!session.routers.some((r) => r.peerId === r3.peerId) ||
          session.routers.some((r) => r.peerId === r1.peerId) ||
          !session.relayAddresses.some((ma) => ma.toString().startsWith(r3.addr))) &&
        Date.now() < deadline
      ) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.deepEqual(
        session.routers.map((r) => r.peerId).sort(),
        [r2.peerId, r3.peerId].sort(),
      );
      assert.deepEqual(Object.fromEntries(session.goAwayReceived), { DRAINING: 1 });
      assert.ok(session.shunnedRouters.has(r1.peerId), "r1 should be shunned after go-away");
      assert.ok(session.relayAddresses.some((ma) => ma.toString().startsWith(r2.addr)));
      assert.ok(session.relayAddresses.some((ma) => ma.toString().startsWith(r3.addr)));
      assert.ok(!session.relayAddresses.some((ma) => ma.toString().startsWith(r1.addr)));

      // Stop r3 completely so redialing r3 fails and shuns r3.
      await r3.host.stop();
      const dropDeadline = Date.now() + 10_000;
      while (!session.shunnedRouters.has(r3.peerId) && Date.now() < dropDeadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(session.shunnedRouters.has(r3.peerId), "stopped router r3 should be shunned after redial attempts fail");
      assert.deepEqual(
        session.routers.map((r) => r.peerId),
        [r2.peerId],
      );
    } finally {
      await session.close();
    }
  } finally {
    await Promise.all([
      Promise.resolve(r1.host.stop()).catch(() => {}),
      Promise.resolve(r2.host.stop()).catch(() => {}),
      Promise.resolve(r3.host.stop()).catch(() => {}),
    ]);
  }
});

