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
// (js-libp2p with a relay server and the auth handshake) and nodes the
// member reaches through the router. The real router and control
// plane are exercised by tests/integration/sdk_join_test.go.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { durationFromMs, timestampFromMs } from "@bufbuild/protobuf/wkt";
import { yamux } from "@chainsafe/libp2p-yamux";
import { circuitRelayServer, circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { privateKeyFromProtobuf } from "@libp2p/crypto/keys";
import { peerIdFromString } from "@libp2p/peer-id";
import { identify } from "@libp2p/identify";
import type { Libp2p } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { lpStream } from "@libp2p/utils";
import { DIRECTORY_PROTOCOL } from "./discovery.ts";
import { multiaddr } from "@multiformats/multiaddr";
import { createLibp2p } from "libp2p";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { ACP_PROTOCOL, AUTH_HANDSHAKE_TIMEOUT_MS, AUTH_PROTOCOL, AuthRejectedError, GOAWAY_MAX_RETRY_AFTER_MS, GOAWAY_PROTOCOL, MAX_AUTH_FRAME_BYTES, MCP_PROTOCOL, ROUTER_SHUN_DURATION_MS, authenticateWithPeer, clampGoAwayRetryAfterMs } from "./auth.ts";
import { BiscuitVerificationError, ROLE_ROUTER, attenuateBiscuit, loadBiscuit, verifyPeerBiscuit } from "./biscuit.ts";
import { fromBase64 } from "./bytes.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { AUTH_HANDLER_OPTIONS, authStreamHandler } from "./fake-peer.test-util.ts";
import { AuthFrameSchema, AuthResponseSchema, BootstrapEnrollRequestSchema, BootstrapEnrollResponseSchema, ControlPlaneInfoResponseSchema, EnrollmentStatus, KeysResponseSchema, DirectoryRequestSchema, DirectoryResponseSchema, PeerRecordSchema, PolicyConfigGetResponseSchema, RouterGoAwaySchema, RouterGoAway_Reason, RouterInfoSchema, TokenRefreshRequestSchema, TokenRefreshResponseSchema, type RouterInfo } from "./gen/agentmesh_pb.ts";
import { Identity } from "./identity.ts";
import { ByteReader, MAX_HEAD_BYTES, sendAll, streamSource } from "./http1.ts";
import { HTTP_PROTOCOL } from "./libp2p-http.ts";
import { LabelsNotSatisfiedError } from "./mcp.ts";
import { AgentMesh } from "./mesh.ts";
import { JOIN_SYNC_TIMEOUT_MS, JOIN_TIMEOUT_MS, MeshSession, candidatesFromRouterInfos, joinMesh, refreshDelayMs, selectRouters, type JoinOptions } from "./session.ts";

type Wasm = Awaited<ReturnType<typeof loadBiscuit>>;
type PrivateKey = InstanceType<Wasm["PrivateKey"]>;

let wasm: Wasm;
// The control plane's signing key, as an Identity so a test can sign /keys
// with it and as the biscuit private key that mints credentials.
const cpIdentity = Identity.generate();
let cpKeyPair: PrivateKey;
let cpKey: Uint8Array;
let router: Libp2p;
let routerAddr: string;
let routerBiscuit: Uint8Array;

/** The biscuit private key of an Identity: the same Ed25519 key under both libraries. */
function biscuitKeyPair(identity: Identity): PrivateKey {
  return wasm.PrivateKey.fromBytes(identity.toLibp2pPrivateKey().subarray(4, 36), wasm.SignatureAlgorithm.Ed25519);
}

function mint(peerId: string, role: string, expiration = "2035-01-01T00:00:00Z", labels: Record<string, string> = {}, signer: PrivateKey = cpKeyPair): Uint8Array {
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
  return b.build(signer).toBytes();
}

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

/**
 * A provider's node behind a router: answers /mesh/auth and is reached only
 * through the router's relay, where it holds a reservation.
 */
async function relayedNode(via: string): Promise<Libp2p> {
  const identity = Identity.generate();
  const biscuit = mint(identity.peerId, ROLE_NODE);
  const node = await createLibp2p({
    privateKey: privateKeyFromProtobuf(identity.toLibp2pPrivateKey()),
    addresses: { listen: [`${via}/p2p-circuit`] },
    transports: [tcp(), circuitRelayTransport()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  await node.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => biscuit, trustedKeys: () => [cpKey] }), AUTH_HANDLER_OPTIONS);
  const deadline = Date.now() + 5_000;
  while (!node.getMultiaddrs().some((ma) => ma.toString().includes("/p2p-circuit")) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.ok(node.getMultiaddrs().some((ma) => ma.toString().includes("/p2p-circuit")), `the node holds no reservation on ${via}`);
  return node;
}

/**
 * Answers /libp2p-http as a provider's node does, as far as these tests
 * look: the caller's biscuit is verified and the request is answered 200,
 * or 403. Every biscuit received is appended to received.
 */
function serveHTTP(host: Libp2p, received: Uint8Array[] = []): Promise<void> {
  return host.handle(
    HTTP_PROTOCOL,
    (stream, connection) =>
      void (async () => {
        const reader = new ByteReader(streamSource(stream));
        await reader.readLine(MAX_HEAD_BYTES);
        let biscuit = "";
        for (let line = await reader.readLine(MAX_HEAD_BYTES); line !== null && line !== ""; line = await reader.readLine(MAX_HEAD_BYTES)) {
          const colon = line.indexOf(":");
          if (line.slice(0, colon).toLowerCase() === "x-mesh-biscuit") {
            biscuit = line.slice(colon + 1).trim();
          }
        }
        let status = "200 OK";
        try {
          received.push(fromBase64(biscuit));
          await verifyPeerBiscuit(fromBase64(biscuit), connection.remotePeer.toString(), [cpKey]);
        } catch {
          status = "403 Forbidden";
        }
        await sendAll(stream, new TextEncoder().encode(`HTTP/1.1 ${status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`));
        await stream.close();
      })(),
    { runOnLimitedConnection: true },
  );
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
    services: { identify: identify(), relay: circuitRelayServer() },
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

test("join authenticates with the router and answers no handshake on its connection", async () => {
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
  const session = await mesh.join({ refreshLeadMs: 0 });
  try {
    assert.equal(session.routers.length, 1);
    assert.equal(session.routers[0]?.peerId, router.peerId.toString());
    assert.ok(session.routers[0]?.credential.roles.includes(ROLE_ROUTER));
    assert.deepEqual(session.node.getMultiaddrs().map(String), [], "a member listens nowhere");

    // A member is a client only: the router cannot open the handshake toward it on the member's own connection.
    const conn = router.getConnections(peerIdFromString(mesh.peerId))[0];
    assert.ok(conn !== undefined, "the router holds no connection to the member");
    await assert.rejects(conn.newStream(AUTH_PROTOCOL), { name: "UnsupportedProtocolError" });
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

  const agent = await relayedNode(routerAddr);
  const agentId = agent.peerId.toString();
  const caller = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([dnsaddr]) });
  const callerSession = await caller.join({ refreshLeadMs: 0, dns });
  try {
    // The router is known by the address the connection was made on: the
    // relay address for a peer is dialable as it stands.
    const routerAddrs = callerSession.routers.map((r) => r.addr.toString());
    assert.deepEqual(routerAddrs, [routerAddr]);
    const targets = callerSession.dialTargets(agentId).addrs.map(String);
    assert.deepEqual(targets, [`${routerAddr}/p2p-circuit/p2p/${agentId}`]);

    const verified = await callerSession.authenticate(agentId);
    assert.equal(verified.peerId, agentId);
  } finally {
    await callerSession.close();
    await agent.stop();
  }
});

test("a dropped router connection is redialed and authenticated again", async () => {
  // A router that restarts or trims the connection forgets the admission.
  // The member notices within the check interval, dials the router again
  // and runs the handshake on the new connection.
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
    const session = await mesh.join({ refreshLeadMs: 0, routerCheckIntervalMs: 200 });
    try {
      assert.deepEqual(handshakes, [mesh.peerId]);

      await strict.hangUp(session.node.peerId);
      const connected = () => session.node.getConnections(strict.peerId).some((c) => c.status === "open");
      const deadline = Date.now() + 10_000;
      while ((!connected() || handshakes.length < 2) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(connected(), "the member did not dial the router again");
      assert.ok(handshakes.length >= 2, "the member did not authenticate again");
      assert.ok(handshakes.every((p) => p === mesh.peerId));
      assert.deepEqual(session.routers.map((r) => r.peerId), [strict.peerId.toString()]);
    } finally {
      await session.close();
    }
  } finally {
    await strict.stop();
  }
});

test("a router the control plane lists elsewhere is redialed there", async () => {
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
    const session = await mesh.join({ refreshLeadMs: 0, routerCheckIntervalMs: 200 });
    try {
      assert.deepEqual(session.routers.map((r) => r.addr.toString()), [before.addr]);
      assert.deepEqual(handshakes, { before: [mesh.peerId], after: [] });

      // The control plane lists the router where it is now; the member pulls that. Then the old pod goes.
      listed.splice(0, listed.length, after.addr);
      await session.sync();
      assert.deepEqual(mesh.credential.routerAddresses, [after.addr]);
      await before.node.stop();

      const deadline = Date.now() + 10_000;
      while ((session.routers[0]?.addr.toString() !== after.addr || handshakes.after.length === 0) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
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

test("a member on one router reaches a node on another", async () => {
  // The caller joined through router A only and the node reserved on router
  // B only; the credential lists both, as the control plane's does. The
  // caller must not depend on having joined through the node's router:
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

    const agent = await relayedNode(routerBAddr);
    const agentId = agent.peerId.toString();
    const caller = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(both) });
    const callerSession = await caller.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
    try {
      assert.deepEqual(callerSession.routers.map((r) => r.peerId), [router.peerId.toString()]);
      assert.deepEqual(handshakesB, []);

      const verified = await callerSession.authenticate(agentId, AbortSignal.timeout(15_000));
      assert.equal(verified.peerId, agentId);
      // Router B admitted the caller on the way and stays admitted.
      assert.deepEqual(handshakesB, [caller.peerId]);
      assert.deepEqual(callerSession.routers.map((r) => r.peerId).sort(), [router.peerId.toString(), routerB.peerId.toString()].sort());
    } finally {
      await callerSession.close();
      await agent.stop();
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
    const otherKey = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
    const other = new Uint8Array(Buffer.from(otherKey.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
    await strict.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBiscuit, trustedKeys: () => [other] }));
    await router.handle(DIRECTORY_PROTOCOL, directory);
    await routerB.handle(DIRECTORY_PROTOCOL, directory);
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const strictAddr = (strict.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr, routerBAddr, strictAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr, routerBAddr] });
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
  const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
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
    const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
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

test("a member publishes nothing in the directory, at join or at close", async () => {
  const requests: string[] = [];
  await router.handle(DIRECTORY_PROTOCOL, (stream) => {
    void (async () => {
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      requests.push(fromBinary(DirectoryRequestSchema, (await lp.read()).subarray()).request.case ?? "");
      await lp.write(toBinary(DirectoryResponseSchema, create(DirectoryResponseSchema, {})));
      await stream.close();
    })();
  });
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0 });
    await session.keepRouters();
    assert.deepEqual(await session.discover("mcp://calc", undefined, { timeoutMs: 5_000 }), []);
    await session.close();
    assert.deepEqual(requests, ["findProviders"]);
  } finally {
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
    const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 10 });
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
    if (req.method === "POST" && new URL(req.url).pathname === "/enroll") {
      // A credential about to expire makes the first refresh due at once.
      const enrolled = fromBinary(BootstrapEnrollResponseSchema, new Uint8Array(await (await base(input, init)).arrayBuffer()));
      return proto(toBinary(BootstrapEnrollResponseSchema, { ...enrolled, expireTime: timestampFromMs(Date.now() + 4_000) }));
    }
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
    const session = await mesh.join({ controlPlaneSyncIntervalMs: 600_000 });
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
    const session = await resumed.join({ refreshLeadMs: 0 });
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
    const otherKey = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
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
  const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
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
    const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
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
    const session = await joinMesh(mesh, { refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 }, 2_000);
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
  // A provider answering /mesh/auth and /libp2p-http as a node does, with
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
    await serveHTTP(host);
    return host;
  };
  const provider = await serve((peerId) => mint(peerId, ROLE_NODE, undefined, { region: "eu" }));
  // Enrolled nowhere: a credential no trusted key signed.
  const forged = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const impostor = await serve((peerId) => {
    const b = wasm.Biscuit.builder();
    b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
    b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
    return b.build(forged).toBytes();
  });
  // Enrolled and attesting the floor, but not a node: a router hosts no service.
  const notANode = await serve((peerId) => mint(peerId, ROLE_ROUTER, undefined, { region: "eu" }));
  const addrOf = (host: Libp2p) => (host.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
  const sessions: MeshSession[] = [];
  const join = async (options: JoinOptions): Promise<MeshSession> => {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, ...options });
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
  const received: Uint8Array[] = [];
  await serveHTTP(provider, received);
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

  const session = await mesh.join({ refreshLeadMs: 0 });
  try {
    const hop1 = await session.attenuate({
      name: "tasks/hop-1",
      rules: [{ allowedServices: ["a2a://agent"], operation: { allowedMethods: ["GET", "POST"], allowedPaths: ["/v1/*"] } }],
    });
    // An unsealed task-attenuated view still transmits a sealed wire Biscuit
    // while keeping its local source Biscuit unsealed for further attenuation.
    assert.equal((await hop1.request(providerAddr, "a2a://agent", "/v1/hop1")).status, 200);
    const hop1Wire = received.at(-1)!;
    const hop1Verified = await verifyPeerBiscuit(hop1Wire, mesh.peerId, [cpKey]);
    assert.deepEqual(hop1Verified.taskRules.map((r) => r.name), ["tasks/hop-1"]);
    await assert.rejects(
      attenuateBiscuit(hop1Wire, { name: "tasks/forged-hop1", rules: [{ allowedServices: ["*"] }] }, [cpKey]),
      BiscuitVerificationError,
      "wire biscuit from unsealed attenuated view must be sealed against offline tar_block append",
    );

    const hop2 = await (
      await hop1.attenuate({
        name: "tasks/hop-2",
        rules: [{ allowedServices: ["a2a://agent"], operation: { allowedMethods: ["GET"], allowedPaths: ["/v1/allowed"] } }],
      })
    ).seal();

    assert.equal((await hop2.request(providerAddr, "a2a://agent", "/v1/allowed")).status, 200);
    const carried = await verifyPeerBiscuit(received.at(-1)!, mesh.peerId, [cpKey]);
    assert.deepEqual(carried.taskRules.map((r) => r.name), ["tasks/hop-1", "tasks/hop-2"]);
    await assert.rejects(
      hop2.attenuate({ name: "tasks/hop-3", rules: [{ allowedServices: ["a2a://agent"] }] }),
      BiscuitVerificationError,
    );
    await hop2.close();
    // Closing the derived task view leaves the parent session open.
    assert.equal((await session.request(providerAddr, "a2a://agent", "/v2/anything")).status, 200);
    const parentWire = received.at(-1)!;
    assert.notDeepEqual(parentWire, mesh.credential.biscuit, "parent session must transmit a sealed copy, never the raw unsealed credential");
    const parentVerified = await verifyPeerBiscuit(parentWire, mesh.peerId, [cpKey]);
    assert.deepEqual(parentVerified.taskRules, [], "the parent session carries the unattenuated standing credential");
    await assert.rejects(
      attenuateBiscuit(parentWire, { name: "tasks/forged", rules: [{ allowedServices: ["*"] }] }, [cpKey]),
      BiscuitVerificationError,
      "parent wire biscuit must reject offline tar_block attenuation",
    );
    // The local standing credential remains unsealed for local attenuation and /refresh.
    const localNext = await mesh.attenuate({ name: "tasks/local-ok", rules: [{ allowedServices: ["a2a://agent"] }] });
    assert.equal((await verifyPeerBiscuit(localNext.biscuit, mesh.peerId, [cpKey])).taskRules.length, 1);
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
      routerCheckIntervalMs: 200,
      routerRedialBackoffsMs: [30, 60],
    });
    try {
      // Only r1 and r2 were authenticated at join; r3 is untouched in the catalog,
      // and r1 (preferred) comes before r2.
      assert.deepEqual(
        session.routers.map((r) => r.peerId),
        [r1.peerId, r2.peerId],
      );
      assert.deepEqual(r3.handshakes, []);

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
        (!session.routers.some((r) => r.peerId === r3.peerId) || session.routers.some((r) => r.peerId === r1.peerId)) &&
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

test("topUpRouters preserves preference order when a secondary router finishes authenticating first", async () => {
  let resolveSecondaryDone!: () => void;
  const secondaryDone = new Promise<void>((resolve) => {
    resolveSecondaryDone = resolve;
  });

  const startRouter = async (delayUntilSecondaryDone: boolean) => {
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
    const handler = authStreamHandler({
      ownBiscuit: () => biscuit,
      trustedKeys: () => [cpKey],
      onAuthenticated: () => {
        if (!delayUntilSecondaryDone) {
          resolveSecondaryDone();
        }
      },
    });
    await host.handle(AUTH_PROTOCOL, async (stream, conn) => {
      if (delayUntilSecondaryDone) {
        await secondaryDone;
      }
      await handler(stream, conn);
    });
    const addr = (host.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    return { host, peerId, addr };
  };

  const preferred = await startRouter(true);
  const secondary = await startRouter(false);
  try {
    const routerInfos: RouterInfo[] = [
      create(RouterInfoSchema, { peerId: secondary.peerId, addresses: [secondary.addr], labels: { zone: "backup" }, connections: 1, connectionLimit: 100 }),
      create(RouterInfoSchema, { peerId: preferred.peerId, addresses: [preferred.addr], labels: { zone: "preferred" }, connections: 50, connectionLimit: 100 }),
    ];
    const mesh = await AgentMesh.enroll({
      controlPlaneUrl: "http://127.0.0.1:1",
      bootstrapToken: "sbt",
      fetch: fakeControlPlane([secondary.addr, preferred.addr], routerInfos),
    });
    const session = await mesh.join({
      refreshLeadMs: 0,
      controlPlaneSyncIntervalMs: 0,
      routers: 2,
      routerPrefer: { zone: "preferred" },
    });
    try {
      assert.deepEqual(
        session.routers.map((r) => r.peerId),
        [preferred.peerId, secondary.peerId],
        "preferred router must stay first even when secondary completes handshake earlier",
      );
    } finally {
      await session.close();
    }
  } finally {
    resolveSecondaryDone();
    await Promise.all([
      Promise.resolve(preferred.host.stop()).catch(() => {}),
      Promise.resolve(secondary.host.stop()).catch(() => {}),
    ]);
  }
});

test("unjoined routers are raced concurrently so a silent router does not block reaching a peer", async () => {
  const silent = await silentRouter();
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
    await routerB.handle(
      AUTH_PROTOCOL,
      authStreamHandler({ ownBiscuit: () => routerBBiscuit, trustedKeys: () => [cpKey], onAuthenticated: (p) => handshakesB.push(p) }),
    );
    const silentAddr = (silent.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    // Put the silent router ahead of routerB; a serial fallback would block
    // for AUTH_HANDSHAKE_TIMEOUT_MS before even attempting routerB.
    const listed = [routerAddr, silentAddr, routerBAddr];

    const agent = await relayedNode(routerBAddr);
    const agentId = agent.peerId.toString();
    const caller = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane(listed) });
    const callerSession = await caller.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
    try {
      const started = Date.now();
      const verified = await callerSession.authenticate(agentId, AbortSignal.timeout(15_000));
      const took = Date.now() - started;
      assert.equal(verified.peerId, agentId);
      assert.ok(took < AUTH_HANDSHAKE_TIMEOUT_MS, `cross-router connect took ${took}ms, want concurrent admission to finish well before ${AUTH_HANDSHAKE_TIMEOUT_MS}ms`);
      assert.deepEqual(handshakesB, [caller.peerId]);
      assert.ok(callerSession.routers.some((r) => r.peerId === routerB.peerId.toString()), "routerB should stay admitted");
      assert.equal(callerSession.routers.some((r) => r.peerId === silent.peerId.toString()), false, "silent router must not be admitted");
    } finally {
      await callerSession.close();
      await agent.stop();
    }
  } finally {
    await Promise.all([silent.stop(), routerB.stop()]);
  }
});

test("unjoined router admission honors the caller's abort signal during auth handshake", async () => {
  const offline = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
  const silent = await silentRouter();
  try {
    const silentAddr = (silent.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr, silentAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
    try {
      const started = Date.now();
      await assert.rejects(session.connect(offline, AbortSignal.timeout(500)), /cannot reach/);
      const took = Date.now() - started;
      assert.ok(took < AUTH_HANDSHAKE_TIMEOUT_MS, `connect took ${took}ms, want caller signal to cut off silent router admission before ${AUTH_HANDSHAKE_TIMEOUT_MS}ms`);
      assert.equal(session.routers.some((r) => r.peerId === silent.peerId.toString()), false, "silent router must not be admitted");
    } finally {
      await session.close();
    }
  } finally {
    await silent.stop();
  }
});

test("multi-address unjoined routers are grouped and dialed once per router", async () => {
  const routerB = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const routerBId = routerB.peerId.toString();
    const routerBBiscuit = mint(routerBId, ROLE_ROUTER);
    const handshakesB: string[] = [];
    await routerB.handle(
      AUTH_PROTOCOL,
      authStreamHandler({ ownBiscuit: () => routerBBiscuit, trustedKeys: () => [cpKey], onAuthenticated: (p) => handshakesB.push(p) }),
    );
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const undialableRouterBAddr = `/ip4/127.0.0.1/udp/9/quic-v1/webtransport/p2p/${routerBId}`;

    const agent = await relayedNode(routerBAddr);
    const agentId = agent.peerId.toString();
    const caller = await AgentMesh.enroll({
      controlPlaneUrl: "http://127.0.0.1:1",
      bootstrapToken: "sbt",
      fetch: fakeControlPlane([routerAddr, undialableRouterBAddr, routerBAddr]),
    });
    const callerSession = await caller.join({ refreshLeadMs: 0, routerAddresses: [routerAddr] });
    try {
      const verified = await callerSession.authenticate(agentId, AbortSignal.timeout(10_000));
      assert.equal(verified.peerId, agentId);
      assert.deepEqual(handshakesB, [caller.peerId]);
    } finally {
      await callerSession.close();
      await agent.stop();
    }
  } finally {
    await routerB.stop();
  }
});

test("session.fetch honors an aborted Request signal and connects concurrently without an init signal", async () => {
  const silent = await silentRouter();
  const routerB = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  try {
    const routerBBiscuit = mint(routerB.peerId.toString(), ROLE_ROUTER);
    await routerB.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => routerBBiscuit, trustedKeys: () => [cpKey] }));
    const silentAddr = (silent.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
    const routerBAddr = (routerB.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

    const agent = await relayedNode(routerBAddr);
    await serveHTTP(agent);
    const agentId = agent.peerId.toString();

    let syncedRules: string[] = [];
    const baseFetch = fakeControlPlane([routerAddr, silentAddr, routerBAddr]);
    const policyFetch: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const req = new Request(input, init);
      if (req.method === "GET" && new URL(req.url).pathname === "/policies") {
        return proto(toBinary(PolicyConfigGetResponseSchema, create(PolicyConfigGetResponseSchema, { datalogRules: syncedRules })));
      }
      return baseFetch(input, init);
    }) as typeof fetch;

    const caller = await AgentMesh.enroll({
      controlPlaneUrl: "http://127.0.0.1:1",
      bootstrapToken: "sbt",
      fetch: policyFetch,
    });
    const session = await caller.join({ refreshLeadMs: 0, routerAddresses: [routerAddr], controlPlaneSyncIntervalMs: 0 });
    try {
      const cardURL = MeshSession.meshURL(agentId, "a2a://agent", "/card");
      const reason = new Error("caller aborted");
      await assert.rejects(
        session.fetch()(new Request(cardURL, { signal: AbortSignal.abort(reason) })),
        (err: unknown) => err === reason,
      );
      assert.equal(session.routers.some((r) => r.peerId === routerB.peerId.toString()), false, "aborted Request must not trigger unjoined router admission");

      const started = Date.now();
      const res = await session.fetch()(cardURL);
      const took = Date.now() - started;
      assert.equal(res.status, 200);
      assert.ok(took < AUTH_HANDSHAKE_TIMEOUT_MS, `session.fetch took ${took}ms, want concurrent connect without blocking on silent router`);
      assert.ok(session.routers.some((r) => r.peerId === routerB.peerId.toString()), "routerB should be admitted after fetch");

      // Query-bearing service-root URLs must strip ?query when deriving targetService
      // so publish-grant verification sees a2a://agent rather than a2a://agent?foo=bar.
      const queryRootURL = `${MeshSession.meshURL(agentId, "a2a://agent")}?foo=bar`;
      const queryRes = await session.fetch()(queryRootURL, { method: "POST" });
      assert.equal(queryRes.status, 200);

      // Derived task-scoped views share live synced policyRules with the parent session.
      const sealedView = await session.seal();
      assert.deepEqual(sealedView.policyRules, []);
      syncedRules = ['granted_publish_exact("a2a", "agent") <- role("mesh:role:node")'];
      await session.syncPolicy();
      assert.deepEqual(session.policyRules, syncedRules);
      assert.deepEqual(sealedView.policyRules, syncedRules);
    } finally {
      await session.close();
      await agent.stop();
    }
  } finally {
    await Promise.all([silent.stop(), routerB.stop()]);
  }
});

test("every P2P wire surface (/mesh/auth, /mesh/mcp, /mesh/acp, /libp2p-http) transmits only sealed Biscuits", async () => {
  const wireTokens: Array<{ surface: string; token: Uint8Array }> = [];
  const provId = Identity.generate();
  const provider = await createLibp2p({
    privateKey: privateKeyFromProtobuf(provId.toLibp2pPrivateKey()),
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  const providerBiscuit = mint(provId.peerId, ROLE_NODE);

  await provider.handle(
    AUTH_PROTOCOL,
    authStreamHandler({
      ownBiscuit: () => providerBiscuit,
      trustedKeys: () => [cpKey],
      onAuthenticated: (_peerId, verified) => {
        wireTokens.push({ surface: "/mesh/auth", token: verified.token });
      },
    }),
    AUTH_HANDLER_OPTIONS,
  );
  await provider.handle(
    ACP_PROTOCOL,
    async (stream) => {
      const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
      const frame = fromBinary(AuthFrameSchema, (await auth.read()).subarray());
      wireTokens.push({ surface: "/mesh/acp", token: frame.biscuit });
      await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: providerBiscuit })));
      await stream.close();
    },
    AUTH_HANDLER_OPTIONS,
  );
  await provider.handle(
    MCP_PROTOCOL,
    async (stream) => {
      const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
      const frame = fromBinary(AuthFrameSchema, (await auth.read()).subarray());
      wireTokens.push({ surface: "/mesh/mcp", token: frame.biscuit });
      // Reject after recording the wire Biscuit so we need not spin up an MCP server here.
      await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: false, error: "recorded" })));
      await stream.close();
    },
    AUTH_HANDLER_OPTIONS,
  );
  const httpTokens: Uint8Array[] = [];
  await serveHTTP(provider, httpTokens);

  // Also capture the Biscuit presented on /mesh/auth to a dedicated router.
  const routerId = Identity.generate();
  const sealedRouter = await createLibp2p({
    privateKey: privateKeyFromProtobuf(routerId.toLibp2pPrivateKey()),
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  const sealedRouterBiscuit = mint(routerId.peerId, ROLE_ROUTER);
  await sealedRouter.handle(
    AUTH_PROTOCOL,
    authStreamHandler({
      ownBiscuit: () => sealedRouterBiscuit,
      trustedKeys: () => [cpKey],
      onAuthenticated: (_peerId, verified) => {
        wireTokens.push({ surface: "router:/mesh/auth", token: verified.token });
      },
    }),
    AUTH_HANDLER_OPTIONS,
  );

  const sealedRouterAddr = (sealedRouter.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();
  const providerAddr = (provider.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

  const mesh = await AgentMesh.enroll({
    controlPlaneUrl: "http://127.0.0.1:1",
    bootstrapToken: "sbt",
    fetch: fakeControlPlane([sealedRouterAddr]),
  });
  const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
  try {
    await session.authenticate(providerAddr);
    const acp = await session.openACPStream(providerAddr, "devbox");
    await acp.close();
    await assert.rejects(session.openMCP(providerAddr, "mcp://calc"), AuthRejectedError);
    assert.equal((await session.request(providerAddr, "a2a://agent", "/x")).status, 200);
    const fetchUrl = MeshSession.meshURL(provId.peerId, "a2a://agent", "/y");
    // Connect direct first so fetch() reuses the provider connection.
    assert.equal((await session.fetch()(fetchUrl)).status, 200);
    for (const t of httpTokens) {
      wireTokens.push({ surface: "/libp2p-http", token: t });
    }

    const surfaces = new Set(wireTokens.map((w) => w.surface));
    for (const expected of ["router:/mesh/auth", "/mesh/auth", "/mesh/acp", "/mesh/mcp", "/libp2p-http"]) {
      assert.ok(surfaces.has(expected), `missing wire Biscuit capture for ${expected}`);
    }
    for (const { surface, token } of wireTokens) {
      assert.notDeepEqual(token, mesh.credential.biscuit, `${surface} transmitted raw unsealed Biscuit`);
      const verified = await verifyPeerBiscuit(token, mesh.peerId, [cpKey]);
      assert.equal(verified.peerId, mesh.peerId, surface);
      await assert.rejects(
        attenuateBiscuit(token, { name: "forged", rules: [{ allowedServices: ["*"] }] }, [cpKey]),
        BiscuitVerificationError,
        `${surface} wire Biscuit must reject offline tar_block attenuation`,
      );
    }
  } finally {
    await Promise.all([session.close(), provider.stop(), sealedRouter.stop()]);
  }
});

test("joinMesh applies pre-join bannedPeerIds immediately and #evict detaches banned routers", async () => {
  const router2Id = Identity.generate();
  const router2 = await createLibp2p({
    privateKey: privateKeyFromProtobuf(router2Id.toLibp2pPrivateKey()),
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
  const router2Biscuit = mint(router2Id.peerId, ROLE_ROUTER);
  await router2.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => router2Biscuit, trustedKeys: () => [cpKey] }), AUTH_HANDLER_OPTIONS);
  const router2Addr = (router2.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

  try {
    const bannedPeers = [router.peerId.toString()];
    const baseFetch = fakeControlPlane([routerAddr, router2Addr]);
    const banFetch: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const req = new Request(input, init);
      if (req.method === "GET" && new URL(req.url).pathname === "/info") {
        return proto(
          toBinary(
            ControlPlaneInfoResponseSchema,
            create(ControlPlaneInfoResponseSchema, {
              routerAddresses: [routerAddr, router2Addr],
              bannedPeerIds: [...bannedPeers],
            }),
          ),
        );
      }
      return baseFetch(input, init);
    }) as typeof fetch;

    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: banFetch });
    // Even with controlPlaneSyncIntervalMs: 0, pre-join bannedPeerIds must be populated and enforced immediately.
    const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0, routers: 2 });
    try {
      assert.equal(session.banned.has(router.peerId.toString()), true, "pre-join ban must populate session.banned");
      assert.deepEqual(
        session.routers.map((r) => r.peerId),
        [router2Id.peerId],
        "banned router must be excluded from pre-join topUpRouters",
      );

      // Now ban router2 at runtime and unban router1; sync() must detach router2 from held routers & topUp to router1.
      bannedPeers.length = 0;
      bannedPeers.push(router2Id.peerId);
      await session.sync();
      assert.equal(session.banned.has(router2Id.peerId), true);
      assert.equal(session.isHeldRouter(router2Id.peerId), false, "#evict must remove banned router from heldRouterIds");
      assert.equal(session.routers.some((r) => r.peerId === router2Id.peerId), false, "#evict must remove banned router from session.routers");
      assert.equal(session.routers.some((r) => r.peerId === router.peerId.toString()), true, "session should fail over to unbanned router1");
    } finally {
      await session.close();
    }
  } finally {
    await router2.stop();
  }
});

test("egress verdicts invalidate on syncPolicy() across parent and derived views", async () => {
  const provId = Identity.generate();
  const provider = await createLibp2p({
    privateKey: privateKeyFromProtobuf(provId.toLibp2pPrivateKey()),
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  // Provider holds NO baked-in granted_publish_* fact; publish depends solely on synced policy rules.
  const b = wasm.Biscuit.builder();
  b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(provId.peerId)})`));
  b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
  b.addFact(wasm.Fact.fromString(`role(${JSON.stringify(ROLE_NODE)})`));
  const providerBiscuit = b.build(cpKeyPair).toBytes();
  await provider.handle(AUTH_PROTOCOL, authStreamHandler({ ownBiscuit: () => providerBiscuit, trustedKeys: () => [cpKey] }), AUTH_HANDLER_OPTIONS);
  await serveHTTP(provider);
  const providerAddr = (provider.getMultiaddrs()[0] as ReturnType<typeof multiaddr>).toString();

  let currentRules = ['granted_publish_exact("a2a", "agent") <- role("mesh:role:node")'];
  const baseFetch = fakeControlPlane([routerAddr]);
  const policyFetch: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const req = new Request(input, init);
    if (req.method === "GET" && new URL(req.url).pathname === "/policies") {
      return proto(toBinary(PolicyConfigGetResponseSchema, create(PolicyConfigGetResponseSchema, { datalogRules: currentRules })));
    }
    return baseFetch(input, init);
  }) as typeof fetch;

  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: policyFetch });
  const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
  try {
    await session.syncPolicy();
    const view = await session.seal();
    // Populates shared #egressVerdicts cache.
    assert.equal((await session.request(providerAddr, "a2a://agent", "/ok")).status, 200);
    assert.equal((await view.request(providerAddr, "a2a://agent", "/ok")).status, 200);

    // Operator revokes publish permission; syncPolicy() must immediately invalidate cached verdicts
    // for BOTH parent session and derived view.
    currentRules = [];
    await session.syncPolicy();
    await assert.rejects(session.request(providerAddr, "a2a://agent", "/revoked"), /not granted serving/);
    await assert.rejects(view.request(providerAddr, "a2a://agent", "/revoked"), /not granted serving/);
  } finally {
    await Promise.all([session.close(), provider.stop()]);
  }
});

test("session.close() aborts a stalled #syncOnce() immediately", async () => {
  const stalling = stallingControlPlane(fakeControlPlane([routerAddr]));
  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: stalling.fetch });
  const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
  stalling.stall();
  const syncPromise = session.sync().catch(() => {});
  await new Promise((r) => setTimeout(r, 30));
  const started = Date.now();
  await session.close();
  await syncPromise;
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 3_000, `session.close() took ${elapsed}ms with stalled syncControlPlane`);
});

test("dialTargets skips malformed multiaddrs and mismatched peer IDs; long-lived credentials do not storm /refresh", async () => {
  let refreshCalls = 0;
  const baseFetch = fakeControlPlane([routerAddr]);
  const longLivedFetch: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const req = new Request(input, init);
    const path = new URL(req.url).pathname;
    if (req.method === "POST" && path === "/enroll") {
      const enroll = fromBinary(BootstrapEnrollRequestSchema, new Uint8Array(await req.arrayBuffer()));
      // 40-day TTL exceeds 32-bit signed setTimeout max (~24.85 days).
      return proto(
        toBinary(
          BootstrapEnrollResponseSchema,
          create(BootstrapEnrollResponseSchema, {
            status: EnrollmentStatus.APPROVED,
            biscuitToken: mint(enroll.peerId, ROLE_NODE),
            controlPlanePublicKey: cpKey,
            routerAddresses: [routerAddr],
            expireTime: timestampFromMs(Date.now() + 40 * 24 * 3600 * 1000),
          }),
        ),
      );
    }
    if (req.method === "POST" && path === "/refresh") {
      refreshCalls++;
      return proto(
        toBinary(
          TokenRefreshResponseSchema,
          create(TokenRefreshResponseSchema, {
            biscuitToken: mint(fromBinary(TokenRefreshRequestSchema, new Uint8Array(await req.arrayBuffer())).peerId, ROLE_NODE),
            expireTime: timestampFromMs(Date.now() + 40 * 24 * 3600 * 1000),
          }),
        ),
      );
    }
    return baseFetch(input, init);
  }) as typeof fetch;

  const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: longLivedFetch });
  const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
  try {
    // Wait briefly to confirm clamped refresh timer did not overflow into a 1ms storm.
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(refreshCalls, 0, "40-day credential must not trigger 32-bit setTimeout overflow refresh storm");

    // Calling refresh() on a derived task view must work once without spawning a background refresh timer.
    const view = await session.seal();
    await view.refresh();
    assert.equal(refreshCalls, 1);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(refreshCalls, 1);

    // dialTargets skips malformed multiaddrs and direct addresses whose peer ID does not match.
    const targetPeer = Identity.generate().peerId;
    const otherPeer = Identity.generate().peerId;
    const targets = session.dialTargets({
      peerId: targetPeer,
      addrs: [
        "not-a-multiaddr",
        `/ip4/127.0.0.1/tcp/9999/p2p/${otherPeer}`,
        `/ip4/127.0.0.1/tcp/8888/p2p/${targetPeer}`,
        "/ip4/127.0.0.1/tcp/7777",
      ],
    });
    assert.equal(targets.peerId, targetPeer);
    const texts = targets.addrs.map(String);
    assert.ok(texts.includes(`/ip4/127.0.0.1/tcp/8888/p2p/${targetPeer}`));
    assert.ok(texts.includes(`/ip4/127.0.0.1/tcp/7777/p2p/${targetPeer}`));
    assert.equal(texts.some((a) => a.includes(otherPeer)), false, "mismatched direct peer ID must be skipped");
  } finally {
    await session.close();
  }
});

test("#routedAddresses uses held router resolved addr instead of /dnsaddr and skips malformed directory entries", async () => {
  const peerIdentity = Identity.generate();
  const peerId = peerIdentity.peerId;
  const heldRouterId = router.peerId.toString();
  let peer: Libp2p | undefined;
  let dirHits = 0;

  // Step 1 dial fails because peer has not reserved on router yet, forcing
  // connect() into #routedAddresses(). When the directory handler runs, peer
  // acquires its relay reservation on router and the directory advertises a
  // malformed multiaddr, a mismatched peer ID, and an unresolved /dnsaddr
  // circuit through the held router. #routedAddresses() must skip the bad
  // entries and build the circuit from held.addr instead of /dnsaddr.
  await router.handle(DIRECTORY_PROTOCOL, (stream) => {
    void (async () => {
      dirHits++;
      const lp = lpStream(stream, { maxDataLength: 64 * 1024 });
      await lp.read();
      peer = await createLibp2p({
        privateKey: privateKeyFromProtobuf(peerIdentity.toLibp2pPrivateKey()),
        addresses: { listen: [`${routerAddr}/p2p-circuit`] },
        transports: [tcp(), circuitRelayTransport()],
        connectionEncrypters: [tls()],
        streamMuxers: [yamux()],
        services: { identify: identify() },
      });
      const deadline = Date.now() + 5_000;
      while (!peer.getMultiaddrs().some((ma) => ma.toString().includes("/p2p-circuit")) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 20));
      }
      await lp.write(
        toBinary(
          DirectoryResponseSchema,
          create(DirectoryResponseSchema, {
            peer: create(PeerRecordSchema, {
              peerId,
              addrs: [
                "not-a-multiaddr",
                `/ip4/127.0.0.1/tcp/1/p2p/${Identity.generate().peerId}`,
                `/dnsaddr/unresolved.invalid/p2p/${heldRouterId}/p2p-circuit/p2p/${peerId}`,
              ],
            }),
          }),
        ),
      );
      await stream.close();
    })();
  });
  try {
    const mesh = await AgentMesh.enroll({ controlPlaneUrl: "http://127.0.0.1:1", bootstrapToken: "sbt", fetch: fakeControlPlane([routerAddr]) });
    const session = await mesh.join({ refreshLeadMs: 0, controlPlaneSyncIntervalMs: 0 });
    try {
      const conn = await session.connect(peerId);
      assert.equal(dirHits, 1, "connect() must have fallen through to #routedAddresses()");
      assert.equal(conn.remotePeer.toString(), peerId);
    } finally {
      await session.close();
    }
  } finally {
    await router.unhandle(DIRECTORY_PROTOCOL);
    await peer?.stop();
  }
});


test("refreshDelayMs refreshes a credential shorter-lived than the lead at its half-life", () => {
  const HOUR = 60 * 60 * 1000;
  const cases = [
    { name: "24h credential, 1h lead: refresh 1h before expiry", remainingMs: 24 * HOUR, leadMs: HOUR, want: 23 * HOUR },
    { name: "2h credential, 1h lead: the lead is exactly half", remainingMs: 2 * HOUR, leadMs: HOUR, want: HOUR },
    { name: "30min credential, 1h lead: half of what is left", remainingMs: HOUR / 2, leadMs: HOUR, want: HOUR / 4 },
    { name: "5min credential, 1h lead: half of what is left", remainingMs: 5 * 60_000, leadMs: HOUR, want: 150_000 },
    { name: "lead 0: refresh as the credential expires", remainingMs: HOUR, leadMs: 0, want: HOUR },
    { name: "almost expired: the 2s floor", remainingMs: 1_000, leadMs: HOUR, want: 2_000 },
    { name: "already expired: the 2s floor", remainingMs: -HOUR, leadMs: HOUR, want: 2_000 },
  ];
  for (const c of cases) {
    assert.equal(refreshDelayMs(c.remainingMs, c.leadMs), c.want, c.name);
  }
});

test("refreshDelayMs never schedules a fresh short-lived credential's refresh at the floor", () => {
  // A biscuit capped at the end of an OIDC session, or minted with a short
  // --biscuit-ttl, lives less than the default 1h lead from the moment it is
  // issued; refreshing it after the 2s floor repeats with every new credential.
  const HOUR = 60 * 60 * 1000;
  for (const ttlMs of [10 * 60_000, 30 * 60_000, HOUR]) {
    const got = refreshDelayMs(ttlMs, HOUR);
    assert.equal(got, ttlMs / 2, `a ${ttlMs / 60_000}min credential is refreshed after ${got}ms, want ${ttlMs / 2}ms`);
  }
});
