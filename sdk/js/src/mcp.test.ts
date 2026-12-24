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

// A provider in one process: a js-libp2p host that serves /mesh/mcp/1.0.0
// the way agentmesh-node does (AuthFrame in, AuthResponse out, then MCP over the
// stream) with the official MCP server behind it. The real agentmesh-node is
// exercised by tests/integration/sdk_mesh_test.go.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { yamux } from "@chainsafe/libp2p-yamux";
import { identify } from "@libp2p/identify";
import type { Connection, Libp2p, Stream } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { lpStream } from "@libp2p/utils";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { createLibp2p } from "libp2p";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, test } from "node:test";
import { z } from "zod";
import { AuthRejectedError, MAX_AUTH_FRAME_BYTES, MCP_PROTOCOL } from "./auth.ts";
import { ROLE_ROUTER, loadBiscuit, verifyPeerBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { parseServiceTarget, serviceKey } from "./discovery.ts";
import { AuthFrameSchema, AuthResponseSchema } from "./gen/agentmesh_pb.ts";
import { Identity } from "./identity.ts";
import { LabelsNotSatisfiedError, StreamTransport, openMCPSession, requireEgressLabels, requireLabels } from "./mcp.ts";

type Wasm = Awaited<ReturnType<typeof loadBiscuit>>;

let wasm: Wasm;
let cpKeyPair: InstanceType<Wasm["PrivateKey"]>;
let cpKey: Uint8Array;
let provider: Libp2p;
let providerBiscuit: Uint8Array;
let caller: Libp2p;
let callerBiscuit: Uint8Array;
const servedTargets: string[] = [];

// mint is a credential as the control plane issues one to a member whose
// role grants publishing the given services (allowed_publish syntax, as
// granted_publish_* facts); a provider's needs the grant for what it serves.
function mint(peerId: string, role: string, labels: Record<string, string> = {}, publish: string[] = ["mcp://calc"]): Uint8Array {
  const b = wasm.Biscuit.builder();
  b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
  b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
  b.addFact(wasm.Fact.fromString(`role(${JSON.stringify(role)})`));
  for (const [k, v] of Object.entries(labels)) {
    b.addFact(wasm.Fact.fromString(`label(${JSON.stringify(k)}, ${JSON.stringify(v)})`));
  }
  for (const svc of publish) {
    const m = /^([a-z0-9]+):\/\/(.+)$/.exec(svc);
    if (m === null) {
      b.addFact(wasm.Fact.fromString("granted_publish_all_types(true)"));
    } else if (m[2] === "*") {
      b.addFact(wasm.Fact.fromString(`granted_publish_all(${JSON.stringify(m[1])})`));
    } else {
      b.addFact(wasm.Fact.fromString(`granted_publish_exact(${JSON.stringify(m[1])}, ${JSON.stringify(m[2])})`));
    }
  }
  return b.build(cpKeyPair).toBytes();
}

function newHost(): Promise<Libp2p> {
  return createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
}

/** agentmesh-node's WithBiscuitAuth(HandleMCPStream) in miniature. */
async function serveMCP(stream: Stream, connection: Connection): Promise<void> {
  const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
  const frame = fromBinary(AuthFrameSchema, (await auth.read()).subarray());
  try {
    await verifyPeerBiscuit(frame.biscuit, connection.remotePeer.toString(), [cpKey]);
  } catch {
    await stream.close();
    return;
  }
  const { type, name } = parseServiceTarget(frame.targetService);
  if (type !== "" && name !== "calc") {
    // An unknown service closes the stream after the frame, as agentmesh-node does.
    await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: providerBiscuit })));
    await stream.close();
    return;
  }
  servedTargets.push(frame.targetService);
  await auth.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: providerBiscuit })));
  const rawStream = auth.unwrap();
  const transport = new StreamTransport(rawStream);

  const server = new McpServer({ name: type === "" ? "catalog" : "calc", version: "0.0.1" });
  if (type === "") {
    server.tool("list_local_services", async () => ({ content: [{ type: "text", text: JSON.stringify([{ type: "mcp", name: "calc" }]) }] }));
  } else {
    // An output schema makes the client compile a validator, which must not need eval (the web app's CSP has no unsafe-eval).
    server.registerTool("add", { inputSchema: { a: z.number(), b: z.number() }, outputSchema: { sum: z.number() } }, async ({ a, b }) => ({
      content: [{ type: "text", text: String(a + b) }],
      structuredContent: { sum: a + b },
    }));
    server.registerTool("malformed", {}, async () => {
      // JSON-RPC's answer to a request it could not read, which the MCP schema refuses, then no JSON at all.
      await transport.send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } } as unknown as JSONRPCMessage);
      rawStream.send(Uint8Array.of(1, 0x7b));
      return { content: [{ type: "text", text: "still here" }] };
    });
    server.registerTool("blob", { inputSchema: { size: z.number() } }, async ({ size }) => ({
      content: [{ type: "text", text: "a".repeat(size) }],
    }));
  }
  await server.connect(transport);
}

before(async () => {
  wasm = await loadBiscuit();
  cpKeyPair = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  cpKey = new Uint8Array(Buffer.from(cpKeyPair.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
  provider = await newHost();
  providerBiscuit = mint(provider.peerId.toString(), ROLE_NODE, { region: "eu" });
  await provider.handle(MCP_PROTOCOL, (stream, connection) => void serveMCP(stream, connection), { runOnLimitedConnection: true });
  caller = await newHost();
  callerBiscuit = mint(caller.peerId.toString(), ROLE_NODE);
});

after(async () => {
  await caller.stop();
  await provider.stop();
});

function frame(target: string, biscuit = callerBiscuit): Uint8Array {
  return toBinary(AuthFrameSchema, create(AuthFrameSchema, { biscuit, targetService: target }));
}

test("service keys match api.ServiceKey", async () => {
  const fixture = JSON.parse(readFileSync(new URL("../../testdata/service_keys.json", import.meta.url), "utf8")) as {
    services: Array<{ type: "mcp" | "inference" | "a2a"; name: string; cid: string; multihash: string }>;
  };
  for (const s of fixture.services) {
    assert.equal(Buffer.from(await serviceKey(s.type, s.name)).toString("hex"), s.multihash, `${s.type}:${s.name}`);
  }
  assert.deepEqual(parseServiceTarget("mcp://calc"), { type: "mcp", name: "calc" });
  assert.deepEqual(parseServiceTarget("egress://api.github.com"), { type: "egress", name: "api.github.com" });
  assert.deepEqual(parseServiceTarget(""), { type: "", name: "" });
  assert.throws(() => parseServiceTarget("calc"), /must look like/);
});

test("a tool is listed and called over the mesh stream, and the provider is verified", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const mcp = await openMCPSession(conn, frame("mcp://calc"), [cpKey]);
  try {
    assert.equal(mcp.provider.peerId, provider.peerId.toString());
    assert.deepEqual(mcp.provider.labels, { region: "eu" });
    const { tools } = await mcp.client.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), ["add", "blob", "malformed"]);
    const result = await mcp.client.callTool({ name: "add", arguments: { a: 2, b: 3 } });
    assert.deepEqual(result.content, [{ type: "text", text: "5" }]);
    assert.deepEqual(result.structuredContent, { sum: 5 });
  } finally {
    await mcp.close();
  }
  assert.ok(servedTargets.includes("mcp://calc"));
});

test("the empty target is the provider's own catalog", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const mcp = await openMCPSession(conn, frame(""), [cpKey]);
  try {
    const result = await mcp.client.callTool({ name: "list_local_services", arguments: {} });
    assert.match(JSON.stringify(result.content), /calc/);
  } finally {
    await mcp.close();
  }
});

test("required labels are checked on the provider's credential", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const ok = await openMCPSession(conn, frame("mcp://calc"), [cpKey], { requiredLabels: { region: "eu" } });
  await ok.close();
  await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey], { requiredLabels: { region: "us" } }), LabelsNotSatisfiedError);
  assert.throws(() => requireLabels({ peerId: "p", expiration: new Date(), verifyingKey: cpKey, roles: [], labels: {}, taskRules: [], token: new Uint8Array() }, { team: "x" }), /team=x/);
});

test("a requirement of several labels is met only by every one of them, as agentmesh-node's checkPeerLabels", () => {
  // The cases of internal/node/labels_gate_test.go, run through the SDK's predicate.
  const attesting = (labels: Record<string, string>) => ({ peerId: "p", expiration: new Date(), verifyingKey: cpKey, roles: [], labels, taskRules: [], token: new Uint8Array() });
  // exact match
  requireLabels(attesting({ region: "us-east-1" }), { region: "us-east-1" });
  // every pair of two attested
  requireLabels(attesting({ region: "na-us", team: "platform" }), { region: "na-us", team: "platform" });
  // one pair of two wrong fails, naming the whole requirement
  assert.throws(() => requireLabels(attesting({ region: "na-us", team: "platform" }), { region: "eu", team: "platform" }), /does not attest every required label: region=eu, team=platform/);
  // one pair of two missing fails
  assert.throws(() => requireLabels(attesting({ region: "na-us" }), { region: "na-us", team: "platform" }), LabelsNotSatisfiedError);
  // no built-in hierarchy: coarser requirement fails a finer claim
  assert.throws(() => requireLabels(attesting({ region: "us-east-1" }), { region: "us" }), LabelsNotSatisfiedError);
  // disjoint labels fail
  assert.throws(() => requireLabels(attesting({ region: "na-us" }), { region: "eu" }), LabelsNotSatisfiedError);
  // unattested token fails closed
  assert.throws(() => requireLabels(attesting({}), { region: "eu", team: "platform" }), LabelsNotSatisfiedError);
  // an empty requirement is no requirement
  requireLabels(attesting({}), {});
  requireLabels(attesting({}), undefined);
});

test("the egress floor is met only by every one of its pairs, as agentmesh-node's api.LabelCheck", () => {
  const attesting = (labels: Record<string, string>) => ({ peerId: "p", expiration: new Date(), verifyingKey: cpKey, roles: [], labels, taskRules: [], token: new Uint8Array() });
  requireEgressLabels(attesting({ region: "eu", team: "platform" }), { region: "eu" });
  requireEgressLabels(attesting({ region: "eu", team: "platform" }), { region: "eu", team: "platform" });
  // one pair short is a refusal that names the whole floor
  assert.throws(() => requireEgressLabels(attesting({ region: "eu" }), { region: "eu", team: "platform" }), /peer p does not attest the egress floor: region=eu, team=platform/);
  assert.throws(() => requireEgressLabels(attesting({ region: "us" }), { region: "eu" }), LabelsNotSatisfiedError);
  // no floor is no floor
  requireEgressLabels(attesting({}), {});
  requireEgressLabels(attesting({}), undefined);
});

test("the egress floor is held on the MCP path beside the caller's requirement", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const ok = await openMCPSession(conn, frame("mcp://calc"), [cpKey], {}, { region: "eu" });
  await ok.close();
  await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey], {}, { region: "eu", team: "platform" }), LabelsNotSatisfiedError);
  // Both apply when both are set: neither one's pairs stand in for the other's.
  await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey], { requiredLabels: { region: "eu" } }, { team: "platform" }), LabelsNotSatisfiedError);
  await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey], { requiredLabels: { team: "platform" } }, { region: "eu" }), LabelsNotSatisfiedError);
});

test("a caller the provider cannot verify gets no session", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const forged = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const fb = wasm.Biscuit.builder();
  fb.addFact(wasm.Fact.fromString(`node(${JSON.stringify(caller.peerId.toString())})`));
  fb.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
  await assert.rejects(openMCPSession(conn, frame("mcp://calc", fb.build(forged).toBytes()), [cpKey], { signal: AbortSignal.timeout(3000) }));
});

test("a provider whose credential the caller does not trust is rejected", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const other = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const otherKey = new Uint8Array(Buffer.from(other.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
  await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [otherKey]), AuthRejectedError);
});

test("a service the provider does not have ends the session before MCP starts", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  await assert.rejects(openMCPSession(conn, frame("mcp://no-such-service"), [cpKey], { signal: AbortSignal.timeout(3000) }));
});

test("only a node is a provider, as agentmesh-node's checkPeerLabels requires", async () => {
  // The provider answers with the credential it holds at the time; a router's, attesting the floor, is not a provider's.
  const nodeBiscuit = providerBiscuit;
  providerBiscuit = mint(provider.peerId.toString(), ROLE_ROUTER, { region: "eu" });
  try {
    const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
    await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey], {}, { region: "eu" }), /lacks expected role "mesh:role:node"/);
  } finally {
    providerBiscuit = nodeBiscuit;
  }
});

test("only a node granted the service is its provider, as agentmesh-node's checkProvider requires", async () => {
  // The directory names whoever announced calc; the provider's credential
  // says who may serve it. A grant by type or for everything serves too;
  // the provider's own catalog needs none.
  const nodeBiscuit = providerBiscuit;
  try {
    for (const [publish, ok] of [
      [["mcp://weather"], false],
      [[], false],
      [["mcp://*"], true],
      [["*"], true],
    ] as Array<[string[], boolean]>) {
      providerBiscuit = mint(provider.peerId.toString(), ROLE_NODE, { region: "eu" }, publish);
      const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
      if (ok) {
        await (await openMCPSession(conn, frame("mcp://calc"), [cpKey])).close();
      } else {
        await assert.rejects(openMCPSession(conn, frame("mcp://calc"), [cpKey]), /is not granted serving mcp:\/\/calc/);
        await (await openMCPSession(conn, frame(""), [cpKey])).close();
      }
    }

    // The mesh policy the session synced grants too, from the provider's
    // role: a policy change reaches the caller at its next sync, not at
    // the provider's next credential.
    providerBiscuit = mint(provider.peerId.toString(), ROLE_NODE, { region: "eu" }, []);
    const rules = [`granted_publish_set("mcp", ["calc"]) <- role(${JSON.stringify(ROLE_NODE)})`];
    let conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
    await (await openMCPSession(conn, frame("mcp://calc"), [cpKey], { policyRules: rules })).close();
    conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
    await assert.rejects(openMCPSession(conn, frame("mcp://weather"), [cpKey], { policyRules: rules }), /is not granted serving mcp:\/\/weather/);
  } finally {
    providerBiscuit = nodeBiscuit;
  }
});

test("openMCPSession unwraps auth lpStream and StreamTransport accepts 5 MiB MCP frames", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const mcp = await openMCPSession(conn, frame("mcp://calc"), [cpKey]);
  try {
    // 5 MiB payload exceeds default 4 MiB byteStream maxBufferSize while staying under 8 MiB MAX_MCP_MESSAGE_BYTES.
    const size = 5 * 1024 * 1024;
    const res = await mcp.client.callTool({ name: "blob", arguments: { size } });
    const content = res.content as Array<{ type: string; text: string }>;
    assert.equal(content[0]?.text.length, size);
  } finally {
    await mcp.close();
  }
});

test("a message that does not parse is reported and does not end the session", async () => {
  const conn = await caller.dial(provider.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
  const mcp = await openMCPSession(conn, frame("mcp://calc"), [cpKey]);
  try {
    const errors: string[] = [];
    mcp.client.onerror = (err) => errors.push(err.name);
    const res = await mcp.client.callTool({ name: "malformed" });
    assert.deepEqual(res.content, [{ type: "text", text: "still here" }]);
    assert.deepEqual(errors, ["ZodError", "SyntaxError"]);
  } finally {
    await mcp.close();
  }
});

test("StreamTransport closes underlying stream with timeout signal when read loop exits on error", async () => {
  const target = new EventTarget();
  let closeCalls = 0;
  let sawSignal = false;
  let abortCalls = 0;
  const fakeStream = Object.assign(target, {
    status: "open",
    readStatus: "readable",
    writeStatus: "writable",
    log: Object.assign(() => {}, { error: () => {} }),
    send: () => true,
    push: () => {},
    unshift: () => {},
    close: async (opts?: { signal?: AbortSignal }) => {
      closeCalls++;
      sawSignal = opts?.signal !== undefined;
      throw new Error("hung close");
    },
    abort: () => {
      abortCalls++;
    },
  }) as unknown as Stream;

  const transport = new StreamTransport(fakeStream);
  let errorSeen: Error | undefined;
  let closeCount = 0;
  const closedDone = new Promise<void>((resolve) => {
    transport.onclose = () => {
      closeCount++;
      resolve();
    };
  });
  transport.onerror = (err) => {
    errorSeen = err;
  };
  await transport.start();

  // Announce a message over MAX_MCP_MESSAGE_BYTES: the varint for 16 MiB.
  target.dispatchEvent(Object.assign(new Event("message"), { data: Uint8Array.of(0x80, 0x80, 0x80, 0x08) }));

  await closedDone;
  // Calling close() again afterwards must be a safe idempotent no-op.
  await transport.close();
  assert.equal(errorSeen?.name, "InvalidDataLengthError");
  assert.equal(closeCalls, 1, "readLoop finally must close the underlying stream once");
  assert.equal(sawSignal, true, "StreamTransport.close must pass AbortSignal.timeout to stream.close()");
  assert.equal(abortCalls, 1, "StreamTransport.close must fall back to abort when stream.close() rejects");
  assert.equal(closeCount, 1, "onclose must fire exactly once");
});
