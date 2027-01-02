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

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  AUTHORIZER_LIMITS,
  BiscuitVerificationError,
  NotABiscuitError,
  ROLE_ROUTER,
  attenuateBiscuit,
  loadBiscuit,
  requireRole,
  sealBiscuitForWire,
  verifyPeerBiscuit,
  withinLimits,
} from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";

interface Vector {
  name: string;
  biscuit: string;
  peer_id: string;
  trusted_keys: string[];
  valid: boolean;
  reason?: string;
  expiration?: number;
  roles?: string[];
  has_router_role: boolean;
}

const fixture = JSON.parse(readFileSync(new URL("../../testdata/biscuit_vectors.json", import.meta.url), "utf8")) as {
  control_plane_key: string;
  node_token_labels: Record<string, string>;
  vectors: Vector[];
};
const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

// The vectors expire in 2035; pin "now" so they stay valid for the test's lifetime.
const NOW = new Date("2026-09-23T00:00:00Z");

for (const v of fixture.vectors) {
  test(`go-minted biscuit: ${v.name}`, async () => {
    const trusted = v.trusted_keys.map(hex);
    if (!v.valid) {
      await assert.rejects(verifyPeerBiscuit(b64(v.biscuit), v.peer_id, trusted, NOW), BiscuitVerificationError);
      return;
    }
    const verified = await verifyPeerBiscuit(b64(v.biscuit), v.peer_id, trusted, NOW);
    assert.equal(verified.peerId, v.peer_id);
    assert.equal(verified.expiration.getTime() / 1000, v.expiration);
    assert.deepEqual(verified.roles, v.roles);
    assert.equal(Buffer.from(verified.verifyingKey).toString("hex"), fixture.control_plane_key);
    if (v.has_router_role) {
      requireRole(verified, ROLE_ROUTER);
      assert.throws(() => requireRole(verified, ROLE_NODE), BiscuitVerificationError);
    } else {
      requireRole(verified, ROLE_NODE);
      assert.throws(() => requireRole(verified, ROLE_ROUTER), BiscuitVerificationError);
      assert.deepEqual(verified.labels, fixture.node_token_labels);
    }
  });
}

test("a valid token is refused once the clock passes its expiration", async () => {
  const v = fixture.vectors.find((x) => x.valid) as Vector;
  const after = new Date((v.expiration as number) * 1000 + 1000);
  await assert.rejects(verifyPeerBiscuit(b64(v.biscuit), v.peer_id, v.trusted_keys.map(hex), after), /expired/);
});

test("no trusted keys means nothing verifies", async () => {
  const v = fixture.vectors.find((x) => x.valid) as Vector;
  await assert.rejects(verifyPeerBiscuit(b64(v.biscuit), v.peer_id, [], NOW), /no trusted control plane key/);
});

// Minted by hack/gen-sdk-datalog with the node's own appended-block shapes, so
// the SDK refuses the same chains internal/node refuses.
const tarSuite = JSON.parse(readFileSync(new URL("../../testdata/tar_conformance.json", import.meta.url), "utf8")) as {
  public_key_b64: string;
  caller_peer_id: string;
  evaluation_time: string;
  vectors: { name: string; biscuit_b64: string }[];
};

function verifyTARVector(name: string) {
  const v = tarSuite.vectors.find((x) => x.name === name);
  assert.ok(v, `tar_conformance.json has no vector ${name}`);
  return verifyPeerBiscuit(b64(v.biscuit_b64), tarSuite.caller_peer_id, [b64(tarSuite.public_key_b64)], new Date(tarSuite.evaluation_time));
}

async function assertTARVectorRefused(name: string, reason: RegExp): Promise<void> {
  await assert.rejects(verifyTARVector(name), (err: unknown) => err instanceof BiscuitVerificationError && reason.test(err.message), name);
}

test("an appended block that is not exactly one well-formed tar_block fact is refused", async () => {
  const grammar = /biscuit block 1: non-authority block does not match single tar_block\("<base64url>"\) grammar/;
  await assertTARVectorRefused("block_with_rule_rejected", grammar);
  await assertTARVectorRefused("block_with_check_rejected", grammar);
  await assertTARVectorRefused("block_with_two_facts_rejected", grammar);
  await assertTARVectorRefused("block_with_wrong_predicate_rejected", grammar);
  await assertTARVectorRefused("block_with_bytes_term_rejected", grammar);
  await assertTARVectorRefused("block_with_unknown_proto_field_rejected", /biscuit block 1: .*unknown protobuf wire fields/);
  await assertTARVectorRefused("empty_allowed_services_in_rule_rejected", /biscuit block 1: .*allowed_services must not be empty/);

  const verified = await verifyTARVector("two_hop_intersection_mcp_allowed");
  assert.deepEqual(verified.taskRules.map((r) => r.name), ["orchestrator-hop", "subagent-hop"]);
});

test("a token with more appended blocks than max_attenuation_blocks is refused", async () => {
  await assertTARVectorRefused("nine_blocks_rejected", /biscuit carries 9 appended blocks; maximum is 8/);
});

test("a tar_block expire_time caps the token's expiration", async () => {
  await assertTARVectorRefused("expired_tar_block_rejected", /expired at 2026-10-03T12:00:00.000Z \(effective expiration 2020-01-01T00:00:00.000Z\)/);

  const verified = await verifyTARVector("two_hop_intersection_mcp_allowed");
  assert.equal(verified.expiration.toISOString(), "2034-03-01T00:00:00.000Z");
});

test("tokens minted here verify and report their facts", async () => {
  const wasm = await loadBiscuit();
  const kp = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const builder = wasm.Biscuit.builder();
  builder.addFact(wasm.Fact.fromString('node("12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB")'));
  builder.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
  builder.addFact(wasm.Fact.fromString("expiration(2034-06-01T00:00:00Z)"));
  builder.addFact(wasm.Fact.fromString('role("mesh:role:node")'));
  builder.addFact(wasm.Fact.fromString('label("team", "plat\\"form")'));
  const token = builder.build(kp);
  const key = new Uint8Array(Buffer.from(kp.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));

  const verified = await verifyPeerBiscuit(token.toBytes(), "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB", [key], NOW);
  // The earliest expiration binds.
  assert.equal(verified.expiration.toISOString(), "2034-06-01T00:00:00.000Z");
  assert.deepEqual(verified.labels, { team: 'plat"form' });
  assert.deepEqual(verified.roles, ["mesh:role:node"]);
});

test("a fact-generation pass longer than biscuit-wasm's own 1 ms budget still completes", async () => {
  const wasm = await loadBiscuit();
  const kp = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const token = wasm.Biscuit.builder().build(kp);
  // A join over a few hundred facts takes well over a millisecond in wasm;
  // with a 1 ms per-call timeout, withinLimits must recognize the run_limit
  // timeout error and drive the pass to completion within AUTHORIZER_LIMITS.
  const b = new wasm.AuthorizerBuilder();
  for (let i = 0; i < 300; i++) {
    b.addFact(wasm.Fact.fromString(`f(${i})`));
  }
  b.addRule(wasm.Rule.fromString("g($a, $b) <- f($a), f($b), $a + 1 == $b"));
  b.addCheck(wasm.Check.fromString("check if g(298, 299)"));
  b.addPolicy(wasm.Policy.fromString("allow if true"));
  const authorizer = b.buildAuthenticated(token);
  const limits = { ...AUTHORIZER_LIMITS, max_facts: 100_000, max_time_micro: 1_000, max_steps: 10_000_000 };

  let attempts = 0;
  const start = performance.now();
  assert.equal(
    withinLimits(() => {
      attempts++;
      return authorizer.authorizeWithLimits(limits);
    }),
    0,
  );
  assert.ok(performance.now() - start > 1, "the pass has to be slow enough to exercise the retry");
  assert.ok(attempts > 1, `expected withinLimits to retry on timeout, got ${attempts} attempt(s)`);

  // Only the budget is retried; a denial after the same slow pass stands.
  const denied = new wasm.AuthorizerBuilder();
  for (let i = 0; i < 300; i++) {
    denied.addFact(wasm.Fact.fromString(`f(${i})`));
  }
  denied.addRule(wasm.Rule.fromString("g($a, $b) <- f($a), f($b), $a + 1 == $b"));
  denied.addCheck(wasm.Check.fromString("check if g(299, 298)"));
  denied.addPolicy(wasm.Policy.fromString("allow if true"));
  const a2 = denied.buildAuthenticated(token);
  assert.throws(
    () => withinLimits(() => a2.authorizeWithLimits(limits)),
    (err: unknown) => typeof err === "object" && err !== null && (err as { type?: unknown }).type === "failed_logic",
  );
});

test("sealBiscuitForWire seals idempotently and distinguishes non-biscuits from untrusted biscuits", async () => {
  const wasm = await loadBiscuit();
  const kp = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const other = new wasm.PrivateKey(wasm.SignatureAlgorithm.Ed25519);
  const pub = new Uint8Array(32);
  kp.getPublicKey().toBytes(pub);
  const otherPub = new Uint8Array(32);
  other.getPublicKey().toBytes(otherPub);

  const peerId = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
  const b = wasm.Biscuit.builder();
  b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
  b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
  b.addFact(wasm.Fact.fromString('role("mesh:role:node")'));
  const raw = b.build(kp).toBytes();

  // Unsealed biscuit accepts tar_block attenuation locally.
  const attenuated = await attenuateBiscuit(raw, { name: "local", rules: [{ allowedServices: ["mcp://calc"] }] }, [pub]);
  assert.equal((await verifyPeerBiscuit(attenuated, peerId, [pub], NOW)).taskRules.length, 1);

  // Wire-sealed biscuit verifies cleanly and rejects any further tar_block attenuation.
  const sealedOnce = await sealBiscuitForWire(raw, [pub]);
  assert.notDeepEqual(sealedOnce, raw);
  const verified = await verifyPeerBiscuit(sealedOnce, peerId, [pub], NOW);
  assert.equal(verified.peerId, peerId);
  assert.deepEqual(verified.taskRules, []);
  await assert.rejects(
    attenuateBiscuit(sealedOnce, { name: "forged", rules: [{ allowedServices: ["*"] }] }, [pub]),
    BiscuitVerificationError,
  );

  // Idempotent on an already-sealed biscuit (never throws AlreadySealed).
  const sealedTwice = await sealBiscuitForWire(sealedOnce, [pub]);
  assert.deepEqual(sealedTwice, sealedOnce);

  // Non-biscuit stubs throw NotABiscuitError, whereas a real biscuit under an
  // untrusted key throws BiscuitVerificationError (NOT NotABiscuitError).
  await assert.rejects(sealBiscuitForWire(new TextEncoder().encode("not-a-biscuit"), [pub]), NotABiscuitError);
  await assert.rejects(sealBiscuitForWire(new Uint8Array(0), [pub]), NotABiscuitError);
  await assert.rejects(
    sealBiscuitForWire(raw, [otherPub]),
    (err: unknown) => err instanceof BiscuitVerificationError && !(err instanceof NotABiscuitError),
  );
});
