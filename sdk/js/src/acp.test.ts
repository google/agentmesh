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
import { describe, it } from "node:test";
import { create, toBinary } from "@bufbuild/protobuf";
import { yamux } from "@chainsafe/libp2p-yamux";
import { privateKeyFromProtobuf } from "@libp2p/crypto/keys";
import type { Stream } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { lpStream } from "@libp2p/utils";
import { createLibp2p } from "libp2p";
import { ACP_PROTOCOL, MAX_AUTH_FRAME_BYTES } from "./auth.ts";
import { ACPStream, normalizeACPServiceTarget, openACPStream } from "./acp.ts";
import { loadBiscuit, type VerifiedBiscuit } from "./biscuit.ts";
import { encodeAuthFrame } from "./credential.ts";
import { isServiceType, parseServiceTarget, serviceKey } from "./discovery.ts";
import { AuthResponseSchema } from "./gen/agentmesh_pb.ts";
import { createMeshHost } from "./host.ts";
import { Identity } from "./identity.ts";
import { meshHTTPTarget } from "./libp2p-http.ts";
import { LabelsNotSatisfiedError } from "./mcp.ts";

type Wasm = Awaited<ReturnType<typeof loadBiscuit>>;

function makeSignedBiscuit(wasm: Wasm, cpKey: InstanceType<Wasm["KeyPair"]>, peerId: string, extraFacts: string[] = []): Uint8Array {
  const b = new wasm.BiscuitBuilder();
  const exp = new Date(Date.now() + 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const lines = [
    `node(${JSON.stringify(peerId)});`,
    `client_peer_id(${JSON.stringify(peerId)});`,
    `role("mesh:role:node");`,
    `target_unrestricted(true);`,
    `expiration(${exp});`,
    ...extraFacts,
  ];
  b.addCode(lines.join("\n"));
  return b.build(cpKey.getPrivateKey()).toBytes();
}

describe("ACP service types", () => {
  it("recognizes acp as a first-class service type for discovery and /libp2p-http", async () => {
    assert.equal(isServiceType("acp"), true);
    assert.deepEqual(parseServiceTarget("acp://devbox"), { type: "acp", name: "devbox" });
    assert.equal(normalizeACPServiceTarget("devbox"), "acp://devbox");
    assert.equal(normalizeACPServiceTarget("acp://devbox/"), "acp://devbox");
    assert.throws(() => normalizeACPServiceTarget("///"));
    assert.throws(() => normalizeACPServiceTarget("mcp://devbox"));
    assert.throws(() => normalizeACPServiceTarget("acp://dev/box"));
    assert.throws(() => normalizeACPServiceTarget("dev box"));
    assert.equal(meshHTTPTarget("acp://devbox", "/acp"), "/acp/devbox/acp");
    const key = await serviceKey("acp", "devbox");
    assert.equal(key.length, 34);
  });
});

describe("ACP /mesh/acp/1.0.0 raw pass-through stream", () => {
  it("exchanges raw NDJSON lines and enforces requiredLabels", async () => {
    const wasm = await loadBiscuit();
    const cpKey = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
    const cpPub = new Uint8Array(32);
    cpKey.getPublicKey().toBytes(cpPub);
    const provId = await Identity.generate();
    const callId = await Identity.generate();

    const provHost = await createLibp2p({
      privateKey: privateKeyFromProtobuf(provId.toLibp2pPrivateKey()),
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
    });
    const callHost = await createMeshHost(callId);
    try {
      const provBiscuit = makeSignedBiscuit(wasm, cpKey, provId.peerId, [
        `granted_publish_exact("acp", "devbox");`,
        `label("env", "dev");`,
      ]);
      const callBiscuit = makeSignedBiscuit(wasm, cpKey, callId.peerId, [
        `granted_service_exact("acp", "devbox");`,
      ]);

      await provHost.handle(ACP_PROTOCOL, async (stream) => {
        const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
        await auth.read();
        await auth.write(
          toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: provBiscuit })),
        );
        const raw = auth.unwrap();
        // Pure raw byte echo — proves the SDK imposes no proprietary frame wrapper.
        for await (const chunk of raw) {
          if (!raw.send(chunk.subarray())) {
            await raw.onDrain();
          }
        }
        await raw.close();
      });

      const conn = await callHost.dial(provHost.getMultiaddrs()[0]!);

      // Missing required label MUST be refused before stream use.
      await assert.rejects(
        () =>
          openACPStream(conn, encodeAuthFrame(callBiscuit, "acp://devbox"), [cpPub], {
            requiredLabels: { env: "prod" },
          }),
        LabelsNotSatisfiedError,
      );

      // Matching label opens raw pass-through NDJSON stream cleanly.
      const acp = await openACPStream(conn, encodeAuthFrame(callBiscuit, "acp://devbox"), [cpPub], {
        requiredLabels: { env: "dev" },
      });
      await acp.sendLine({ jsonrpc: "2.0", id: 1, method: "initialize" });
      const iter = acp.lines();
      const first = await iter.next();
      assert.equal(first.done, false);
      assert.deepEqual(JSON.parse(first.value), { jsonrpc: "2.0", id: 1, method: "initialize" });
      await acp.close();
    } finally {
      await callHost.stop();
      await provHost.stop();
    }
  });

  it("closes the underlying stream when lines() terminates early and enforces UTF-8 byte cap including EOF tail", async () => {
    const encoder = new TextEncoder();
    const makeFakeStream = (chunks: Uint8Array[]) => {
      let closeCalls = 0;
      const stream = {
        async *[Symbol.asyncIterator]() {
          for (const c of chunks) {
            yield { subarray: () => c };
          }
        },
        send: () => true,
        onDrain: async () => {},
        close: async () => {
          closeCalls++;
        },
        abort: () => {},
      };
      return { stream: stream as unknown as Stream, getCloseCalls: () => closeCalls };
    };
    const dummyProvider = {} as unknown as VerifiedBiscuit;

    // 1. Breaking out of lines() closes the underlying stream cleanly.
    const f1 = makeFakeStream([encoder.encode("line1\nline2\n")]);
    const s1 = new ACPStream(f1.stream, dummyProvider);
    for await (const line of s1.lines(64)) {
      assert.equal(line, "line1");
      break;
    }
    assert.equal(s1.closed, true);
    assert.equal(f1.getCloseCalls(), 1);

    // 2. Multi-byte UTF-8 sequence exceeding byte cap (3-byte CJK chars = 9 bytes > 6 bytes) is rejected even though string.length === 3.
    const f2 = makeFakeStream([encoder.encode("日本語\n")]);
    const s2 = new ACPStream(f2.stream, dummyProvider);
    await assert.rejects(async () => {
      for await (const _ of s2.lines(6)) {
        // should throw
      }
    }, /exceeded 6 bytes/);
    assert.equal(f2.getCloseCalls(), 1);

    // 3. Oversized EOF tail without trailing newline is also rejected and closes the stream.
    const f3 = makeFakeStream([encoder.encode("1234567")]);
    const s3 = new ACPStream(f3.stream, dummyProvider);
    await assert.rejects(async () => {
      for await (const _ of s3.lines(6)) {
        // should throw
      }
    }, /exceeded 6 bytes/);
    assert.equal(f3.getCloseCalls(), 1);

    // 4. A maxLineBytes CRLF line split across chunks right between '\r' and '\n' succeeds.
    const f4 = makeFakeStream([encoder.encode("123456\r"), encoder.encode("\n")]);
    const s4 = new ACPStream(f4.stream, dummyProvider);
    const got4: string[] = [];
    for await (const line of s4.lines(6)) {
      got4.push(line);
    }
    assert.deepEqual(got4, ["123456"]);

    // 5. sendLine rejects non-JSON-serializable values (undefined/function) and post-close queued writes.
    let sendCalls = 0;
    let markFirstSent!: () => void;
    const firstSent = new Promise<void>((resolve) => {
      markFirstSent = resolve;
    });
    let releaseDrain!: () => void;
    let closeSignalSeen = false;
    let abortCalls = 0;
    const queuedStream = {
      send: () => {
        sendCalls++;
        markFirstSent();
        return false;
      },
      onDrain: (opts?: { signal?: AbortSignal }) =>
        new Promise<void>((resolve, reject) => {
          releaseDrain = resolve;
          opts?.signal?.addEventListener("abort", () => reject(opts.signal!.reason), { once: true });
        }),
      close: async (opts?: { signal?: AbortSignal }) => {
        closeSignalSeen = opts?.signal !== undefined;
        throw new Error("close timed out");
      },
      abort: () => {
        abortCalls++;
      },
    } as unknown as Stream;
    const s5 = new ACPStream(queuedStream, dummyProvider);
    await assert.rejects(() => s5.sendLine(undefined), TypeError);
    await assert.rejects(() => s5.sendLine(() => {}), TypeError);
    assert.equal(sendCalls, 0);

    const firstWrite = s5.sendLine("first");
    const secondWrite = s5.sendLine("second");
    await firstSent;
    await s5.close();
    assert.equal(closeSignalSeen, true, "ACPStream.close must pass timeout signal to stream.close()");
    assert.equal(abortCalls, 1, "ACPStream.close must fall back to abort when stream.close() rejects");
    await assert.rejects(firstWrite, /closed/);
    await assert.rejects(secondWrite, /closed/);
    assert.equal(sendCalls, 1, "queued second write must not call stream.send after close()");
    releaseDrain?.();
  });

  it("unwraps auth lpStream so >4.5 MiB cumulative traffic and coalesced early lines succeed", async () => {
    const wasm = await loadBiscuit();
    const cpKey = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
    const cpPub = new Uint8Array(32);
    cpKey.getPublicKey().toBytes(cpPub);
    const provId = await Identity.generate();
    const callId = await Identity.generate();

    const provHost = await createLibp2p({
      privateKey: privateKeyFromProtobuf(provId.toLibp2pPrivateKey()),
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
    });
    const callHost = await createMeshHost(callId);
    try {
      const provBiscuit = makeSignedBiscuit(wasm, cpKey, provId.peerId, [`granted_publish_exact("acp", "devbox");`]);
      const callBiscuit = makeSignedBiscuit(wasm, cpKey, callId.peerId, [`granted_service_exact("acp", "devbox");`]);
      const encoder = new TextEncoder();
      const bigLine = "x".repeat(256 * 1024);
      const totalLines = 20; // > 5 MiB cumulative, exceeding default 4 MiB byteStream maxBufferSize

      await provHost.handle(ACP_PROTOCOL, async (stream) => {
        const auth = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
        await auth.read();
        const raw = auth.unwrap();
        // Coalesce varint-framed AuthResponse + first NDJSON line into a single send() call.
        const authPayload = toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: provBiscuit }));
        const varintLen: number[] = [];
        let n = authPayload.length;
        while (n >= 0x80) {
          varintLen.push((n & 0x7f) | 0x80);
          n >>>= 7;
        }
        varintLen.push(n);
        const earlyLine = encoder.encode('{"early":true}\n');
        const coalesced = new Uint8Array(varintLen.length + authPayload.length + earlyLine.length);
        coalesced.set(varintLen, 0);
        coalesced.set(authPayload, varintLen.length);
        coalesced.set(earlyLine, varintLen.length + authPayload.length);
        if (!raw.send(coalesced)) {
          await raw.onDrain();
        }
        const payload = encoder.encode(`${bigLine}\n`);
        for (let i = 0; i < totalLines; i++) {
          if (!raw.send(payload)) {
            await raw.onDrain();
          }
        }
        await raw.close();
      });

      const conn = await callHost.dial(provHost.getMultiaddrs()[0]!);
      const acp = await openACPStream(conn, encodeAuthFrame(callBiscuit, "acp://devbox"), [cpPub]);
      const received: string[] = [];
      for await (const line of acp.lines()) {
        received.push(line);
      }
      assert.equal(received.length, totalLines + 1);
      assert.equal(received[0], '{"early":true}');
      assert.equal(received[1]?.length, bigLine.length);
      assert.equal(received.at(-1)?.length, bigLine.length);
    } finally {
      await callHost.stop();
      await provHost.stop();
    }
  });
});
