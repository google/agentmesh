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
import { after, before, describe, it } from "node:test";
import { create, fromBinary, toBinary, toJson } from "@bufbuild/protobuf";
import { yamux } from "@chainsafe/libp2p-yamux";
import { identify } from "@libp2p/identify";
import type { Libp2p } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { lpStream } from "@libp2p/utils";
import { createLibp2p } from "libp2p";
import {
  ACPClient,
  ACPHTTPTransport,
  HEADER_ACP_PAIR_CODE,
  createACPUITransport,
  isUnsupportedProtocolError,
  normalizeACPServiceTarget,
  openACPStream,
} from "./acp.ts";
import { ACP_PROTOCOL, AuthRejectedError, MAX_AUTH_FRAME_BYTES } from "./auth.ts";
import { BiscuitVerificationError, loadBiscuit } from "./biscuit.ts";
import { ROLE_NODE } from "./controlplane.ts";
import { encodeAuthFrame } from "./credential.ts";
import { isServiceType, parseServiceTarget } from "./discovery.ts";
import {
  ACPAttachAckSchema,
  ACPCreateSessionResponseSchema,
  ACPErrorSchema,
  ACPEventKind,
  ACPEventSchema,
  ACPPendingPermissionSchema,
  ACPPermissionResolvedSchema,
  ACPPongSchema,
  ACPRPCResponseSchema,
  ACPServiceInfoResponseSchema,
  ACPSessionStatus,
  ACPSessionSummarySchema,
  ACPStreamClientFrameSchema,
  type ACPStreamServerFrame,
  ACPStreamServerFrameSchema,
  AuthResponseSchema,
  GatewayMode,
  GatewayStatsResponseSchema,
  GatewayUsageBucketSchema,
} from "./gen/agentmesh_pb.ts";
import { meshHTTPTarget } from "./libp2p-http.ts";
import { LabelsNotSatisfiedError } from "./mcp.ts";

const PEER = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

type Wasm = Awaited<ReturnType<typeof loadBiscuit>>;

describe("ACP service types & protocol fallback guard", () => {
  it("recognizes acp as a first-class service type", () => {
    assert.equal(isServiceType("acp"), true);
    assert.deepEqual(parseServiceTarget("acp://devbox"), { type: "acp", name: "devbox" });
    assert.equal(meshHTTPTarget("acp://devbox", "/acp/v1/info"), "/acp/devbox/acp/v1/info");
    assert.equal(normalizeACPServiceTarget("devbox"), "acp://devbox");
    assert.equal(normalizeACPServiceTarget("acp://devbox"), "acp://devbox");
    assert.throws(() => normalizeACPServiceTarget("mcp://devbox"));
  });

  it("classifies only unsupported-protocol errors as safe for HTTP fallback", () => {
    const protoErr = Object.assign(new Error("protocol selection failed"), { name: "UnsupportedProtocolError" });
    assert.equal(isUnsupportedProtocolError(protoErr), true);
    assert.equal(isUnsupportedProtocolError(new Error("protocols not supported: [/mesh/acp/1.0.0]")), true);

    assert.equal(isUnsupportedProtocolError(new AuthRejectedError(PEER, "denied")), false);
    assert.equal(isUnsupportedProtocolError(new LabelsNotSatisfiedError(PEER, ["env=prod"], "missing label")), false);
    assert.equal(isUnsupportedProtocolError(new BiscuitVerificationError("bad sig")), false);
    assert.equal(isUnsupportedProtocolError(Object.assign(new Error("aborted"), { name: "AbortError" })), false);
  });
});

describe("ACP /mesh/acp/1.0.0 bidirectional protobuf stream transport", () => {
  let wasm: Wasm;
  let cpKeyPair: InstanceType<Wasm["KeyPair"]>;
  let cpKey: Uint8Array;
  let providerHost: Libp2p;
  let callerHost: Libp2p;
  let providerBiscuit: Uint8Array;
  let callerBiscuit: Uint8Array;
  const seenPairCodes: string[] = [];

  function mint(peerId: string, role: string, labels: Record<string, string> = {}, publish: string[] = ["acp://devbox"]): Uint8Array {
    const b = wasm.Biscuit.builder();
    b.addFact(wasm.Fact.fromString(`node(${JSON.stringify(peerId)})`));
    b.addFact(wasm.Fact.fromString("expiration(2035-01-01T00:00:00Z)"));
    b.addFact(wasm.Fact.fromString(`role(${JSON.stringify(role)})`));
    for (const [k, v] of Object.entries(labels)) {
      b.addFact(wasm.Fact.fromString(`label(${JSON.stringify(k)}, ${JSON.stringify(v)})`));
    }
    for (const svc of publish) {
      const m = /^([a-z0-9]+):\/\/(.+)$/.exec(svc);
      if (m) {
        b.addFact(wasm.Fact.fromString(`granted_publish_exact(${JSON.stringify(m[1])}, ${JSON.stringify(m[2])})`));
      }
    }
    return b.build(cpKeyPair.getPrivateKey()).toBytes();
  }

  async function newHost(): Promise<Libp2p> {
    return createLibp2p({
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()],
      connectionEncrypters: [tls()],
      streamMuxers: [yamux()],
      services: { identify: identify() },
    });
  }

  before(async () => {
    wasm = await loadBiscuit();
    cpKeyPair = new wasm.KeyPair(wasm.SignatureAlgorithm.Ed25519);
    cpKey = new Uint8Array(Buffer.from(cpKeyPair.getPublicKey().toString().replace(/^ed25519\//, ""), "hex"));
    providerHost = await newHost();
    callerHost = await newHost();
    providerBiscuit = mint(providerHost.peerId.toString(), ROLE_NODE, { env: "dev" }, ["acp://devbox"]);
    callerBiscuit = mint(callerHost.peerId.toString(), ROLE_NODE, {}, []);

    const enc = new TextEncoder();
    await providerHost.handle(ACP_PROTOCOL, async (stream) => {
      const authLP = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
      try {
        await authLP.read();
        const ack = create(AuthResponseSchema, { success: true, biscuit: providerBiscuit });
        await authLP.write(toBinary(AuthResponseSchema, ack));

        const lp = lpStream(stream, { maxDataLength: 8 * 1024 * 1024 });
        for (;;) {
          const raw = await lp.read();
          const frame = fromBinary(ACPStreamClientFrameSchema, raw.subarray());
          if (frame.pairCode) seenPairCodes.push(frame.pairCode);
          const reply = async (payload: ACPStreamServerFrame["payload"]) => {
            const out = create(ACPStreamServerFrameSchema, { requestId: frame.requestId, payload });
            await lp.write(toBinary(ACPStreamServerFrameSchema, out));
          };

          switch (frame.payload.case) {
            case "ping":
              await reply({ case: "pong", value: create(ACPPongSchema, {}) });
              break;
            case "getInfo":
              await reply({
                case: "info",
                value: create(ACPServiceInfoResponseSchema, {
                  serviceName: "devbox",
                  peerId: providerHost.peerId.toString(),
                  workspaces: ["/home/dev/src/repo"],
                }),
              });
              break;
            case "getUsage":
              await reply({
                case: "usage",
                value: create(GatewayStatsResponseSchema, {
                  totals: create(GatewayUsageBucketSchema, { requests: 4n, inputTokens: 1000n, outputTokens: 250n }),
                }),
              });
              break;
            case "createSession":
              await reply({
                case: "sessionCreated",
                value: create(ACPCreateSessionResponseSchema, {
                  session: create(ACPSessionSummarySchema, {
                    sessionId: "acp_s1",
                    agentId: frame.payload.value.agentId || "claude",
                    cwd: frame.payload.value.cwd || "/home/dev/src/repo",
                    status: ACPSessionStatus.ACP_SESSION_STATUS_IDLE,
                  }),
                }),
              });
              break;
            case "attach": {
              const after = frame.payload.value.afterSeq;
              if (after === 0n) {
                // Page 1 of 2 (hasMore=true) to verify client-side pagination!
                const ev1 = create(ACPEventSchema, {
                  seq: 1n,
                  sessionId: "acp_s1",
                  kind: ACPEventKind.ACP_EVENT_KIND_SESSION_UPDATE,
                  jsonrpcPayload: enc.encode(JSON.stringify({ jsonrpc: "2.0", method: "session/update", params: { sessionId: "child_1", update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "page1 " } } } })),
                });
                await lp.write(toBinary(ACPStreamServerFrameSchema, create(ACPStreamServerFrameSchema, { payload: { case: "event", value: ev1 } })));
                await reply({
                  case: "attached",
                  value: create(ACPAttachAckSchema, {
                    session: create(ACPSessionSummarySchema, { sessionId: "acp_s1", lastSeq: 2n }),
                    replayedThroughSeq: 1n,
                    hasMore: true,
                  }),
                });
              } else {
                const ev2 = create(ACPEventSchema, {
                  seq: 2n,
                  sessionId: "acp_s1",
                  kind: ACPEventKind.ACP_EVENT_KIND_SESSION_UPDATE,
                  jsonrpcPayload: enc.encode(JSON.stringify({ jsonrpc: "2.0", method: "session/update", params: { sessionId: "child_1", update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "page2" } } } })),
                });
                await lp.write(toBinary(ACPStreamServerFrameSchema, create(ACPStreamServerFrameSchema, { payload: { case: "event", value: ev2 } })));
                await reply({
                  case: "attached",
                  value: create(ACPAttachAckSchema, {
                    session: create(ACPSessionSummarySchema, { sessionId: "acp_s1", lastSeq: 2n }),
                    replayedThroughSeq: 2n,
                    hasMore: false,
                  }),
                });
              }
              break;
            }
            case "rpc":
              await reply({
                case: "rpcResponse",
                value: create(ACPRPCResponseSchema, {
                  sessionId: frame.payload.value.sessionId,
                  jsonrpcPayload: enc.encode(JSON.stringify({ jsonrpc: "2.0", id: "prompt_1", result: { stopReason: "end_turn" } })),
                }),
              });
              break;
            case "resolvePermission":
              await reply({
                case: "permissionResolved",
                value: create(ACPPermissionResolvedSchema, {
                  sessionId: frame.payload.value.sessionId,
                  permissionId: frame.payload.value.permissionId,
                  optionId: frame.payload.value.optionId,
                  cancelled: frame.payload.value.cancelled,
                }),
              });
              break;
            case "cancelTurn":
            case "closeSession":
              await reply({
                case: "sessionUpdated",
                value: create(ACPSessionSummarySchema, { sessionId: frame.payload.value.sessionId }),
              });
              break;
            case "setRoute":
              if (frame.payload.value.mode === GatewayMode.PUBLIC) {
                await reply({
                  case: "error",
                  value: create(ACPErrorSchema, { code: "route_denied", message: "locked to mesh" }),
                });
              } else {
                await reply({
                  case: "sessionUpdated",
                  value: create(ACPSessionSummarySchema, {
                    sessionId: frame.payload.value.sessionId,
                    gatewayMode: frame.payload.value.mode,
                    activeProvider: frame.payload.value.activeProvider,
                    activeModel: frame.payload.value.activeModel,
                  }),
                });
              }
              break;
          }
        }
      } catch {
        // Stream closed cleanly by client.
      }
    });
  });

  after(async () => {
    await callerHost?.stop();
    await providerHost?.stop();
  });

  it("refuses provider missing requiredLabels with LabelsNotSatisfiedError", async () => {
    const conn = await callerHost.dial(providerHost.getMultiaddrs()[0]!);
    await assert.rejects(
      () =>
        openACPStream(conn, encodeAuthFrame(callerBiscuit, "acp://devbox"), [cpKey], {
          requiredLabels: { env: "prod" },
        }),
      (err: unknown) => err instanceof LabelsNotSatisfiedError,
    );
  });

  it("executes full RPC lifecycle, multi-page replay, usage, route error, and clean close over /mesh/acp/1.0.0", async () => {
    seenPairCodes.length = 0;
    const conn = await callerHost.dial(providerHost.getMultiaddrs()[0]!);
    const transport = await openACPStream(conn, encodeAuthFrame(callerBiscuit, "acp://devbox"), [cpKey], {
      pairCode: "ONE_TIME_CODE",
      requiredLabels: { env: "dev" },
    });
    const client = new ACPClient(transport, providerHost.peerId.toString(), "acp://devbox");

    await transport.ping();
    const info = await client.getInfo();
    assert.equal(info.serviceName, "devbox");
    assert.deepEqual(info.workspaces, ["/home/dev/src/repo"]);
    // Pair code must only be attached once (on the first accepted call).
    assert.deepEqual(seenPairCodes, ["ONE_TIME_CODE"]);

    const usage = await client.getUsage("24h");
    assert.equal(usage.totals?.requests, 4n);

    const created = await client.createSession({ agentId: "claude", cwd: "/home/dev/src/repo" });
    assert.equal(created.session?.sessionId, "acp_s1");

    const replayedSeqs: bigint[] = [];
    const handle = await client.attachSession("acp_s1", 0n, (ev) => {
      replayedSeqs.push(ev.seq);
    });
    assert.equal(handle.replayedThroughSeq, 2n);
    assert.deepEqual(replayedSeqs, [1n, 2n]);

    const promptRes = (await client.sendPrompt("acp_s1", "hello")) as { result?: { stopReason?: string } };
    assert.equal(promptRes?.result?.stopReason, "end_turn");

    const resolved = await client.resolvePermission("acp_s1", "perm_1", "allow_once");
    assert.equal(resolved.optionId, "allow_once");

    await client.cancelTurn("acp_s1");
    const routeOk = await client.setRoute({ sessionId: "acp_s1", mode: GatewayMode.MESH, activeProvider: "gemini" });
    assert.equal(routeOk.activeProvider, "gemini");
    await assert.rejects(
      () => client.setRoute({ sessionId: "acp_s1", mode: GatewayMode.PUBLIC }),
      /route_denied: locked to mesh/,
    );

    await client.closeSession("acp_s1");
    handle.unsubscribe();
    await client.close();
    assert.equal(client.closed, true);
    await assert.rejects(() => client.getInfo(), /closed/);
  });
});

describe("ACP HTTP+SSE transport & createACPUITransport", () => {
  it("replays SSE events, rewrites sessionId, suppresses historical resolved permissions, handles $/ping, and forwards approval deterministically", async () => {
    const encoder = new TextEncoder();
    const resolvedCalls: Array<{ url: string; body: Record<string, unknown>; pairCode: string | null }> = [];
    let resolvePermCalled!: () => void;
    const permCalledPromise = new Promise<void>((r) => {
      resolvePermCalled = r;
    });

    const openPerm = create(ACPPendingPermissionSchema, {
      permissionId: "perm_9",
      sessionId: "acp_1",
      title: "Run tests",
      optionsJson: JSON.stringify([{ optionId: "allow_once", kind: "allow_once", name: "Allow once" }]),
    });

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);

      if (url.endsWith("/acp/v1/info")) {
        const info = create(ACPServiceInfoResponseSchema, {
          serviceName: "devbox",
          peerId: PEER,
          sessions: [
            create(ACPSessionSummarySchema, {
              sessionId: "acp_1",
              agentId: "claude",
              cwd: "/home/dev/repo",
              status: ACPSessionStatus.ACP_SESSION_STATUS_WAITING_PERMISSION,
              lastSeq: 3n,
              pendingPermissions: [openPerm],
            }),
          ],
        });
        return new Response(JSON.stringify(toJson(ACPServiceInfoResponseSchema, info, { useProtoFieldName: true })), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (url.includes("/acp/v1/usage")) {
        const stats = create(GatewayStatsResponseSchema, {
          totals: create(GatewayUsageBucketSchema, { requests: 2n, inputTokens: 500n }),
        });
        return new Response(JSON.stringify(toJson(GatewayStatsResponseSchema, stats, { useProtoFieldName: true })), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (url.includes("/acp/v1/sessions/acp_1/events")) {
        const ev1 = create(ACPEventSchema, {
          seq: 1n,
          sessionId: "acp_1",
          kind: ACPEventKind.ACP_EVENT_KIND_SESSION_UPDATE,
          jsonrpcPayload: encoder.encode(
            JSON.stringify({ jsonrpc: "2.0", method: "session/update", params: { sessionId: "child_internal_sess" } }),
          ),
        });
        // Historical already-resolved permission (NOT in pendingPermissions) MUST be suppressed!
        const evOldPerm = create(ACPEventSchema, {
          seq: 2n,
          sessionId: "acp_1",
          kind: ACPEventKind.ACP_EVENT_KIND_PERMISSION_REQUESTED,
          permission: create(ACPPendingPermissionSchema, {
            permissionId: "perm_old",
            sessionId: "acp_1",
            title: "Already resolved",
          }),
        });
        const evOpenPerm = create(ACPEventSchema, {
          seq: 3n,
          sessionId: "acp_1",
          kind: ACPEventKind.ACP_EVENT_KIND_PERMISSION_REQUESTED,
          permission: openPerm,
        });
        const sse =
          `id: 1\nevent: acp_event\ndata: ${JSON.stringify(toJson(ACPEventSchema, ev1, { useProtoFieldName: true }))}\n\n` +
          `id: 2\nevent: acp_event\ndata: ${JSON.stringify(toJson(ACPEventSchema, evOldPerm, { useProtoFieldName: true }))}\n\n` +
          `id: 3\nevent: acp_event\ndata: ${JSON.stringify(toJson(ACPEventSchema, evOpenPerm, { useProtoFieldName: true }))}\n\n`;
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode(sse));
            controller.close();
          },
        });
        return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
      }

      if (url.endsWith("/acp/v1/sessions/acp_1/permissions/perm_9")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        resolvedCalls.push({ url, body, pairCode: headers.get(HEADER_ACP_PAIR_CODE) });
        resolvePermCalled();
        const resp = create(ACPPermissionResolvedSchema, {
          sessionId: "acp_1",
          permissionId: "perm_9",
          optionId: "allow_once",
        });
        return new Response(JSON.stringify(toJson(ACPPermissionResolvedSchema, resp, { useProtoFieldName: true })), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (url.endsWith("/acp/v1/sessions/acp_1/rpc")) {
        const resp = create(ACPRPCResponseSchema, {
          sessionId: "acp_1",
          jsonrpcPayload: encoder.encode(JSON.stringify({ jsonrpc: "2.0", id: 7, result: { stopReason: "end_turn" } })),
        });
        return new Response(JSON.stringify(toJson(ACPRPCResponseSchema, resp, { useProtoFieldName: true })), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      return new Response("not found", { status: 404 });
    };

    const transport = new ACPHTTPTransport(mockFetch, PEER, "acp://devbox", "PAIR123");
    const client = new ACPClient(transport, PEER, "acp://devbox");
    const usage = await client.getUsage("1h");
    assert.equal(usage.totals?.requests, 2n);

    const ui = createACPUITransport(client, "acp_1", { afterSeq: 0n });
    const messages: Array<Record<string, unknown>> = [];
    let sawOpen = false;
    let sawBeforeOpen = false;

    ui.addEventListener("open", () => {
      sawOpen = true;
      // Verify $/ping heartbeat is answered locally.
      ui.send({ jsonrpc: "2.0", id: "hb-1", method: "$/ping" });
    });

    ui.onmessage = (ev) => {
      if (!sawOpen) sawBeforeOpen = true;
      const parsed = JSON.parse(ev.data) as Record<string, unknown>;
      messages.push(parsed);
      if (parsed.method === "session/request_permission") {
        ui.send({
          jsonrpc: "2.0",
          id: parsed.id,
          result: { outcome: { outcome: "selected", optionId: "allow_once" } },
        });
      }
    };

    await permCalledPromise;
    assert.equal(sawOpen, true);
    assert.equal(sawBeforeOpen, false, "onmessage must not fire before onopen");
    const updateMsg = messages.find((m) => m.method === "session/update") as { params?: { sessionId?: string } } | undefined;
    assert.equal(updateMsg?.params?.sessionId, "acp_1", "session/update sessionId must be rewritten from child ID");
    const permMsgs = messages.filter((m) => m.method === "session/request_permission");
    assert.equal(permMsgs.length, 1, "historical resolved permission perm_old must be suppressed");
    assert.equal(permMsgs[0]?.id, "agentmesh_perm:perm_9");
    assert.ok(messages.some((m) => m.id === "hb-1"), "$/ping should be answered locally");
    assert.equal(resolvedCalls.length, 1);
    assert.equal(resolvedCalls[0]?.pairCode, "PAIR123");
    assert.equal(resolvedCalls[0]?.body.option_id, "allow_once");

    ui.close();
    await client.close();
    assert.equal(client.closed, true);
  });
});
