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

// The /libp2p-http client in one process: a js-libp2p host whose streams
// are served by a plain Node HTTP server, as go-libp2p-http serves
// agentmesh-node's ingress, called with this SDK's clients, including the
// fetch a session hands to clients built on fetch. The real agentmesh-node
// as a provider is exercised by tests/integration.

import { yamux } from "@chainsafe/libp2p-yamux";
import { identify } from "@libp2p/identify";
import type { Connection, Libp2p, Stream } from "@libp2p/interface";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { createLibp2p } from "libp2p";
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import http from "node:http";
import { Duplex } from "node:stream";
import { after, before, test } from "node:test";
import { AGENT_CARD_PATH, HTTP_PROTOCOL, fetchOverStream, httpRequestOverStream, meshHTTPTarget, meshURL, meshInterfaceURL, rewriteAgentCard, splitMeshURL } from "./libp2p-http.ts";

let agent: Libp2p;
let caller: Libp2p;
let backend: http.Server;
const callerBiscuit = new TextEncoder().encode("caller biscuit");
const backendSeen: { method: string; url: string; host: string | undefined; peer: string | undefined; biscuit: string | undefined; body: string; encoding: string | undefined }[] = [];

function newHost(): Promise<Libp2p> {
  return createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()],
    connectionEncrypters: [tls()],
    streamMuxers: [yamux()],
    services: { identify: identify() },
  });
}

/** A libp2p stream as a Node Duplex, so Node's HTTP server runs over it. */
function streamToNodeDuplex(stream: Stream): Duplex {
  const duplex = new Duplex({
    read() {
      stream.resume();
    },
    write(chunk: Uint8Array, _encoding, callback) {
      if (stream.send(chunk)) {
        callback();
      } else {
        stream.addEventListener("drain", () => callback(), { once: true });
      }
    },
    final(callback) {
      stream.close().then(
        () => callback(),
        (err: Error) => callback(err),
      );
    },
    destroy(err, callback) {
      if (err !== null) {
        stream.abort(err);
      } else {
        void stream.close().catch(() => {});
      }
      callback(err);
    },
  });
  stream.addEventListener("message", (evt) => {
    if (!duplex.push(Buffer.from(evt.data.subarray()))) {
      stream.pause();
    }
  });
  const end = () => {
    if (!duplex.readableEnded) {
      duplex.push(null);
    }
  };
  stream.addEventListener("remoteCloseWrite", end);
  stream.addEventListener("close", end);
  return duplex;
}

const STOCK_CARD = {
  name: "echo-agent",
  version: "1.0.0",
  capabilities: { streaming: true, pushNotifications: false },
  supportedInterfaces: [
    { url: "http://127.0.0.1:7777/", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
    { url: "127.0.0.1:50051", protocolBinding: "GRPC", protocolVersion: "1.0" },
  ],
  signatures: [{ protected: "eyJhbGciOiJFUzI1NiJ9", signature: "c3RhbGU" }],
  skills: [],
  defaultInputModes: ["text/plain"],
  defaultOutputModes: ["text/plain"],
};

// Stands in for a provider's /libp2p-http: echoes the request, serves an
// agent card, a sized body and, on /stream, three SSE events as
// message/stream would.
function fakeProvider(req: http.IncomingMessage, res: http.ServerResponse): void {
  let body = "";
  req.on("data", (c: Buffer) => (body += c.toString()));
  req.on("end", () => {
    const header = (name: string) => req.headers[name] as string | undefined;
    backendSeen.push({ method: req.method ?? "", url: req.url ?? "", host: header("host"), peer: header("x-peer-id"), biscuit: header("x-mesh-biscuit"), body, encoding: header("accept-encoding") });
    const path = (req.url ?? "").replace(/^\/a2a\/agent/, "");
    if (path === `/${AGENT_CARD_PATH}` && req.headers["x-card"] === "missing") {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("no card");
      return;
    }
    if (path === `/${AGENT_CARD_PATH}` && req.headers["x-card"] === "stall") {
      res.writeHead(200, { "content-type": "application/json", "content-length": "100" });
      res.write('{"name":"stalled"');
      return;
    }
    if (path === `/${AGENT_CARD_PATH}`) {
      const grpcOnly = req.headers["x-card"] === "grpc-only";
      const supportedInterfaces = STOCK_CARD.supportedInterfaces.filter((i) => !grpcOnly || i.protocolBinding === "GRPC");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ...STOCK_CARD, supportedInterfaces }));
      return;
    }
    if (path === "/sized") {
      // Node's server sends the head alone for HEAD.
      res.writeHead(200, { "content-type": "text/plain", "content-length": "42" });
      res.end("x".repeat(42));
      return;
    }
    if (path === "/stream") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      let i = 0;
      const tick = () => {
        res.write(`data: ${JSON.stringify({ event: i })}\n\n`);
        if (++i < 3) {
          setTimeout(tick, 10);
        } else {
          res.end();
        }
      };
      tick();
      return;
    }
    res.writeHead(200, { "content-type": "application/json", "x-backend": "fake" });
    res.end(JSON.stringify({ path, echo: body }));
  });
}

before(async () => {
  backend = http.createServer(fakeProvider);
  agent = await newHost();
  await agent.handle(HTTP_PROTOCOL, (stream: Stream) => void backend.emit("connection", streamToNodeDuplex(stream)), { runOnLimitedConnection: true });
  caller = await newHost();
});

after(async () => {
  await caller.stop();
  await agent.stop();
  backend.close();
});

async function dial(): Promise<Connection> {
  return caller.dial(agent.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
}

test("a request carries the session's biscuit to the service path, never one the caller set", async () => {
  const conn = await dial();
  const res = await httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/card?x=1", { headers: { "x-mesh-biscuit": "spoof", "x-peer-id": "spoof" } });
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-backend"], "fake");
  assert.deepEqual(JSON.parse(res.text()), { path: "/card?x=1", echo: "" });
  assert.deepEqual(backendSeen.at(-1), {
    method: "GET",
    url: "/a2a/agent/card?x=1",
    host: agent.peerId.toString(),
    peer: undefined,
    biscuit: Buffer.from(callerBiscuit).toString("base64"),
    body: "",
    encoding: undefined,
  });

  const post = await httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0" }),
  });
  assert.equal(post.status, 200);
  assert.equal(JSON.parse(post.text()).echo, JSON.stringify({ jsonrpc: "2.0" }));

  // HEAD: the head a GET would get, the declared length kept, no body read.
  assert.equal((await httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/sized")).text(), "x".repeat(42));
  const head = await httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/sized", { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(head.headers["content-length"], "42");
  assert.equal(head.headers["content-type"], "text/plain");
  assert.equal(head.body.length, 0);
});

test("a fetch over the stream delivers an SSE body event by event", async () => {
  const conn = await dial();
  const url = meshURL(agent.peerId.toString(), "a2a://agent", "/stream");
  assert.equal(url, `http://mesh/mesh/${agent.peerId.toString()}/a2a/agent/stream`);
  const response = await fetchOverStream(conn, callerBiscuit, new Request(url));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-type"), "text/event-stream");
  const chunks: string[] = [];
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    chunks.push(new TextDecoder().decode(next.value));
  }
  // Three events, each flushed by the server before the next one was written.
  assert.ok(chunks.length >= 3, `want at least three chunks, got ${JSON.stringify(chunks)}`);
  assert.deepEqual(
    chunks
      .join("")
      .split("\n")
      .filter((l) => l.startsWith("data:")),
    ['data: {"event":0}', 'data: {"event":1}', 'data: {"event":2}'],
  );
});

test("the card of an agent behind a node comes back rewritten for the mesh, as agentmesh-node serves it", async () => {
  const conn = await dial();
  const base = meshURL(agent.peerId.toString(), "a2a://agent");
  const response = await fetchOverStream(conn, callerBiscuit, new Request(`${base}/${AGENT_CARD_PATH}`));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-type"), "application/json");
  const card = (await response.json()) as Record<string, unknown>;
  assert.deepEqual(card.supportedInterfaces, [{ url: base, protocolBinding: "JSONRPC", protocolVersion: "1.0" }]);
  assert.deepEqual(card.capabilities, { streaming: true, pushNotifications: false });
  assert.equal("signatures" in card, false);
  assert.equal(card.name, "echo-agent");
  assert.deepEqual(card.skills, []);
  assert.equal(backendSeen[backendSeen.length - 1]?.url, `/a2a/agent/${AGENT_CARD_PATH}`);

  // The bare service root serves the card too, the way a2a-go resolves a pathful base URL.
  assert.deepEqual(await (await fetchOverStream(conn, callerBiscuit, new Request(base))).json(), card);
  assert.equal(backendSeen[backendSeen.length - 1]?.url, `/a2a/agent/${AGENT_CARD_PATH}`);
  await fetchOverStream(conn, callerBiscuit, new Request(`${base}/${AGENT_CARD_PATH}`, { headers: { "accept-encoding": "x-test-only" } }));
  assert.notEqual(backendSeen[backendSeen.length - 1]?.encoding, "x-test-only", "the client's accept-encoding reached the agent");

  const missing = await fetchOverStream(conn, callerBiscuit, new Request(`${base}/${AGENT_CARD_PATH}`, { headers: { "x-card": "missing" } }));
  assert.equal(missing.status, 404);
  assert.equal(await missing.text(), "no card");

  const raw = await httpRequestOverStream(conn, callerBiscuit, "a2a://agent", `/${AGENT_CARD_PATH}`);
  assert.deepEqual(JSON.parse(raw.text()), card);

  const refused = await fetchOverStream(conn, callerBiscuit, new Request(`${base}/${AGENT_CARD_PATH}`, { headers: { "x-card": "grpc-only" } }));
  assert.equal(refused.status, 502);
  assert.match(await refused.text(), /no supported interface the mesh can carry/);

  const other = await fetchOverStream(conn, callerBiscuit, new Request(`${base}/card`));
  assert.deepEqual(await other.json(), { path: "/card", echo: "" });
});

test("a stalled agent card body is cut off by the caller's signal", async () => {
  const conn = await dial();
  const base = meshURL(agent.peerId.toString(), "a2a://agent");
  for (const source of ["options", "request"] as const) {
    const started = Date.now();
    const signal = AbortSignal.timeout(250);
    const req = new Request(`${base}/${AGENT_CARD_PATH}`, {
      headers: { "x-card": "stall" },
      ...(source === "request" ? { signal } : {}),
    });
    await assert.rejects(
      fetchOverStream(conn, callerBiscuit, req, source === "options" ? { signal } : {}),
      (err: unknown) => err instanceof Error && err.name === "TimeoutError",
    );
    const took = Date.now() - started;
    assert.ok(took < 3_000, `${source} signal took ${took}ms to abort stalled agent card read`);
  }
});

test("mesh fetch removes abort listeners from long-lived signals when done or on failure", async () => {
  const conn = await dial();
  const base = meshURL(agent.peerId.toString(), "a2a://agent");
  const ctl = new AbortController();

  // Normal response with body (GET /card) and without body (HEAD /sized).
  const getReq = new Request(`${base}/card`);
  const res = await fetchOverStream(conn, callerBiscuit, getReq, { signal: ctl.signal });
  assert.equal(res.status, 200);
  await res.text();
  assert.equal(getEventListeners(ctl.signal, "abort").length, 0, "options.signal abort listener leaked after body completed");
  assert.equal(getEventListeners(getReq.signal, "abort").length, 0, "request.signal abort listener leaked after body completed");

  const headReq = new Request(`${base}/sized`, { method: "HEAD" });
  const head = await fetchOverStream(conn, callerBiscuit, headReq, { signal: ctl.signal });
  assert.equal(head.status, 200);
  assert.equal(getEventListeners(ctl.signal, "abort").length, 0, "options.signal abort listener leaked after bodiless response");
  assert.equal(getEventListeners(headReq.signal, "abort").length, 0, "request.signal abort listener leaked after bodiless response");

  // Error path when opening the stream fails.
  const failingConn = {
    remotePeer: agent.peerId,
    async newStream() {
      throw new Error("stream open failed");
    },
  } as unknown as Connection;
  const failReq = new Request(`${base}/card`);
  await assert.rejects(
    fetchOverStream(failingConn, callerBiscuit, failReq, { signal: ctl.signal }),
    /stream open failed/,
  );
  assert.equal(getEventListeners(ctl.signal, "abort").length, 0, "options.signal abort listener leaked after newStream failure");
  assert.equal(getEventListeners(failReq.signal, "abort").length, 0, "request.signal abort listener leaked after newStream failure");
});

test("rewriteAgentCard keeps only what the mesh carries", () => {
  assert.throws(() => rewriteAgentCard([], "http://mesh/x"), /not a JSON object/);
  assert.throws(() => rewriteAgentCard({ supportedInterfaces: [] }, "http://mesh/x"), /no supported interface/);
  assert.deepEqual(rewriteAgentCard({ supportedInterfaces: [{ url: "http://localhost:7777/", protocolBinding: "http+json" }] }, "http://mesh/x"), {
    supportedInterfaces: [{ url: "http://mesh/x", protocolBinding: "http+json" }],
  });
});

// Issue #675: agentmesh-node redacts the extended card, but this transport would relay it
// with the agent's own interface URLs, so the rewritten card declares none.
test("rewriteAgentCard declares no extended card", () => {
  const iface = { url: "http://localhost:7777/", protocolBinding: "JSONRPC" };
  assert.deepEqual(rewriteAgentCard({ capabilities: { streaming: true, extendedAgentCard: true }, supportedInterfaces: [iface] }, "http://mesh/x").capabilities, {
    streaming: true,
  });
  assert.deepEqual(rewriteAgentCard({ capabilities: { extendedAgentCard: false }, supportedInterfaces: [iface] }, "http://mesh/x").capabilities, {});
  assert.deepEqual(rewriteAgentCard({ capabilities: { streaming: false }, supportedInterfaces: [iface] }, "http://mesh/x").capabilities, { streaming: false });
});

// As agentmesh-node's TestA2AServiceCardKeepsInterfacePaths: the provider's node names
// each interface relative to its target URL, and the caller's card resolves it under
// the mesh URL, so an agent whose JSON-RPC endpoint is "/invoke" stays reachable there.
test("rewriteAgentCard keeps the interface path the provider names", () => {
  const base = "http://mesh/mesh/12D3KooWpeer/a2a/agent";
  const card = rewriteAgentCard(
    {
      supportedInterfaces: [
        { url: "invoke", protocolBinding: "JSONRPC" },
        { url: "a2a/rest", protocolBinding: "HTTP+JSON" },
        { url: "", protocolBinding: "JSONRPC" },
        { url: "v1/rpc?tenant=a", protocolBinding: "JSONRPC" },
        { url: "http://localhost:7777/invoke", protocolBinding: "JSONRPC" },
        { protocolBinding: "JSONRPC" },
        { url: "localhost:50051", protocolBinding: "GRPC" },
      ],
    },
    base,
  );
  assert.deepEqual(
    (card.supportedInterfaces as { url: string }[]).map((iface) => iface.url),
    [`${base}/invoke`, `${base}/a2a/rest`, base, `${base}/v1/rpc?tenant=a`, base, base],
  );
});

// As agentmesh-node's TestMeshInterfaceURLStaysInService: a provider cannot use the
// relative reference to point a caller at another path on the caller's own node.
test("meshInterfaceURL stays in the service", () => {
  const base = "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent";
  for (const [ref, want] of [
    ["", base],
    ["invoke", `${base}/invoke`],
    ["a2a/rest/", `${base}/a2a/rest/`],
    ["?tenant=a", `${base}?tenant=a`],
    ["../../../../debug/connect-peer", base],
    ["a/../../x", base],
    ["%2e%2e/%2e%2e/debug", base],
    ["./invoke", base],
    ["/debug/connect-peer", base],
    ["//evil.example/x", base],
    ["http://localhost:7777/invoke", base],
    ["mailto:x@example.com", base],
    ["%zz", base],
    // Go's url.Parse and URL.EscapedPath, byte for byte.
    ["invoke#frag", `${base}/invoke`],
    ["invoke#%zz", base],
    ["in\tvoke", base],
    ["1a:b", base],
    ["v1/a:b", `${base}/v1/a:b`],
    ["a%2Fb", `${base}/a%2Fb`],
    ["a%41", `${base}/a%41`],
    ["%2f/debug", base],
    ["%2A", `${base}/*`],
    ["it's(1)*", `${base}/it's(1)*`],
    ["a b", `${base}/a%20b`],
    ["a b%41", `${base}/a%20bA`],
    ["\u00e9t\u00e9", `${base}/%C3%A9t%C3%A9`],
    ["x?", `${base}/x`],
    ["x?a?b", `${base}/x?a?b`],
  ]) {
    assert.equal(meshInterfaceURL(base, ref!), want, `meshInterfaceURL(${JSON.stringify(ref)})`);
  }
});

test("mesh URLs name a peer and a service", () => {
  const peer = "12D3KooWJ2Yhy3CKwVPDw7AnkxN5HbZbb65xDoRif54hdXXUzh1U";
  assert.deepEqual(splitMeshURL(new URL(`http://mesh/mesh/${peer}/a2a/agent`)), { peerId: peer, target: "/a2a/agent" });
  assert.deepEqual(splitMeshURL(new URL(`http://anything:1/mesh/${peer}/inference/llm/v1/models?x=1`)), { peerId: peer, target: "/inference/llm/v1/models?x=1" });
  for (const bad of ["http://mesh/a2a/agent", `http://mesh/mesh/${peer}`, `http://mesh/mesh/${peer}/a2a`, "http://mesh/mesh//a2a/agent"]) {
    assert.throws(() => splitMeshURL(new URL(bad)), TypeError);
  }
  assert.equal(meshHTTPTarget("a2a://agent"), "/a2a/agent");
  assert.equal(meshHTTPTarget("a2a://agent", "card"), "/a2a/agent/card");
  assert.equal(meshHTTPTarget("egress://api.github.com", "/repos/acme/x"), "/egress/api.github.com/repos/acme/x");
  assert.throws(() => meshHTTPTarget("ftp://agent", "/"));
});

test("aborting an until-close HTTP response mid-body rejects instead of returning a truncated 200 body", async () => {
  const rawHost = await newHost();
  try {
    await rawHost.handle(
      HTTP_PROTOCOL,
      (stream: Stream) => {
        // Send HTTP/1.1 200 with no Content-Length and no Transfer-Encoding (until-close)
        // followed by a partial body, then leave the stream open.
        stream.addEventListener(
          "message",
          () => {
            stream.send(new TextEncoder().encode("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial"));
          },
          { once: true },
        );
      },
      { runOnLimitedConnection: true },
    );
    const conn = await caller.dial(rawHost.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
    const base = meshURL(rawHost.peerId.toString(), "a2a://agent");

    // fetchOverStream + response.text() must reject with the caller's abort reason.
    const ctl = new AbortController();
    const res = await fetchOverStream(conn, callerBiscuit, new Request(`${base}/slow`), { signal: ctl.signal });
    assert.equal(res.status, 200);
    const reason = new Error("aborted mid-body");
    setTimeout(() => ctl.abort(reason), 50);
    await assert.rejects(res.text(), (err: unknown) => err === reason);

    // httpRequestOverStream must also reject on timeout rather than returning truncated "partial".
    await assert.rejects(
      httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/slow", { signal: AbortSignal.timeout(100) }),
      (err: unknown) => err instanceof Error && err.name === "TimeoutError",
    );
  } finally {
    await rawHost.stop();
  }
});

test("httpRequestOverStream cancels oversized streaming responses past 8 MiB immediately", async () => {
  const bigHost = await newHost();
  try {
    let chunksSent = 0;
    let streamClosed = false;
    await bigHost.handle(
      HTTP_PROTOCOL,
      (stream: Stream) => {
        stream.addEventListener("close", () => {
          streamClosed = true;
        });
        void (async () => {
          await new Promise<void>((resolve) => {
            stream.addEventListener("message", () => resolve(), { once: true });
          });
          const head = new TextEncoder().encode(`HTTP/1.1 200 OK\r\nContent-Length: ${64 * 1024 * 1024}\r\n\r\n`);
          stream.send(head);
          const block = new Uint8Array(1024 * 1024);
          try {
            for (let i = 0; i < 64 && !streamClosed && stream.status === "open"; i++) {
              chunksSent++;
              if (!stream.send(block)) {
                await stream.onDrain({ signal: AbortSignal.timeout(2_000) });
              }
              await new Promise((r) => setTimeout(r, 5));
            }
          } catch {
            // Expected once client aborts the stream on overflow.
          }
        })();
      },
      { runOnLimitedConnection: true },
    );
    const conn = await caller.dial(bigHost.getMultiaddrs()[0] as Parameters<typeof caller.dial>[0]);
    await assert.rejects(
      httpRequestOverStream(conn, callerBiscuit, "a2a://agent", "/huge", { signal: AbortSignal.timeout(10_000) }),
      /response body too large/,
    );
    assert.ok(chunksSent < 64, `expected stream to abort on 8 MiB cap before all 64 MiB sent, sent ${chunksSent} chunks`);
  } finally {
    await bigHost.stop();
  }
});
