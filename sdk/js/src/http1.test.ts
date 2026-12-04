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

// The HTTP/1.1 codec on its own: what the client and go-libp2p-http agree
// on, fed byte by byte so every split point is exercised.

import assert from "node:assert/strict";
import { test } from "node:test";
import { ByteReader, HTTPParseError, MAX_HEAD_BYTES, bodyChunks, bodyStream, encodeRequestHead, readResponseHead, responseBodyFraming, type BodyFraming, type ByteSource } from "./http1.ts";

const enc = new TextEncoder();
const dec = new TextDecoder();

/** A source that hands out the text in pieces of the given size. */
function source(text: string | Uint8Array, pieceSize = 1): ByteSource {
  const bytes = typeof text === "string" ? enc.encode(text) : text;
  let offset = 0;
  return {
    async read() {
      if (offset >= bytes.length) {
        return null;
      }
      const next = bytes.subarray(offset, offset + pieceSize);
      offset += pieceSize;
      return next;
    },
  };
}

/** The whole body as text. */
async function drain(reader: ByteReader, framing: BodyFraming): Promise<string> {
  let out = "";
  for await (const part of bodyChunks(reader, framing)) {
    out += dec.decode(part, { stream: true });
  }
  return out;
}

test("malformed response heads and framings are refused", async () => {
  for (const bad of ["HTTP/1.1 200 OK\r\nbad header\r\n\r\n", "HTTP/1.1 200 OK\r\n bad: fold\r\n\r\n", "HTTP/1.1 200 OK\r\nHost: x"]) {
    await assert.rejects(readResponseHead(new ByteReader(source(bad, 64))), HTTPParseError, bad);
  }
  const huge = "HTTP/1.1 200 OK\r\n" + "X-Pad: " + "a".repeat(MAX_HEAD_BYTES) + "\r\n\r\n";
  await assert.rejects(readResponseHead(new ByteReader(source(huge, 4096))), HTTPParseError);
  await assert.rejects(readResponseHead(new ByteReader(source("HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n"))).then((h) => responseBodyFraming("GET", h)), HTTPParseError);
  await assert.rejects(readResponseHead(new ByteReader(source("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"))).then((h) => responseBodyFraming("GET", h)), HTTPParseError);
});

test("a chunked body is reassembled, extensions and trailers skipped, and streamed piece by piece", async () => {
  const wire = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" + "5;ext=1\r\nhello\r\n" + "6\r\n world\r\n" + "0\r\nX-Trailer: t\r\n\r\n";
  for (const size of [1, 2, 5, 64]) {
    const reader = new ByteReader(source(wire, size));
    const head = await readResponseHead(reader);
    assert.equal(head.status, 200);
    assert.equal(head.statusText, "OK");
    const framing = responseBodyFraming("GET", head);
    assert.deepEqual(framing, { kind: "chunked" });
    assert.equal(await drain(reader, framing), "hello world");
  }
  let finished = false;
  const reader = new ByteReader(source(wire, 1000));
  const head = await readResponseHead(reader);
  const pieces: string[] = [];
  const stream = bodyStream(reader, responseBodyFraming("GET", head), () => (finished = true));
  for await (const piece of stream) {
    pieces.push(dec.decode(piece));
  }
  assert.deepEqual(pieces, ["hello", " world"]);
  assert.ok(finished);
  // Cancelling the stream reports the reason once and closes the generator,
  // so nothing is read after the caller has gone.
  const slow = new ByteReader(source("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", 3));
  await readResponseHead(slow);
  const reasons: (Error | undefined)[] = [];
  const cancelled = bodyStream(slow, { kind: "chunked" }, (err) => reasons.push(err));
  const r = cancelled.getReader();
  assert.ok("hello".startsWith(dec.decode((await r.read()).value)));
  await r.cancel(new Error("gone"));
  assert.equal(reasons.length, 1);
  assert.equal(reasons[0]?.message, "gone");
  assert.deepEqual(await r.read(), { done: true, value: undefined });
  // Each malformed size line is followed by a body that would otherwise
  // parse, so only the size check can be what refuses it.
  for (const bad of ["zz\r\nhello\r\n0\r\n\r\n", "5g\r\nhello\r\n0\r\n\r\n", "5 g\r\nhello\r\n0\r\n\r\n", "-5\r\nhello\r\n0\r\n\r\n", "\r\nhello\r\n0\r\n\r\n", "123456789\r\n0\r\n\r\n"]) {
    await assert.rejects(drain(new ByteReader(source(bad)), { kind: "chunked" }), HTTPParseError, bad);
  }
  for (const bad of ["5\r\nhello\r\n", "5\r\nhelloXX", "5\r\nhel"]) {
    await assert.rejects(drain(new ByteReader(source(bad)), { kind: "chunked" }), HTTPParseError, bad);
  }
  // Whitespace around the extension separator is allowed (RFC 9112 section 7.1.1).
  assert.equal(await drain(new ByteReader(source("5 ; ext=1\r\nhello\r\n0\r\n\r\n")), { kind: "chunked" }), "hello");
});

test("a response without framing runs to the end of the stream; some have no body at all", async () => {
  const reader = new ByteReader(source("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the end", 3));
  const head = await readResponseHead(reader);
  const framing = responseBodyFraming("GET", head);
  assert.deepEqual(framing, { kind: "until-close" });
  assert.equal(await drain(reader, framing), "until the end");
  for (const [method, status] of [["HEAD", 200], ["GET", 204], ["GET", 304], ["GET", 101]] as const) {
    const h = await readResponseHead(new ByteReader(source(`HTTP/1.1 ${status} X\r\nContent-Length: 10\r\n\r\n`)));
    assert.deepEqual(responseBodyFraming(method, h), { kind: "none" }, `${method} ${status}`);
  }
  // A status line with no reason phrase is still a status line.
  assert.equal((await readResponseHead(new ByteReader(source("HTTP/1.1 204\r\n\r\n")))).status, 204);
  await assert.rejects(readResponseHead(new ByteReader(source("HTTP/1.1 twenty\r\n\r\n"))), HTTPParseError);
  await assert.rejects(readResponseHead(new ByteReader(source(""))), HTTPParseError);
});

test("a line past the limit is refused however the bytes arrive", async () => {
  assert.equal(await new ByteReader(source("abcde\r\nrest", 1000)).readLine(5), "abcde");
  assert.equal(await new ByteReader(source("abcde\r\nrest", 1)).readLine(5), "abcde");
  // In one piece, so the line is complete before the limit is compared.
  await assert.rejects(new ByteReader(source("abcdef\r\nrest", 1000)).readLine(5), HTTPParseError);
  await assert.rejects(new ByteReader(source("abcdef\r\nrest", 1)).readLine(5), HTTPParseError);
  await assert.rejects(new ByteReader(source("a".repeat(100), 1)).readLine(5), HTTPParseError);
});

test("a request head is written as the other side reads it", () => {
  const headers = new Headers({ Host: "peer", "X-Mesh-Biscuit": "abc=", "Content-Length": "0" });
  assert.equal(dec.decode(encodeRequestHead("GET", "/a2a/agent/card", headers)), "GET /a2a/agent/card HTTP/1.1\r\ncontent-length: 0\r\nhost: peer\r\nx-mesh-biscuit: abc=\r\n\r\n");
  // Headers itself refuses a line break in a value.
  assert.throws(() => new Headers({ "X-Bad": "a\r\nInjected: 1" }), TypeError);
});
