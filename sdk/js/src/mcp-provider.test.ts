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

import { create } from "@bufbuild/protobuf";
import type { Logger } from "@libp2p/interface";
import { ErrorCode, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { VerifiedBiscuit } from "./biscuit.ts";
import { TaskAuthorizationRuleSchema } from "./gen/agentmesh_pb.ts";
import { passThroughVerdict } from "./mcp-provider.ts";

const log = (() => {}) as unknown as Logger;

function caller(allowedTools: string[] | undefined): VerifiedBiscuit {
  const taskRules =
    allowedTools === undefined ? [] : [create(TaskAuthorizationRuleSchema, { name: "tasks/add-only", rules: [{ allowedServices: ["mcp://calc"], operation: { allowedTools } }] })];
  return { peerId: "12D3KooWcaller", expiration: new Date(Date.now() + 60_000), verifyingKey: new Uint8Array(32), roles: [], labels: {}, taskRules, token: new Uint8Array() };
}

/** The verdict's error code, or the verdict itself when it is not an error. */
function outcome(verdict: ReturnType<typeof passThroughVerdict>): string | number {
  return typeof verdict === "string" ? verdict : (verdict as { error: { code: number } }).error.code;
}

test("the pass-through answers, drops or forwards each caller message as agentmesh-node's authorizeMCPRequest", () => {
  const cases: Array<{ name: string; message: unknown; allowedTools?: string[]; want: string | number }> = [
    { name: "server/discover without task rules", message: { jsonrpc: "2.0", id: 1, method: "server/discover" }, want: ErrorCode.MethodNotFound },
    { name: "server/discover under task rules", message: { jsonrpc: "2.0", id: 1, method: "server/discover" }, allowedTools: ["add"], want: ErrorCode.MethodNotFound },
    { name: "any call without task rules", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "sub" } }, want: "forward" },
    { name: "an allowed tool", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "add" } }, allowedTools: ["add"], want: "forward" },
    { name: "a tool the task does not allow", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "sub" } }, allowedTools: ["add"], want: 1001 },
    { name: "a tools/call with no id", message: { jsonrpc: "2.0", method: "tools/call", params: { name: "sub" } }, allowedTools: ["add"], want: "drop" },
    { name: "a notification", message: { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }, allowedTools: ["add"], want: "forward" },
    { name: "a tools/call with no name", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: {} }, allowedTools: ["add"], want: ErrorCode.InvalidParams },
    { name: "a tools/call whose name is not a string", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: 7 } }, allowedTools: ["add"], want: ErrorCode.InvalidParams },
    { name: "a tools/call with a Name member", message: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "add", Name: "sub" } }, allowedTools: ["add"], want: ErrorCode.InvalidParams },
  ];
  for (const c of cases) {
    assert.equal(outcome(passThroughVerdict(c.message as JSONRPCMessage, caller(c.allowedTools), "calc", log)), c.want, c.name);
  }
});
