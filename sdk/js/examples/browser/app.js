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

// A member of the mesh in a browser page: the same caller as a2a-call.ts.
// Bundle it for the page with
//
//   npm run build && node scripts/bundle-browser.mjs examples/browser/app.js <outdir>
//
// and serve <outdir> together with index.html. The page's identity and
// credential are kept in IndexedDB, so a reload resumes the same peer
// without a token.

import { Message, Role } from "@a2a-js/sdk";
import { ClientFactory, DefaultAgentCardResolver, JsonRpcTransportFactory } from "@a2a-js/sdk/client";
import { AgentMesh, MeshSession } from "@agentmesh-p2p/sdk";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
$("control-plane-url").value = params.get("controlPlaneUrl") ?? location.origin;
$("bootstrap-token").value = params.get("bootstrapToken") ?? "";
$("target-peer").value = params.get("peerId") ?? "";
$("target-service").value = params.get("service") ?? "";

let session;

async function join(controlPlaneUrl, bootstrapToken) {
  $("status").textContent = "enrolling";
  const mesh = await AgentMesh.enroll({
    controlPlaneUrl,
    // Empty resumes the enrollment saved in IndexedDB under this name.
    ...(bootstrapToken !== "" ? { bootstrapToken } : {}),
    stateDir: "browser-caller",
    // A plaintext http:// control plane is otherwise accepted only on loopback.
    allowInsecure: params.get("allowInsecure") === "true",
  });
  $("status").textContent = "joining";
  session = await mesh.join();
  $("peer-id").textContent = session.peerId;
  $("status").textContent = "on the mesh";
  window.addEventListener("pagehide", () => void session.close());
  return session.peerId;
}

async function call(peerId, service, text) {
  const fetchImpl = session.fetch();
  const factory = new ClientFactory({
    transports: [new JsonRpcTransportFactory({ fetchImpl })],
    cardResolver: new DefaultAgentCardResolver({ fetchImpl }),
  });
  const client = await factory.createFromUrl(MeshSession.meshURL(peerId, service) + "/");
  const card = await client.getAgentCard();
  const answer = await client.sendMessage({
    tenant: "",
    message: Message.fromJSON({ messageId: crypto.randomUUID(), role: Role[Role.ROLE_USER], parts: [{ text }] }),
    configuration: undefined,
    metadata: undefined,
  });
  const parts = "parts" in answer ? answer.parts : (answer.status?.message?.parts ?? []);
  const reply = parts.map((p) => (p.content?.$case === "text" ? p.content.value : "")).join("");
  $("answer").textContent = `${card.name}: ${reply}`;
  return reply;
}

$("join-form").addEventListener("submit", (event) => {
  event.preventDefault();
  join($("control-plane-url").value, $("bootstrap-token").value).catch((err) => {
    $("status").textContent = `failed: ${err.message}`;
  });
});

$("call-form").addEventListener("submit", (event) => {
  event.preventDefault();
  call($("target-peer").value, $("target-service").value, $("message").value).catch((err) => {
    $("answer").textContent = `failed: ${err.message}`;
  });
});

// For scripts and tests driving the page.
window.agentmesh = { join, call, get session() { return session; } };
