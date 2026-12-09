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

// Browser ACP client powered directly by @agentmesh-p2p/sdk.
//
// Bundle for a browser page with:
//   cd sdk/js && npm run build && node scripts/bundle-browser.mjs examples/browser-acp/app.js <outdir>
//
// The page enrolls as a first-class libp2p mesh peer (storing its key and
// Biscuit credential in IndexedDB) and talks standard ACP JSON-RPC 2.0 over
// HTTP POST + SSE directly to a remote agentmesh-node's in-process supervisor
// (`acp://<service>`). Reloading the tab resumes the same PeerID from
// IndexedDB and replays the session from SQLite WAL (`acp.db`), including any
// held `session/request_permission` prompt.

import { AgentMesh, MeshSession } from "@agentmesh-p2p/sdk";

const RESUME_KEY = "agentmesh_acp_browser_resume";
const PAIR_HEADER = "X-AgentMesh-Pair-Code";

const $ = (id) => document.getElementById(id);

let meshSession = null;
let meshFetch = null;
let rpcCounter = 0;
let hostInfo = null;
let sessions = [];
let activeSessionId = "";
let activeLastSeq = 0;
let sseAbort = null;
let promptAbort = null;
let activeAgentBubble = null;
let activeThoughtEl = null;
const toolCards = new Map();
const pendingPerms = new Map();

function setStatus(text) {
  $("status").textContent = text;
}

function showAlert(kind, text) {
  const el = $("alert-banner");
  if (!text) {
    el.className = "alert-banner hidden";
    el.textContent = "";
    return;
  }
  el.className = `alert-banner ${kind}`;
  el.textContent = text;
}

function setAuthBadge(kind, text) {
  const el = $("auth-badge");
  el.className = `pill ${kind}`;
  el.textContent = text;
}

function setSessionStatus(statusText) {
  const el = $("session-status-pill");
  el.textContent = statusText || "idle";
  if (statusText === "waiting_permission") {
    el.className = "pill pill-warn";
  } else if (statusText === "running" || statusText === "starting") {
    el.className = "pill pill-ok";
  } else if (statusText === "error" || statusText === "exited") {
    el.className = "pill pill-err";
  } else {
    el.className = "pill pill-muted";
  }
  const running = statusText === "running" || statusText === "waiting_permission";
  $("btn-cancel").classList.toggle("hidden", !running);
  if (activeSessionId) {
    const active = sessions.find((s) => s.sessionId === activeSessionId);
    if (active) {
      active._meta = active._meta || {};
      active._meta.agentmesh = active._meta.agentmesh || {};
      active._meta.agentmesh.status = statusText || "idle";
      renderSessionTabs();
    }
  }
}

function setSeq(seq) {
  if (seq > activeLastSeq) {
    activeLastSeq = seq;
  }
  $("seq-badge").textContent = `seq ${activeLastSeq}`;
}

function escapeHTML(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderFormattedText(raw) {
  const escaped = escapeHTML(raw);
  const parts = escaped.split(/```([\w-]*)\n?([\s\S]*?)```/g);
  let html = "";
  for (let i = 0; i < parts.length; i += 3) {
    const prose = (parts[i] || "").replace(/`([^`\n]+)`/g, "<code>$1</code>");
    html += prose;
    if (i + 2 < parts.length) {
      html += `<pre><code>${parts[i + 2]}</code></pre>`;
    }
  }
  return html;
}

function scrollTimeline() {
  const tl = $("timeline");
  tl.scrollTop = tl.scrollHeight;
}

function clearTimeline() {
  const tl = $("timeline");
  tl.innerHTML = "";
  activeAgentBubble = null;
  activeThoughtEl = null;
  toolCards.clear();
}

function removeEmptyState() {
  const empty = $("empty-state");
  if (empty) {
    empty.remove();
  }
}

function appendSystemLine(text, extraClass = "") {
  removeEmptyState();
  activeAgentBubble = null;
  activeThoughtEl = null;
  const div = document.createElement("div");
  div.className = `msg msg-system ${extraClass}`.trim();
  div.textContent = text;
  $("timeline").appendChild(div);
  scrollTimeline();
}

function appendUserMessage(text) {
  removeEmptyState();
  activeAgentBubble = null;
  activeThoughtEl = null;
  const div = document.createElement("div");
  div.className = "msg msg-user";
  div.innerHTML = `<div class="msg-role">You (Browser Peer)</div><div class="msg-body">${renderFormattedText(text)}</div>`;
  $("timeline").appendChild(div);
  scrollTimeline();
}

function appendAgentText(chunk) {
  removeEmptyState();
  activeThoughtEl = null;
  if (!activeAgentBubble) {
    const wrap = document.createElement("div");
    wrap.className = "msg msg-agent";
    wrap.innerHTML = `<div class="msg-role">Antigravity (Devbox ACP)</div><div class="msg-body"></div>`;
    $("timeline").appendChild(wrap);
    activeAgentBubble = { el: wrap.querySelector(".msg-body"), raw: "" };
  }
  activeAgentBubble.raw += chunk;
  activeAgentBubble.el.innerHTML = renderFormattedText(activeAgentBubble.raw);
  scrollTimeline();
}

function appendAgentThought(chunk) {
  removeEmptyState();
  if (!activeThoughtEl) {
    const details = document.createElement("details");
    details.className = "thought-box";
    details.innerHTML = `<summary>Thinking…</summary><div class="thought-body"></div>`;
    $("timeline").appendChild(details);
    activeThoughtEl = details.querySelector(".thought-body");
  }
  activeThoughtEl.textContent += chunk;
  scrollTimeline();
}

function summarizeToolPayload(update) {
  const pieces = [];
  if (update.rawInput && typeof update.rawInput === "object" && Object.keys(update.rawInput).length > 0) {
    pieces.push(JSON.stringify(update.rawInput, null, 2));
  } else if (typeof update.rawInput === "string" && update.rawInput.trim() !== "") {
    pieces.push(update.rawInput.trim());
  }
  if (Array.isArray(update.content)) {
    for (const item of update.content) {
      if (item?.type === "diff") {
        pieces.push(`diff ${item.path || ""}\n- ${(item.oldText || "").slice(0, 200)}\n+ ${(item.newText || "").slice(0, 200)}`);
      } else if (item?.content?.text) {
        pieces.push(item.content.text);
      } else if (typeof item?.text === "string") {
        pieces.push(item.text);
      }
    }
  }
  if (update.rawOutput) {
    const out = typeof update.rawOutput === "string" ? update.rawOutput : JSON.stringify(update.rawOutput, null, 2);
    if (out && !pieces.includes(out)) {
      pieces.push(out);
    }
  }
  return pieces.join("\n").slice(0, 1200);
}

function upsertToolCard(update) {
  removeEmptyState();
  activeAgentBubble = null;
  activeThoughtEl = null;
  const id = update.toolCallId || `tool_${Date.now()}`;
  const title = update.title || update.name || id;
  const kind = update.kind || "tool";
  const status = update.status || "in_progress";
  const isMCP = /mcp|remote_tool|ops-telemetry/i.test(`${title}`);

  let card = toolCards.get(id);
  if (!card) {
    const el = document.createElement("div");
    el.className = `tool-card${isMCP ? " mcp" : ""}`;
    el.innerHTML = `
      <div class="tool-head">
        <span class="tool-title"></span>
        <span class="tool-badge"></span>
      </div>
      <div class="tool-detail hidden"></div>
    `;
    $("timeline").appendChild(el);
    card = {
      el,
      titleEl: el.querySelector(".tool-title"),
      badgeEl: el.querySelector(".tool-badge"),
      detailEl: el.querySelector(".tool-detail"),
      title,
      isMCP,
    };
    toolCards.set(id, card);
  }

  if (update.title) {
    card.title = update.title;
  }
  if (isMCP) {
    card.isMCP = true;
    card.el.classList.add("mcp");
  }
  card.titleEl.textContent = card.isMCP ? `Mesh MCP · ${card.title}` : `${kind}: ${card.title}`;
  card.badgeEl.textContent = status;

  const detail = summarizeToolPayload(update);
  if (detail) {
    card.detailEl.textContent = detail;
    card.detailEl.classList.remove("hidden");
  }
  scrollTimeline();
}

function renderPermissionsDock() {
  const dock = $("permissions-dock");
  dock.innerHTML = "";
  if (pendingPerms.size === 0) {
    dock.classList.add("hidden");
    return;
  }
  dock.classList.remove("hidden");

  for (const [rpcId, req] of pendingPerms.entries()) {
    const params = req.params || {};
    const toolCall = params.toolCall || {};
    const title = toolCall.title || params.title || "Tool execution requires approval";
    const detail = summarizeToolPayload(toolCall) || JSON.stringify(toolCall, null, 2);
    const options = Array.isArray(params.options) && params.options.length > 0
      ? params.options
      : [
          { optionId: "allow_once", name: "Allow once", kind: "allow_once" },
          { optionId: "reject_once", name: "Reject", kind: "reject_once" },
        ];

    const card = document.createElement("div");
    card.className = "perm-card";
    card.dataset.rpcId = rpcId;

    const header = document.createElement("div");
    header.className = "perm-header";
    header.innerHTML = `<span class="perm-tag">Permission Required · Held by Devbox Supervisor</span><span class="pill pill-warn">session/request_permission</span>`;
    card.appendChild(header);

    const titleEl = document.createElement("div");
    titleEl.className = "perm-title";
    titleEl.textContent = title;
    card.appendChild(titleEl);

    if (detail && detail !== "{}") {
      const detailEl = document.createElement("div");
      detailEl.className = "perm-detail";
      detailEl.textContent = detail;
      card.appendChild(detailEl);
    }

    const actions = document.createElement("div");
    actions.className = "perm-actions";
    for (const opt of options) {
      const btn = document.createElement("button");
      btn.type = "button";
      const isReject = /reject|deny|cancel/i.test(`${opt.kind || ""} ${opt.optionId || ""} ${opt.name || ""}`);
      btn.className = `btn btn-sm ${isReject ? "btn-danger" : "btn-approve"}`;
      btn.textContent = opt.name || opt.optionId;
      btn.dataset.optionId = opt.optionId;
      btn.addEventListener("click", () => void resolvePermission(rpcId, opt.optionId, isReject, btn));
      actions.appendChild(btn);
    }
    card.appendChild(actions);
    dock.appendChild(card);
  }
}

function acpEndpointURL(pathAndQuery = "/acp") {
  const peerId = $("target-peer").value.trim();
  const service = $("service-name").value.trim() || "devbox";
  if (!peerId) {
    throw new Error("Devbox Peer ID is required");
  }
  return MeshSession.meshURL(peerId, `acp://${service}`, pathAndQuery);
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  const code = $("pair-code").value.trim();
  if (code !== "") {
    headers[PAIR_HEADER] = code;
  }
  return headers;
}

async function rpcCall(method, params = {}, options = {}) {
  if (!meshFetch) {
    throw new Error("Join the mesh first");
  }
  const id = `browser_${++rpcCounter}`;
  const init = {
    method: "POST",
    headers: authHeaders({ "content-type": "application/json" }),
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  };
  if (options.signal) {
    init.signal = options.signal;
  }
  const resp = await meshFetch(acpEndpointURL("/acp"), init);
  const text = await resp.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  if (!resp.ok || parsed?.error) {
    const msg = parsed?.error?.message || text || `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.code = parsed?.error?.code;
    throw err;
  }
  return parsed?.result ?? {};
}

async function resolvePermission(rpcId, optionId, isReject, clickedBtn) {
  if (clickedBtn) {
    clickedBtn.disabled = true;
  }
  try {
    const body = isReject
      ? { jsonrpc: "2.0", id: rpcId, result: { outcome: { outcome: "selected", optionId } } }
      : { jsonrpc: "2.0", id: rpcId, result: { outcome: { outcome: "selected", optionId } } };
    const resp = await meshFetch(acpEndpointURL("/acp"), {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify(body),
    });
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error(text || `HTTP ${resp.status}`);
    }
    pendingPerms.delete(rpcId);
    renderPermissionsDock();
    appendSystemLine(`Permission resolved (${optionId}) -> sent to devbox supervisor`);
    showAlert("success", `Approved permission (${optionId}) — agent resumed on devbox`);
  } catch (err) {
    showAlert("error", `Failed resolving permission: ${err.message}`);
    if (clickedBtn) {
      clickedBtn.disabled = false;
    }
  }
}

function isLoopbackHttpUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:") return false;
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1" || u.hostname === "[::1]";
  } catch {
    return false;
  }
}

function saveResumeState() {
  try {
    sessionStorage.setItem(
      RESUME_KEY,
      JSON.stringify({
        controlPlaneUrl: $("control-plane-url").value.trim(),
        peerId: $("target-peer").value.trim(),
        service: $("service-name").value.trim() || "devbox",
        sessionId: activeSessionId,
      }),
    );
  } catch {
    // Ignore storage quota errors.
  }
}

function loadResumeState() {
  try {
    const raw = sessionStorage.getItem(RESUME_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function renderSessionTabs() {
  const wrap = $("session-tabs");
  wrap.innerHTML = "";
  for (const s of sessions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `session-tab${s.sessionId === activeSessionId ? " active" : ""}`;
    const meta = s._meta?.agentmesh || {};
    btn.textContent = `${meta.agentId || "acp"} · ${s.sessionId.slice(0, 12)} (${meta.status || "idle"})`;
    btn.addEventListener("click", () => void attachSession(s.sessionId, false));
    wrap.appendChild(btn);
  }
}

async function joinMesh() {
  const controlPlaneUrl = $("control-plane-url").value.trim();
  const bootstrapToken = $("bootstrap-token").value.trim();
  if (!controlPlaneUrl) {
    showAlert("error", "Enter the Mesh Control Plane URL");
    return;
  }
  const allowInsecure = isLoopbackHttpUrl(controlPlaneUrl);

  $("btn-join").disabled = true;
  showAlert("", "");
  setStatus(bootstrapToken ? "Enrolling browser peer with control plane…" : "Resuming saved browser identity from IndexedDB…");

  try {
    const mesh = await AgentMesh.enroll({
      controlPlaneUrl,
      ...(bootstrapToken ? { bootstrapToken } : {}),
      stateDir: "browser-acp",
      allowInsecure,
    });
    setStatus("Joining mesh router over WebSocket + Noise…");
    meshSession = await mesh.join();
    meshFetch = meshSession.fetch();

    $("mesh-dot").classList.add("online");
    const shortPeer = `${meshSession.peerId.slice(0, 10)}…${meshSession.peerId.slice(-6)}`;
    $("peer-badge").textContent = `Peer ${shortPeer}`;
    $("peer-badge").title = meshSession.peerId;
    $("peer-badge").className = "pill pill-ok";
    $("btn-connect").disabled = false;
    $("bootstrap-token").value = "";
    // Remove any fragment carrying bootstrapToken so a subsequent tab reload
    // proves IndexedDB credential persistence with zero token re-entry.
    if (location.hash) {
      history.replaceState(null, "", location.pathname + location.search);
    }
    setStatus(`Joined mesh as ${meshSession.peerId}`);
    saveResumeState();
    window.addEventListener("pagehide", () => {
      promptAbort?.abort();
      sseAbort?.abort();
      void meshSession?.close();
    });
    return meshSession.peerId;
  } catch (err) {
    $("btn-join").disabled = false;
    setStatus(`Join failed: ${err.message}`);
    showAlert("error", `Mesh join failed: ${err.message}`);
    throw err;
  }
}

async function connectACP() {
  showAlert("", "");
  setStatus("Handshaking with devbox ACP supervisor (initialize)…");
  try {
    const res = await rpcCall("initialize", {
      protocolVersion: 1,
      clientInfo: { name: "agentmesh-browser-acp", version: "0.1.0" },
    });
    hostInfo = res._meta?.agentmesh || {};
    setAuthBadge("pill-ok", hostInfo.pairCodeRequired ? "Paired (Peer-Bound)" : "Authorized");
    $("pair-code").value = "";

    $("host-service").textContent = `acp://${hostInfo.serviceName || $("service-name").value.trim()}`;
    $("host-root").textContent = (hostInfo.allowedRoots && hostInfo.allowedRoots[0]) || "/";
    $("host-gateway").textContent = hostInfo.gatewayMode || "default";

    const select = $("agent-select");
    select.innerHTML = "";
    const detected = (hostInfo.agents || []).filter((a) => a.detected);
    const list = detected.length > 0 ? detected : hostInfo.agents || [];
    for (const a of list) {
      const opt = document.createElement("option");
      opt.value = a.id;
      opt.textContent = `${a.name} (${a.id})${a.detected ? "" : " [not found]"}`;
      select.appendChild(opt);
    }

    $("host-strip").classList.remove("hidden");
    $("connect-panel").classList.add("hidden");
    $("btn-toggle-connect").classList.remove("hidden");
    setStatus(`Connected to ${res.agentInfo?.title || "devbox"} · ${list.length} agent(s) available`);
    showAlert("success", `Authenticated via Biscuit + Noise to acp://${hostInfo.serviceName || "devbox"}`);

    await refreshSessions();
    saveResumeState();
    return res;
  } catch (err) {
    setAuthBadge("pill-err", `Denied (${err.status || "RPC"})`);
    setStatus(`ACP refused: ${err.message}`);
    showAlert("error", `Zero-Trust Refusal (${err.status || "RPC"}): ${err.message}`);
    throw err;
  }
}

async function refreshSessions() {
  const res = await rpcCall("session/list", {});
  sessions = Array.isArray(res.sessions) ? res.sessions : [];
  $("session-bar").classList.remove("hidden");
  renderSessionTabs();
  return sessions;
}

async function createSession() {
  const agentId = $("agent-select").value || "agy";
  const cwd = (hostInfo?.allowedRoots && hostInfo.allowedRoots[0]) || "";
  $("btn-new-session").disabled = true;
  showAlert("info", `Spawning ${agentId} inside ${cwd} on devbox…`);
  try {
    const res = await rpcCall("session/new", {
      cwd,
      _meta: { agentId },
    });
    const sid = res.sessionId;
    await refreshSessions();
    await attachSession(sid, false);
    showAlert("success", `Session ${sid} ready (${agentId} @ ${cwd})`);
    return sid;
  } catch (err) {
    showAlert("error", `session/new failed: ${err.message}`);
    throw err;
  } finally {
    $("btn-new-session").disabled = false;
  }
}

function handleSSEMessage(msg, isReplay, seq) {
  if (seq > 0) {
    setSeq(seq);
  }
  if (msg.method === "session/request_permission" && msg.id) {
    pendingPerms.set(String(msg.id), msg);
    renderPermissionsDock();
    setSessionStatus("waiting_permission");
    return;
  }
  if (msg.method === "$/cancel_request" && msg.params?.requestId) {
    pendingPerms.delete(String(msg.params.requestId));
    renderPermissionsDock();
    return;
  }
  if (msg.method !== "session/update") {
    return;
  }
  const u = msg.params?.update || {};
  switch (u.sessionUpdate) {
    case "user_message_chunk":
      if (u.content?.text) {
        appendUserMessage(u.content.text);
      }
      break;
    case "agent_message_chunk":
      if (u.content?.text) {
        appendAgentText(u.content.text);
      }
      break;
    case "agent_thought_chunk":
      if (u.content?.text) {
        appendAgentThought(u.content.text);
      }
      break;
    case "tool_call":
    case "tool_call_update":
      upsertToolCard(u);
      break;
    case "plan":
      if (Array.isArray(u.entries) && u.entries.length > 0) {
        const lines = u.entries.map((e) => `[${e.status || "pending"}] ${e.content}`).join("\n");
        appendSystemLine(`Plan:\n${lines}`);
      }
      break;
    case "agentmesh_status": {
      const st = u._meta?.agentmesh?.status;
      if (st) {
        setSessionStatus(st);
      }
      break;
    }
    case "agentmesh_turn_complete": {
      const stopReason = u._meta?.agentmesh?.promptResult?.result?.stopReason || "end_turn";
      activeAgentBubble = null;
      activeThoughtEl = null;
      setSessionStatus("idle");
      if (!isReplay) {
        appendSystemLine(`Turn complete (${stopReason})`);
      }
      break;
    }
    default:
      break;
  }
}

async function openSSE(sessionId, afterSeq = 0, isReconnect = false, expectedReplaySeq = 0) {
  if (sseAbort) {
    sseAbort.abort();
  }
  sseAbort = new AbortController();
  const signal = sseAbort.signal;

  const url = acpEndpointURL(`/acp?sessionId=${encodeURIComponent(sessionId)}&afterSeq=${afterSeq}`);
  const resp = await meshFetch(url, {
    method: "GET",
    headers: authHeaders({ accept: "text/event-stream" }),
    signal,
  });
  if (!resp.ok || !resp.body) {
    throw new Error(`SSE stream failed: HTTP ${resp.status}`);
  }

  let replayedCount = 0;
  let announcedReplay = false;
  const announceReplay = () => {
    if (!isReconnect || announcedReplay || replayedCount === 0) return;
    announcedReplay = true;
    const shortPeer = meshSession?.peerId ? `${meshSession.peerId.slice(0, 12)}…` : "saved peer";
    appendSystemLine(`↻ Reconnected as ${shortPeer} (IndexedDB) · Replayed ${replayedCount} durable event(s) from acp.db`, "replay");
  };
  let replayTimer = isReconnect ? setTimeout(announceReplay, 600) : null;
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        buffer = buffer.replace(/\r\n/g, "\n");
        let sep;
        while ((sep = buffer.indexOf("\n\n")) !== -1) {
          const block = buffer.slice(0, sep);
          buffer = buffer.slice(sep + 2);
          let idNum = 0;
          const dataLines = [];
          for (const line of block.split("\n")) {
            if (line.startsWith("id:")) {
              idNum = Number.parseInt(line.slice(3).trim(), 10) || 0;
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trimStart());
            }
          }
          if (dataLines.length === 0) {
            continue;
          }
          const msg = JSON.parse(dataLines.join("\n"));
          if (isReconnect && !announcedReplay) {
            replayedCount += 1;
          }
          handleSSEMessage(msg, false, idNum);
          if (isReconnect && !announcedReplay && expectedReplaySeq > 0 && idNum >= expectedReplaySeq) {
            if (replayTimer) clearTimeout(replayTimer);
            announceReplay();
          }
        }
      }
    } catch (err) {
      if (!signal.aborted) {
        setStatus(`SSE disconnected: ${err.message}`);
      }
    } finally {
      if (replayTimer) clearTimeout(replayTimer);
    }
  })();
}

async function attachSession(sessionId, isReconnect = false) {
  if (promptAbort) {
    promptAbort.abort();
    promptAbort = null;
  }
  activeSessionId = sessionId;
  activeLastSeq = 0;
  pendingPerms.clear();
  renderPermissionsDock();
  clearTimeline();
  renderSessionTabs();
  saveResumeState();

  const loaded = await rpcCall("session/load", { sessionId });
  const meta = loaded._meta?.agentmesh?.session || {};
  setSessionStatus(meta.status || "idle");
  $("prompt-input").disabled = false;
  $("btn-send").disabled = false;

  await openSSE(sessionId, 0, isReconnect, Number(meta.lastSeq) || 0);
}

async function sendPrompt(text) {
  const trimmed = text.trim();
  if (!trimmed || !activeSessionId) {
    return;
  }
  $("prompt-input").value = "";
  $("btn-send").disabled = true;
  setSessionStatus("running");
  showAlert("", "");
  if (promptAbort) {
    promptAbort.abort();
  }
  const ac = new AbortController();
  promptAbort = ac;
  try {
    // Pass an explicit AbortSignal so MeshSession.fetch does not arm the
    // default 60s header timeout while the remote agent runs a long turn or
    // waits on permission approval.
    await rpcCall(
      "session/prompt",
      {
        sessionId: activeSessionId,
        prompt: [{ type: "text", text: trimmed }],
      },
      { signal: ac.signal },
    );
  } catch (err) {
    if (!ac.signal.aborted) {
      showAlert("error", `session/prompt error: ${err.message}`);
    }
  } finally {
    if (promptAbort === ac) {
      promptAbort = null;
    }
    $("btn-send").disabled = false;
  }
}

async function cancelTurn() {
  if (!activeSessionId) {
    return;
  }
  try {
    await rpcCall("session/cancel", { sessionId: activeSessionId });
    appendSystemLine("Sent session/cancel to devbox supervisor");
  } catch (err) {
    showAlert("error", `Cancel failed: ${err.message}`);
  }
}

$("btn-join").addEventListener("click", () => void joinMesh());
$("btn-connect").addEventListener("click", () => void connectACP());
$("btn-new-session").addEventListener("click", () => void createSession());
$("btn-refresh-sessions").addEventListener("click", () => void refreshSessions());
$("btn-cancel").addEventListener("click", () => void cancelTurn());
$("btn-toggle-connect").addEventListener("click", () => {
  $("connect-panel").classList.toggle("hidden");
});
$("btn-reload").addEventListener("click", () => {
  saveResumeState();
  location.reload();
});

$("prompt-form").addEventListener("submit", (e) => {
  e.preventDefault();
  void sendPrompt($("prompt-input").value);
});

$("prompt-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    void sendPrompt($("prompt-input").value);
  }
});

// Initialize from query params, fragment (for bootstrapToken only), or saved reload state.
const params = new URLSearchParams(location.search);
const hashParams = new URLSearchParams(location.hash.startsWith("#") ? location.hash.slice(1) : location.hash);
const initialBootstrapToken = hashParams.get("bootstrapToken") || "";
if (hashParams.has("bootstrapToken")) {
  hashParams.delete("bootstrapToken");
  const nextHash = hashParams.toString();
  history.replaceState(null, "", location.pathname + location.search + (nextHash ? `#${nextHash}` : ""));
}
const resumed = loadResumeState();

$("control-plane-url").value = params.get("controlPlaneUrl") || resumed?.controlPlaneUrl || location.origin;
$("bootstrap-token").value = initialBootstrapToken;
$("target-peer").value = params.get("peerId") || resumed?.peerId || "";
$("service-name").value = params.get("service") || resumed?.service || "devbox";

// Expose lightweight read-only state for automated browser tests and demo scripts.
window.__acpBrowserState = () => ({
  peerId: meshSession?.peerId || "",
  activeSessionId,
  lastSeq: activeLastSeq,
  pendingPermissions: [...pendingPerms.keys()],
  status: $("session-status-pill").textContent,
});

if (resumed?.sessionId && !initialBootstrapToken) {
  // Full reload path: resume IndexedDB identity (no token!) and replay session from acp.db.
  (async () => {
    try {
      await joinMesh();
      await connectACP();
      await attachSession(resumed.sessionId, true);
    } catch {
      // Errors are surfaced in the UI alert banner.
    }
  })();
}
