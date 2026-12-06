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

// Strings from the network reach the DOM through textContent only.
import { parseACPTarget, parseSSEBuffer, summarizeACPTool } from "./model.js";

const ACP_KEY = "agentmesh-app.acp";
const ACP_PENDING_KEY = "agentmesh-app.acp-pending";
const PAIR_HEADER = "X-AgentMesh-Pair-Code";
const SSE_RETRY_BASE_MS = 1_500;
const SSE_RETRY_MAX_MS = 15_000;

const $ = (id) => /** @type {HTMLElement} */ (document.getElementById(id));

/**
 * @typedef {{ peerId: string, service: string, sessionId: string, pairCode: string }} ACPDeepLink
 */

/**
 * Creates the remote ACP supervision controller for the Agents tab.
 * All secrets (pair codes) stay strictly in memory and are cleared as soon as redeemed.
 * @param {{ onPendingPermsChange?: (count: number) => void }} [hooks]
 */
export function createACPController(hooks = {}) {
  const onPendingPermsChange = hooks.onPendingPermsChange ?? (() => {});

  /** @type {any} */
  let session;
  /** @type {any} */
  let sdk;
  /** @type {typeof fetch | undefined} */
  let meshFetch;

  let rpcCounter = 0;
  let connected = false;
  let connecting = false;
  let activePeerId = "";
  let activeService = "";
  let activeSessionId = "";
  let activeLastSeq = 0;
  /** @type {Record<string, any> | undefined} */
  let hostInfo;
  /** @type {Record<string, any>[]} */
  let sessions = [];

  // Single-use pairing code from a scanned QR deep link; never persisted.
  let memoryPairCode = "";
  /** @type {ACPDeepLink | undefined} */
  let pendingLink;

  /** @type {AbortController | undefined} */
  let sseAbort;
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let sseRetryTimer;
  let sseRetryAttempt = 0;
  let sseLive = false;

  /** @type {{ el: HTMLElement, raw: string } | undefined} */
  let activeAgentBubble;
  /** @type {HTMLElement | undefined} */
  let activeThoughtEl;
  /** @type {Map<string, { el: HTMLElement, titleEl: HTMLElement, badgeEl: HTMLElement, detailEl: HTMLElement, title: string, isMCP: boolean }>} */
  const toolCards = new Map();
  /** @type {Map<string, { rawId: unknown, msg: Record<string, any> }>} */
  const pendingPerms = new Map();

  const targetInput = /** @type {HTMLInputElement} */ ($("acp-target"));
  const pairCodeInput = /** @type {HTMLInputElement} */ ($("acp-pair-code"));
  const agentSelect = /** @type {HTMLSelectElement} */ ($("acp-agent-select"));
  const promptInput = /** @type {HTMLTextAreaElement} */ ($("acp-prompt-input"));

  /** Reads non-secret saved host & session metadata from localStorage. */
  function readSaved() {
    try {
      const raw = JSON.parse(localStorage.getItem(ACP_KEY) ?? "null");
      if (!raw || typeof raw.service !== "string" || raw.service === "") return undefined;
      return {
        peerId: typeof raw.peerId === "string" ? raw.peerId : "",
        service: raw.service,
        sessionId: typeof raw.sessionId === "string" ? raw.sessionId : "",
      };
    } catch {
      return undefined;
    }
  }

  /** Saves only non-secret { peerId, service, sessionId }; never pair codes. */
  function writeSaved(peerId, service, sessionId) {
    try {
      if (!service) {
        localStorage.removeItem(ACP_KEY);
        return;
      }
      localStorage.setItem(ACP_KEY, JSON.stringify({ peerId, service, sessionId }));
    } catch (err) {
      console.warn("[agentmesh-app] ACP session state not saved", err);
    }
  }

  /** @param {string} peerId @param {string} service */
  function formatTarget(peerId, service) {
    return peerId ? `${peerId}/${service}` : `acp://${service}`;
  }

  /** @param {"muted" | "ok" | "warn" | "err"} tone @param {string} text */
  function setAuthBadge(tone, text) {
    const el = $("acp-auth-badge");
    el.dataset.tone = tone;
    el.textContent = text;
  }

  /** @param {"info" | "error" | ""} kind @param {string} text */
  function setAlert(kind, text) {
    const box = $("acp-alert");
    if (!text) {
      box.hidden = true;
      box.classList.remove("error");
      $("acp-alert-text").textContent = "";
      return;
    }
    box.hidden = false;
    box.classList.toggle("error", kind === "error");
    $("acp-alert-text").textContent = text;
  }

  /** @param {string} statusText */
  function setSessionStatus(statusText) {
    const label = statusText || "idle";
    const el = $("acp-session-status");
    el.textContent = label;
    if (label === "waiting_permission") el.dataset.tone = "warn";
    else if (label === "running" || label === "starting") el.dataset.tone = "ok";
    else if (label === "error" || label === "exited") el.dataset.tone = "err";
    else el.dataset.tone = "muted";

    const running = label === "running" || label === "waiting_permission";
    $("acp-cancel-turn").hidden = !running;
    if (activeSessionId) {
      const active = sessions.find((s) => s && s.sessionId === activeSessionId);
      if (active) {
        active._meta = active._meta || {};
        active._meta.agentmesh = active._meta.agentmesh || {};
        active._meta.agentmesh.status = label;
        renderSessionTabs();
      }
    }
  }

  /** @param {number} seq */
  function setSeq(seq) {
    if (seq > activeLastSeq) activeLastSeq = seq;
    $("acp-seq-badge").textContent = `seq ${activeLastSeq}`;
  }

  function syncAvailability() {
    const online = session !== undefined;
    $("acp-offline-note").hidden = online;
    $("acp-connect-btn").toggleAttribute("disabled", !online || connecting);
    $("acp-discover-btn").toggleAttribute("disabled", !online || connecting);
    $("acp-new-session").toggleAttribute("disabled", !online || !connected);
    $("acp-refresh-sessions").toggleAttribute("disabled", !online || !connected);
    const canSend = online && connected && activeSessionId !== "";
    promptInput.toggleAttribute("disabled", !canSend);
    $("acp-send-btn").toggleAttribute("disabled", !canSend);
  }

  function stopSSE() {
    clearTimeout(sseRetryTimer);
    sseRetryTimer = undefined;
    sseLive = false;
    sseAbort?.abort();
    sseAbort = undefined;
  }

  function clearTimeline() {
    const tl = $("acp-timeline");
    const empty = document.createElement("p");
    empty.id = "acp-empty-state";
    empty.className = "help acp-empty";
    empty.textContent = "Select a session above or start a new session to talk to your remote coding agent.";
    tl.replaceChildren(empty);
    activeAgentBubble = undefined;
    activeThoughtEl = undefined;
    toolCards.clear();
  }

  function removeEmptyState() {
    document.getElementById("acp-empty-state")?.remove();
  }

  function scrollTimeline() {
    const tl = $("acp-timeline");
    tl.scrollTop = tl.scrollHeight;
  }

  /** @param {string} text @param {string} [extraClass] */
  function appendSystemLine(text, extraClass = "") {
    removeEmptyState();
    activeAgentBubble = undefined;
    activeThoughtEl = undefined;
    const div = document.createElement("div");
    div.className = extraClass ? `acp-msg acp-msg-system ${extraClass}` : "acp-msg acp-msg-system";
    div.textContent = text;
    $("acp-timeline").append(div);
    scrollTimeline();
  }

  /** @param {string} text */
  function appendUserMessage(text) {
    removeEmptyState();
    activeAgentBubble = undefined;
    activeThoughtEl = undefined;
    const wrap = document.createElement("div");
    wrap.className = "acp-msg acp-msg-user";
    const role = document.createElement("div");
    role.className = "acp-msg-role";
    role.textContent = "You";
    const body = document.createElement("div");
    body.className = "acp-msg-body";
    body.textContent = text;
    wrap.append(role, body);
    $("acp-timeline").append(wrap);
    scrollTimeline();
  }

  /** @param {string} chunk */
  function appendAgentText(chunk) {
    removeEmptyState();
    activeThoughtEl = undefined;
    if (!activeAgentBubble) {
      const wrap = document.createElement("div");
      wrap.className = "acp-msg acp-msg-agent";
      const role = document.createElement("div");
      role.className = "acp-msg-role";
      role.textContent = activeService ? `Agent (${activeService})` : "Agent";
      const body = document.createElement("div");
      body.className = "acp-msg-body";
      wrap.append(role, body);
      $("acp-timeline").append(wrap);
      activeAgentBubble = { el: body, raw: "" };
    }
    activeAgentBubble.raw += chunk;
    activeAgentBubble.el.textContent = activeAgentBubble.raw;
    scrollTimeline();
  }

  /** @param {string} chunk */
  function appendAgentThought(chunk) {
    removeEmptyState();
    if (!activeThoughtEl) {
      const details = document.createElement("details");
      details.className = "acp-thought";
      const summary = document.createElement("summary");
      summary.textContent = "Thinking…";
      const body = document.createElement("div");
      body.className = "acp-thought-body";
      details.append(summary, body);
      $("acp-timeline").append(details);
      activeThoughtEl = body;
    }
    activeThoughtEl.textContent = (activeThoughtEl.textContent ?? "") + chunk;
    scrollTimeline();
  }

  /** @param {Record<string, any>} update */
  function upsertToolCard(update) {
    removeEmptyState();
    activeAgentBubble = undefined;
    activeThoughtEl = undefined;
    const id = String(update.toolCallId || `tool_${Date.now()}`);
    const title = String(update.title || update.name || id);
    const kind = String(update.kind || "tool");
    const status = String(update.status || "in_progress");
    const isMCP = /mcp|remote_tool/i.test(title);

    let card = toolCards.get(id);
    if (!card) {
      const el = document.createElement("div");
      el.className = isMCP ? "acp-tool-card mcp" : "acp-tool-card";
      const head = document.createElement("div");
      head.className = "acp-tool-head";
      const titleEl = document.createElement("span");
      titleEl.className = "acp-tool-title";
      const badgeEl = document.createElement("span");
      badgeEl.className = "acp-pill";
      badgeEl.dataset.tone = "muted";
      head.append(titleEl, badgeEl);
      const detailEl = document.createElement("pre");
      detailEl.className = "acp-tool-detail mono";
      detailEl.hidden = true;
      el.append(head, detailEl);
      $("acp-timeline").append(el);
      card = { el, titleEl, badgeEl, detailEl, title, isMCP };
      toolCards.set(id, card);
    }

    if (update.title) card.title = String(update.title);
    if (isMCP) {
      card.isMCP = true;
      card.el.classList.add("mcp");
    }
    card.titleEl.textContent = card.isMCP ? `Mesh MCP · ${card.title}` : `${kind}: ${card.title}`;
    card.badgeEl.textContent = status;
    card.badgeEl.dataset.tone = status === "completed" ? "ok" : status === "failed" ? "err" : "muted";

    const detail = summarizeACPTool(update);
    if (detail) {
      card.detailEl.textContent = detail;
      card.detailEl.hidden = false;
    }
    scrollTimeline();
  }

  function renderPermissionsDock() {
    const dock = $("acp-permissions-dock");
    onPendingPermsChange(pendingPerms.size);
    if (pendingPerms.size === 0) {
      dock.hidden = true;
      dock.replaceChildren();
      return;
    }
    dock.hidden = false;
    const cards = [];
    for (const [key, entry] of pendingPerms.entries()) {
      const params = entry.msg.params || {};
      const toolCall = params.toolCall || {};
      const title = String(toolCall.title || params.title || "Tool execution requires approval");
      const detail = summarizeACPTool(toolCall);
      const rawOptions = Array.isArray(params.options) ? params.options.filter((opt) => opt && typeof opt === "object") : [];
      const options =
        rawOptions.length > 0
          ? rawOptions
          : [
              { optionId: "allow_once", name: "Allow once", kind: "allow_once" },
              { optionId: "reject_once", name: "Reject", kind: "reject_once" },
            ];

      const card = document.createElement("div");
      card.className = "acp-perm-card";
      card.dataset.rpcId = key;

      const head = document.createElement("div");
      head.className = "acp-perm-head";
      const tag = document.createElement("span");
      tag.className = "acp-perm-tag";
      tag.textContent = "Approval required";
      const pill = document.createElement("span");
      pill.className = "acp-pill";
      pill.dataset.tone = "warn";
      pill.textContent = "Held on host";
      head.append(tag, pill);
      card.append(head);

      const titleEl = document.createElement("p");
      titleEl.className = "acp-perm-title";
      titleEl.textContent = title;
      card.append(titleEl);

      if (detail) {
        const detailEl = document.createElement("pre");
        detailEl.className = "acp-perm-detail mono";
        detailEl.textContent = detail;
        card.append(detailEl);
      }

      const actions = document.createElement("div");
      actions.className = "acp-perm-actions";
      for (const opt of options) {
        const optId = String(opt?.optionId || "");
        const optLabel = String(opt?.name || optId);
        const isReject = /reject|deny|cancel/i.test(String(opt?.kind || "") + " " + optId + " " + optLabel);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = isReject ? "btn danger-soft" : "btn primary";
        btn.textContent = optLabel;
        btn.dataset.optionId = optId;
        btn.addEventListener("click", () => void resolvePermission(key, entry.rawId, optId, btn));
        actions.append(btn);
      }
      card.append(actions);
      cards.push(card);
    }
    dock.replaceChildren(...cards);
  }

  function renderSessionTabs() {
    const wrap = $("acp-session-tabs");
    const valid = sessions.filter((s) => s && typeof s === "object");
    if (valid.length === 0) {
      const empty = document.createElement("span");
      empty.className = "help";
      empty.textContent = "No sessions yet";
      wrap.replaceChildren(empty);
      return;
    }
    const buttons = valid.map((s) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.role = "tab";
      const isActive = s.sessionId === activeSessionId;
      btn.className = isActive ? "acp-session-tab active" : "acp-session-tab";
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
      const meta = s._meta?.agentmesh || {};
      const status = meta.status || "idle";
      btn.textContent = `${meta.agentId || "acp"} · ${String(s.sessionId).slice(0, 10)} (${status})`;
      btn.addEventListener("click", () => void attachSession(String(s.sessionId), false));
      return btn;
    });
    wrap.replaceChildren(...buttons);
  }

  /** @param {string} [pathAndQuery] */
  function endpointURL(pathAndQuery = "/acp") {
    if (!activePeerId || !activeService) {
      throw new Error("Connect to a remote ACP host first.");
    }
    if (sdk?.MeshSession?.meshURL) {
      return sdk.MeshSession.meshURL(activePeerId, `acp://${activeService}`, pathAndQuery);
    }
    const suffix = pathAndQuery.startsWith("/") ? pathAndQuery : `/${pathAndQuery}`;
    return `http://agentmesh.local/mesh/${encodeURIComponent(activePeerId)}/acp/${encodeURIComponent(activeService)}${suffix}`;
  }

  /** @param {Record<string, string>} [extra] */
  function authHeaders(extra = {}) {
    const headers = { ...extra };
    const code = pairCodeInput.value.trim() || memoryPairCode;
    if (code !== "") headers[PAIR_HEADER] = code;
    return headers;
  }

  /** @param {string} method @param {Record<string, unknown>} [params] */
  async function rpcCall(method, params = {}) {
    if (!meshFetch) throw new Error("Node is not online.");
    const id = `connect_${++rpcCounter}`;
    const resp = await meshFetch(endpointURL("/acp"), {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    const text = await resp.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    if (!resp.ok || parsed?.error) {
      const msg = parsed?.error?.message || text || `HTTP ${resp.status}`;
      const err = /** @type {Error & { status?: number }} */ (new Error(msg));
      err.status = resp.status;
      throw err;
    }
    return parsed?.result ?? {};
  }

  /** @param {string} key @param {unknown} rawId @param {string} optionId @param {HTMLButtonElement} btn */
  async function resolvePermission(key, rawId, optionId, btn) {
    if (!meshFetch) return;
    btn.disabled = true;
    try {
      const resp = await meshFetch(endpointURL("/acp"), {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: rawId,
          result: { outcome: { outcome: "selected", optionId } },
        }),
      });
      const text = await resp.text();
      if (!resp.ok) throw new Error(text || `HTTP ${resp.status}`);
      pendingPerms.delete(key);
      renderPermissionsDock();
      appendSystemLine(`Permission response sent (${optionId})`);
      setAlert("", "");
    } catch (err) {
      btn.disabled = false;
      setAlert("error", `Failed to send approval: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  /** @param {Record<string, any>} msg @param {number} seq */
  function handleSSEMessage(msg, seq) {
    if (seq > 0) setSeq(seq);
    if (msg.method === "session/request_permission" && msg.id !== undefined && msg.id !== null) {
      pendingPerms.set(String(msg.id), { rawId: msg.id, msg });
      renderPermissionsDock();
      setSessionStatus("waiting_permission");
      return;
    }
    if (msg.method === "$/cancel_request" && msg.params?.requestId !== undefined) {
      pendingPerms.delete(String(msg.params.requestId));
      renderPermissionsDock();
      return;
    }
    if (msg.method !== "session/update") return;
    const u = msg.params?.update || {};
    switch (u.sessionUpdate) {
      case "user_message_chunk":
        if (typeof u.content?.text === "string" && u.content.text !== "") appendUserMessage(u.content.text);
        break;
      case "agent_message_chunk":
        if (typeof u.content?.text === "string" && u.content.text !== "") appendAgentText(u.content.text);
        break;
      case "agent_thought_chunk":
        if (typeof u.content?.text === "string" && u.content.text !== "") appendAgentThought(u.content.text);
        break;
      case "tool_call":
      case "tool_call_update":
        upsertToolCard(u);
        break;
      case "plan":
        if (Array.isArray(u.entries) && u.entries.length > 0) {
          const lines = u.entries
            .filter((e) => e && typeof e.content === "string")
            .map((e) => "[" + (e.status || "pending") + "] " + e.content)
            .join("\n");
          if (lines) appendSystemLine(`Plan:\n${lines}`);
        }
        break;
      case "agentmesh_status": {
        const st = u._meta?.agentmesh?.status;
        if (typeof st === "string" && st !== "") setSessionStatus(st);
        break;
      }
      case "agentmesh_turn_complete": {
        const stopReason = u._meta?.agentmesh?.promptResult?.result?.stopReason || "end_turn";
        activeAgentBubble = undefined;
        activeThoughtEl = undefined;
        setSessionStatus("idle");
        appendSystemLine(`Turn complete (${stopReason})`);
        break;
      }
    }
  }

  /** @param {string} sessionId @param {number} afterSeq @param {boolean} isReconnect */
  async function openSSE(sessionId, afterSeq, isReconnect) {
    stopSSE();
    if (!meshFetch || session === undefined) return;
    const controller = (sseAbort = new AbortController());
    const { signal } = controller;

    const url = endpointURL(`/acp?sessionId=${encodeURIComponent(sessionId)}&afterSeq=${afterSeq}`);
    const resp = await meshFetch(url, {
      method: "GET",
      headers: authHeaders({ accept: "text/event-stream" }),
      signal,
    });
    if (!resp.ok || !resp.body) {
      throw new Error(`Event stream refused (HTTP ${resp.status})`);
    }
    sseLive = true;
    sseRetryAttempt = 0;

    let replayed = 0;
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    (async () => {
      try {
        while (!signal.aborted) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const parsed = parseSSEBuffer(buffer);
          buffer = parsed.rest;
          for (const ev of parsed.events) {
            if (isReconnect) replayed++;
            let msg;
            try {
              msg = JSON.parse(ev.data);
            } catch {
              continue;
            }
            handleSSEMessage(msg, ev.id);
          }
        }
      } catch (err) {
        if (!signal.aborted) {
          console.warn("[agentmesh-app] ACP SSE stream interrupted", err);
        }
      } finally {
        if (isReconnect && replayed > 0) {
          console.info(`[agentmesh-app] ACP replayed ${replayed} event(s) for ${sessionId}`);
        }
        if (sseAbort === controller) {
          sseLive = false;
          sseAbort = undefined;
          if (!signal.aborted && session !== undefined && activeSessionId === sessionId) {
            scheduleSSEReconnect(sessionId);
          }
        }
      }
    })();
  }

  /** @param {string} sessionId */
  function scheduleSSEReconnect(sessionId) {
    clearTimeout(sseRetryTimer);
    const delay = Math.min(SSE_RETRY_MAX_MS, SSE_RETRY_BASE_MS * 2 ** sseRetryAttempt);
    sseRetryAttempt++;
    sseRetryTimer = setTimeout(() => {
      if (session === undefined || activeSessionId !== sessionId) return;
      openSSE(sessionId, activeLastSeq, true).catch((err) => {
        console.warn("[agentmesh-app] ACP SSE reconnect failed", err);
        if (session !== undefined && activeSessionId === sessionId) {
          scheduleSSEReconnect(sessionId);
        }
      });
    }, delay);
  }

  /** @param {string} sessionId @param {boolean} isReconnect */
  async function attachSession(sessionId, isReconnect) {
    activeSessionId = sessionId;
    activeLastSeq = 0;
    $("acp-seq-badge").textContent = "seq 0";
    pendingPerms.clear();
    renderPermissionsDock();
    clearTimeline();
    renderSessionTabs();
    writeSaved(activePeerId, activeService, sessionId);
    syncAvailability();

    try {
      const loaded = await rpcCall("session/load", { sessionId });
      const meta = loaded._meta?.agentmesh?.session || {};
      setSessionStatus(typeof meta.status === "string" ? meta.status : "idle");
      await openSSE(sessionId, 0, isReconnect);
    } catch (err) {
      setAlert("error", `Could not attach to session: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function refreshSessions() {
    const res = await rpcCall("session/list", {});
    sessions = Array.isArray(res.sessions) ? res.sessions.filter((s) => s && typeof s === "object") : [];
    renderSessionTabs();
    return sessions;
  }

  /** @param {{ peerId: string }[]} providers @param {string} serviceName */
  function renderDiscovered(providers, serviceName) {
    const box = $("acp-discovered");
    if (providers.length === 0) {
      box.hidden = true;
      box.replaceChildren();
      return;
    }
    box.hidden = false;
    const label = document.createElement("span");
    label.className = "help";
    label.textContent = providers.length === 1 ? "Discovered ACP host:" : "Select an ACP host:";
    const chips = providers.map((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "acp-peer-chip mono";
      const shortId = p.peerId.length > 16 ? `${p.peerId.slice(0, 8)}…${p.peerId.slice(-6)}` : p.peerId;
      btn.textContent = `${shortId}/${serviceName}`;
      btn.title = `${p.peerId}/${serviceName}`;
      btn.addEventListener("click", () => {
        targetInput.value = `${p.peerId}/${serviceName}`;
        box.hidden = true;
        void connect();
      });
      return btn;
    });
    box.replaceChildren(label, ...chips);
  }

  async function discoverHosts() {
    if (session === undefined) return;
    setAlert("", "");
    const raw = targetInput.value.trim();
    const parsed = raw ? parseACPTarget(raw) : undefined;
    const serviceName = parsed && !("error" in parsed) ? parsed.service : "devbox";
    $("acp-discover-btn").toggleAttribute("disabled", true);
    try {
      let providers = await session.discover("acp", serviceName);
      if (providers.length === 0) {
        providers = await session.discover("acp");
      }
      if (providers.length === 0) {
        renderDiscovered([], serviceName);
        setAlert("info", `No ACP host found advertising acp://${serviceName} on this mesh.`);
        return;
      }
      renderDiscovered(providers, serviceName);
      if (providers.length === 1 && !targetInput.value.trim()) {
        targetInput.value = `${providers[0].peerId}/${serviceName}`;
      }
    } catch (err) {
      setAlert("error", `Discovery failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      syncAvailability();
    }
  }

  /** @param {string} [desiredSessionId] */
  async function connect(desiredSessionId = "") {
    if (session === undefined || connecting) return;
    const parsed = parseACPTarget(targetInput.value);
    if ("error" in parsed) {
      setAlert("error", parsed.error);
      return;
    }

    connecting = true;
    setAlert("", "");
    setAuthBadge("warn", "Connecting…");
    syncAvailability();

    try {
      let peerId = parsed.peerId;
      const service = parsed.service;
      if (peerId === "") {
        const providers = await session.discover("acp", service);
        if (providers.length === 0) {
          throw new Error(`No peer is advertising acp://${service} on this mesh.`);
        }
        if (providers.length > 1) {
          renderDiscovered(providers, service);
          setAuthBadge("muted", "Choose host");
          setAlert("info", `Multiple peers advertise acp://${service}. Tap a host above to connect.`);
          return;
        }
        peerId = providers[0].peerId;
        targetInput.value = `${peerId}/${service}`;
      }

      if (Array.isArray(session.policyRules) && session.policyRules.length === 0) {
        await session.syncPolicy().catch(() => {});
      }

      activePeerId = peerId;
      activeService = service;

      const res = await rpcCall("initialize", {
        protocolVersion: 1,
        clientInfo: { name: "agentmesh-connect-webapp", version: "0.1.0" },
      });

      // Clear any one-time pair code immediately once the supervisor accepts our PeerID.
      memoryPairCode = "";
      pairCodeInput.value = "";
      pendingLink = undefined;

      hostInfo = res._meta?.agentmesh || {};
      connected = true;
      setAuthBadge("ok", hostInfo.pairCodeRequired ? "Paired" : "Connected");

      $("acp-host-service").textContent = `acp://${hostInfo.serviceName || service}`;
      $("acp-host-root").textContent = (Array.isArray(hostInfo.allowedRoots) && hostInfo.allowedRoots[0]) || "/";
      $("acp-host-gateway").textContent = String(hostInfo.gatewayMode || "default");

      const allAgents = Array.isArray(hostInfo.agents) ? hostInfo.agents.filter((a) => a && typeof a === "object") : [];
      const detected = allAgents.filter((a) => a.detected);
      const choices = detected.length > 0 ? detected : allAgents;
      agentSelect.replaceChildren(
        ...choices.map((a) => {
          const opt = document.createElement("option");
          opt.value = String(a.id || "");
          opt.textContent = `${a.name || a.id} (${a.id})${a.detected ? "" : " [not found]"}`;
          return opt;
        }),
      );

      $("acp-connect-form").hidden = true;
      $("acp-discovered").hidden = true;
      $("acp-host-strip").hidden = false;
      $("acp-toggle-connect").hidden = false;
      $("acp-workspace").hidden = false;

      const list = await refreshSessions();
      const targetSession =
        desiredSessionId ||
        (list.find((s) => s && s._meta?.agentmesh?.status === "waiting_permission")?.sessionId ??
          list.find((s) => s && s._meta?.agentmesh?.status === "running")?.sessionId ??
          "");

      writeSaved(activePeerId, activeService, targetSession);
      if (targetSession) {
        await attachSession(String(targetSession), desiredSessionId !== "");
      } else {
        activeSessionId = "";
        clearTimeline();
        setSessionStatus("idle");
      }
    } catch (err) {
      connected = false;
      const status = /** @type {{ status?: number }} */ (err)?.status;
      setAuthBadge("err", status ? `Refused (${status})` : "Failed");
      $("acp-connect-form").hidden = false;
      const msg = err instanceof Error ? err.message : String(err);
      setAlert(
        "error",
        status === 403
          ? `Host refused connection (403): ${msg}. Scan a fresh QR from agentmesh-node pair or enter a pair code.`
          : `Could not connect: ${msg}`,
      );
    } finally {
      connecting = false;
      syncAvailability();
    }
  }

  async function createSession() {
    if (!connected || session === undefined) return;
    const agentId = agentSelect.value || "";
    const cwd = (Array.isArray(hostInfo?.allowedRoots) && hostInfo.allowedRoots[0]) || "";
    $("acp-new-session").toggleAttribute("disabled", true);
    setAlert("", "");
    try {
      const res = await rpcCall("session/new", {
        cwd,
        ...(agentId ? { _meta: { agentId } } : {}),
      });
      const sid = String(res.sessionId || "");
      await refreshSessions();
      if (sid) await attachSession(sid, false);
    } catch (err) {
      setAlert("error", `Could not start session: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      syncAvailability();
    }
  }

  async function sendPrompt() {
    const text = promptInput.value.trim();
    if (!text || !activeSessionId || !connected) return;
    promptInput.value = "";
    $("acp-send-btn").toggleAttribute("disabled", true);
    setSessionStatus("running");
    setAlert("", "");
    try {
      await rpcCall("session/prompt", {
        sessionId: activeSessionId,
        prompt: [{ type: "text", text }],
      });
    } catch (err) {
      setAlert("error", `Prompt failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      syncAvailability();
    }
  }

  async function cancelTurn() {
    if (!activeSessionId || !connected) return;
    try {
      await rpcCall("session/cancel", { sessionId: activeSessionId });
      appendSystemLine("Sent cancel request to host.");
    } catch (err) {
      setAlert("error", `Cancel failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // Event bindings.
  $("acp-connect-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void connect();
  });
  $("acp-discover-btn").addEventListener("click", () => void discoverHosts());
  $("acp-toggle-connect").addEventListener("click", () => {
    $("acp-connect-form").hidden = !$("acp-connect-form").hidden;
  });
  $("acp-new-session").addEventListener("click", () => void createSession());
  $("acp-refresh-sessions").addEventListener("click", () => void refreshSessions().catch((err) => setAlert("error", err instanceof Error ? err.message : String(err))));
  $("acp-cancel-turn").addEventListener("click", () => void cancelTurn());
  $("acp-prompt-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void sendPrompt();
  });
  promptInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void sendPrompt();
    }
  });

  syncAvailability();

  return {
    /**
     * Applies a parsed #acp=... deep link from the URL fragment.
     * Pair code stays strictly in memory and is never persisted.
     * @param {ACPDeepLink} link
     */
    applyDeepLink(link) {
      pendingLink = link;
      memoryPairCode = link.pairCode || "";
      targetInput.value = formatTarget(link.peerId, link.service);
      pairCodeInput.value = "";
      $("acp-connect-form").hidden = false;
      if (session !== undefined) {
        void connect(link.sessionId);
      }
    },

    /** Persists only non-secret target metadata before an OIDC redirect so the tab resumes on return. */
    savePendingForSignIn() {
      if (!pendingLink) return;
      try {
        sessionStorage.setItem(
          ACP_PENDING_KEY,
          JSON.stringify({ peerId: pendingLink.peerId, service: pendingLink.service, sessionId: pendingLink.sessionId }),
        );
      } catch {
        // Ignore storage errors.
      }
    },

    /** Restores non-secret target metadata after an OIDC redirect, returning true if one was present. */
    restorePendingFromSignIn() {
      try {
        const raw = JSON.parse(sessionStorage.getItem(ACP_PENDING_KEY) ?? "null");
        sessionStorage.removeItem(ACP_PENDING_KEY);
        if (!raw || typeof raw.service !== "string" || raw.service === "") return false;
        pendingLink = {
          peerId: typeof raw.peerId === "string" ? raw.peerId : "",
          service: raw.service,
          sessionId: typeof raw.sessionId === "string" ? raw.sessionId : "",
          pairCode: "",
        };
        targetInput.value = formatTarget(pendingLink.peerId, pendingLink.service);
        return true;
      } catch {
        return false;
      }
    },

    /** True when the browser has a saved remote ACP host/session to resume on reload. */
    hasSavedTarget() {
      return pendingLink !== undefined || readSaved() !== undefined;
    },

    /** Updates the live MeshSession when the node enters or leaves online state. */
    setSession(nextSession, sdkRef) {
      stopSSE();
      session = nextSession;
      if (sdkRef !== undefined) sdk = sdkRef;
      meshFetch = nextSession !== undefined ? nextSession.fetch() : undefined;
      if (nextSession === undefined) {
        connected = false;
        setAuthBadge("muted", "Offline");
        syncAvailability();
        return;
      }
      syncAvailability();
      if (pendingLink !== undefined) {
        const link = pendingLink;
        targetInput.value = formatTarget(link.peerId, link.service);
        void connect(link.sessionId);
        return;
      }
      const saved = readSaved();
      if (saved !== undefined) {
        targetInput.value = formatTarget(saved.peerId, saved.service);
        void connect(saved.sessionId);
      }
    },

    /** Re-establishes a dropped SSE stream when a phone unlocks or returns to the tab. */
    onWake() {
      if (session === undefined || !connected || !activeSessionId || sseLive) return;
      openSSE(activeSessionId, activeLastSeq, true).catch((err) => {
        console.warn("[agentmesh-app] ACP wake reconnect failed", err);
        scheduleSSEReconnect(activeSessionId);
      });
    },

    /** Clears all in-memory and saved ACP state on unenroll/reset. */
    reset() {
      stopSSE();
      session = undefined;
      meshFetch = undefined;
      connected = false;
      connecting = false;
      activePeerId = "";
      activeService = "";
      activeSessionId = "";
      activeLastSeq = 0;
      memoryPairCode = "";
      pendingLink = undefined;
      hostInfo = undefined;
      sessions = [];
      pendingPerms.clear();
      renderPermissionsDock();
      writeSaved("", "", "");
      try {
        sessionStorage.removeItem(ACP_PENDING_KEY);
      } catch {
        // Ignore.
      }
      targetInput.value = "";
      pairCodeInput.value = "";
      promptInput.value = "";
      $("acp-connect-form").hidden = false;
      $("acp-host-strip").hidden = true;
      $("acp-toggle-connect").hidden = true;
      $("acp-workspace").hidden = true;
      $("acp-discovered").hidden = true;
      setAuthBadge("muted", "Disconnected");
      setAlert("", "");
      clearTimeline();
      syncAvailability();
    },
  };
}
