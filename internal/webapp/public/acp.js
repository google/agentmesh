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

// Mobile-first ACP remote coding-agent steering controller for Agent Mesh Connect.
// Strict CSP compliance: network strings reach the DOM via textContent only.

import {
  applyACPEventToState,
  computeACPPendingBadge,
  createACPTimelineState,
  parseACPSlashCommand,
} from "./model.js";

const SEQ_STORAGE_PREFIX = "agentmesh-app.acp.seq.";
const PENDING_LINK_KEY = "agentmesh-app.acp.pendingLink";
const RECENT_BOXES_KEY = "agentmesh-app.acp.recentBoxes";
const $ = (id) => /** @type {HTMLElement} */ (document.getElementById(id));

const STATUS_LABEL = {
  0: "Unknown",
  1: "Starting",
  2: "Idle",
  3: "Running",
  4: "Needs approval",
  5: "Exited",
  6: "Error",
};

const GATEWAY_MODE_ENUM = {
  public: 1,
  mesh: 2,
  both: 3,
  offline: 4,
};

const GATEWAY_MODE_NAME = {
  1: "public",
  2: "mesh",
  3: "both",
  4: "offline",
};

/**
 * @param {{
 *   getSession: () => any,
 *   onSelectAgentsTab: () => void,
 *   onPendingCountChange: (count: number) => void,
 * }} hooks
 */
export function createACPController({ getSession, onSelectAgentsTab, onPendingCountChange }) {
  /** @type {{ peerId: string, serviceName: string, sessionId?: string, pairCode?: string } | undefined} */
  let pendingDeepLink = loadPendingDeepLink();
  /** @type {{ peerId: string, serviceName: string, sessionId?: string } | undefined} */
  let lastTarget;
  /** @type {Array<{ peerId: string, serviceName: string, label?: string }>} */
  let discoveredBoxes = loadRecentBoxes();
  /** @type {any} */
  let client;
  /** @type {any} */
  let boxInfo;
  /** @type {string} */
  let activeSessionId = "";
  /** @type {(() => void) | undefined} */
  let unsubscribe;
  let timelineState = createACPTimelineState();
  let busyMessage = "";
  let errorMessage = "";
  let connecting = false;
  let replaying = false;
  const decoder = new TextDecoder();

  function loadPendingDeepLink() {
    try {
      const raw = sessionStorage.getItem(PENDING_LINK_KEY);
      if (!raw) return undefined;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.peerId === "string" && typeof parsed.serviceName === "string") {
        return parsed;
      }
    } catch {
      // sessionStorage unavailable
    }
    return undefined;
  }

  function savePendingDeepLink(link) {
    pendingDeepLink = link;
    try {
      if (link) {
        sessionStorage.setItem(PENDING_LINK_KEY, JSON.stringify(link));
      } else {
        sessionStorage.removeItem(PENDING_LINK_KEY);
      }
    } catch {
      // ignore
    }
  }

  function loadRecentBoxes() {
    try {
      const raw = localStorage.getItem(RECENT_BOXES_KEY);
      if (!raw) return [];
      const arr = JSON.parse(raw);
      return Array.isArray(arr)
        ? arr.filter((x) => x && typeof x.peerId === "string" && typeof x.serviceName === "string").slice(0, 8)
        : [];
    } catch {
      return [];
    }
  }

  function rememberBox(peerId, serviceName, hostname) {
    const filtered = discoveredBoxes.filter((b) => !(b.peerId === peerId && b.serviceName === serviceName));
    discoveredBoxes = [{ peerId, serviceName, label: hostname ? `${serviceName} (${hostname})` : serviceName }, ...filtered].slice(0, 8);
    try {
      localStorage.setItem(RECENT_BOXES_KEY, JSON.stringify(discoveredBoxes));
    } catch {
      // ignore
    }
  }

  function readLastSeq(sessionId) {
    try {
      const v = sessionStorage.getItem(SEQ_STORAGE_PREFIX + sessionId);
      return v ? BigInt(v) : 0n;
    } catch {
      return 0n;
    }
  }

  function writeLastSeq(sessionId, seq) {
    try {
      sessionStorage.setItem(SEQ_STORAGE_PREFIX + sessionId, String(seq));
    } catch {
      // sessionStorage may be unavailable in restricted contexts.
    }
  }

  function clearTimelineFor(sessionId) {
    timelineState = createACPTimelineState();
    activeSessionId = sessionId;
    onPendingCountChange(computeACPPendingBadge(activeSessionId, timelineState.pendingPerms, boxInfo?.sessions));
  }

  function setStatus(busy, err = "") {
    busyMessage = busy;
    errorMessage = err;
    renderStatus();
  }

  function updateBadge() {
    onPendingCountChange(computeACPPendingBadge(activeSessionId, timelineState.pendingPerms, boxInfo?.sessions));
  }

  async function disconnectClient(preserveLastTarget = false) {
    unsubscribe?.();
    unsubscribe = undefined;
    const old = client;
    client = undefined;
    boxInfo = undefined;
    if (!preserveLastTarget) {
      lastTarget = undefined;
    }
    clearTimelineFor("");
    await old?.close?.().catch(() => {});
    updateBadge();
    renderAll();
  }

  async function discoverBoxes() {
    const sess = getSession();
    if (!sess) {
      setStatus("", "Go online on the Dashboard tab first.");
      return;
    }
    setStatus("Discovering ACP dev boxes on the mesh…");
    try {
      const providers = await sess.discover("acp");
      const resolved = [];
      for (const p of providers) {
        let added = false;
        try {
          const res = await sess.callTool(p.peerId, "", "list_local_services", { type: "acp" });
          const text = res?.content?.[0]?.text;
          if (text) {
            const svcs = JSON.parse(text);
            if (Array.isArray(svcs)) {
              for (const svc of svcs) {
                if (svc?.name) {
                  resolved.push({ peerId: p.peerId, serviceName: String(svc.name), label: `acp://${svc.name}` });
                  added = true;
                }
              }
            }
          }
        } catch {
          // Catalog probe may be denied by policy; still surface the peer ID.
        }
        if (!added) {
          resolved.push({ peerId: p.peerId, serviceName: "", label: shortPeer(p.peerId) });
        }
      }
      // Merge with recent boxes (preserving remembered service names for matched peers).
      const merged = [...resolved];
      for (const recent of loadRecentBoxes()) {
        if (!merged.some((b) => b.peerId === recent.peerId && b.serviceName === recent.serviceName)) {
          merged.push(recent);
        }
      }
      discoveredBoxes = merged.slice(0, 12);
      renderDiscoveredBoxes();
      setStatus("");
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  /** @param {string} peerId @param {string} serviceName @param {string} [pairCode] @param {string} [autoSessionId] @param {bigint} [reconnectAfterSeq] */
  async function connectToBox(peerId, serviceName, pairCode = "", autoSessionId = "", reconnectAfterSeq) {
    const sess = getSession();
    if (!sess) {
      lastTarget = { peerId, serviceName, sessionId: autoSessionId || undefined };
      setStatus("Waiting for mesh connection…");
      return;
    }
    if (connecting) return;
    connecting = true;
    setStatus(`Connecting to acp://${serviceName}…`);
    try {
      await disconnectClient(true);
      const target = serviceName.startsWith("acp://") ? serviceName : `acp://${serviceName}`;
      client = await sess.openACP(peerId, target, pairCode ? { pairCode } : {});
      boxInfo = await client.getInfo();
      const resolvedSvc = boxInfo.serviceName || serviceName.replace(/^acp:\/\//, "");
      lastTarget = { peerId, serviceName: resolvedSvc, sessionId: autoSessionId || undefined };
      rememberBox(peerId, resolvedSvc, boxInfo.hostname);

      const peerInput = /** @type {HTMLInputElement} */ ($("acp-target-input"));
      peerInput.value = `${peerId}/${resolvedSvc}`;
      // Clear pair-code input once successfully authenticated so secrets don't linger in DOM.
      const pairInput = /** @type {HTMLInputElement} */ ($("acp-pair-code-input"));
      pairInput.value = "";

      updateBadge();
      populateNewSessionForm();
      renderAll();
      setStatus("");

      if (autoSessionId) {
        await attachSession(autoSessionId, reconnectAfterSeq ?? 0n);
      } else if (boxInfo.sessions?.length > 0) {
        const urgent = boxInfo.sessions.find((s) => (s.pendingPermissions?.length ?? 0) > 0);
        if (urgent) {
          await attachSession(urgent.sessionId, 0n);
        }
      }
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    } finally {
      connecting = false;
      renderAll();
    }
  }

  async function refreshBoxInfo() {
    if (!client) return;
    try {
      boxInfo = await client.getInfo();
      updateBadge();
      populateNewSessionForm();
      renderBoxCard();
      renderSessionHeader();
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  function populateNewSessionForm() {
    const agentSel = /** @type {HTMLSelectElement} */ ($("acp-agent-select"));
    const cwdInput = /** @type {HTMLInputElement} */ ($("acp-cwd-input"));
    const rootsList = $("acp-roots-datalist");
    const wsChips = $("acp-workspace-chips");
    if (!boxInfo) return;

    const prevAgent = agentSel.value;
    agentSel.replaceChildren();
    const agents = boxInfo.agents ?? [];
    for (const a of agents) {
      const opt = document.createElement("option");
      opt.value = a.id;
      opt.textContent = a.detected ? `${a.name || a.id} (${a.id})` : `${a.name || a.id} (not installed)`;
      opt.disabled = !a.detected;
      agentSel.append(opt);
    }
    if (prevAgent && agents.some((a) => a.id === prevAgent && a.detected)) {
      agentSel.value = prevAgent;
    } else {
      const firstReady = agents.find((a) => a.detected);
      if (firstReady) agentSel.value = firstReady.id;
    }

    const roots = boxInfo.allowedRoots ?? [];
    const workspaces = Array.isArray(boxInfo.workspaces) && boxInfo.workspaces.length > 0 ? boxInfo.workspaces : roots;
    rootsList.replaceChildren();
    for (const r of workspaces) {
      const opt = document.createElement("option");
      opt.value = r;
      rootsList.append(opt);
    }

    // Mobile-friendly tappable folder chips so users don't type Linux paths on phones.
    wsChips.replaceChildren();
    wsChips.hidden = workspaces.length === 0;
    for (const ws of workspaces.slice(0, 12)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn quiet acp-chip mono";
      btn.textContent = shortPathTail(ws);
      btn.title = ws;
      btn.addEventListener("click", () => {
        cwdInput.value = ws;
      });
      wsChips.append(btn);
    }

    if (!cwdInput.value.trim() && workspaces.length > 0) {
      cwdInput.value = workspaces[0];
    }
  }

  async function attachSession(sessionId, explicitAfterSeq) {
    if (!client) return;
    unsubscribe?.();
    unsubscribe = undefined;
    const afterSeq = explicitAfterSeq !== undefined ? explicitAfterSeq : 0n;
    if (afterSeq === 0n) {
      clearTimelineFor(sessionId);
    } else {
      activeSessionId = sessionId;
    }
    if (lastTarget) {
      lastTarget.sessionId = sessionId;
    }
    setStatus("Attaching and replaying buffered updates…");
    replaying = true;
    try {
      const handle = await client.attachSession(sessionId, afterSeq, (ev) => handleACPEvent(ev));
      unsubscribe = handle.unsubscribe;
      if (handle.session?.pendingPermissions) {
        timelineState.pendingPerms.clear();
        for (const perm of handle.session.pendingPermissions) {
          timelineState.pendingPerms.set(perm.permissionId, perm);
        }
      }
      if (handle.replayedThroughSeq && handle.replayedThroughSeq > timelineState.lastSeq) {
        timelineState.lastSeq = handle.replayedThroughSeq;
      }
      writeLastSeq(sessionId, timelineState.lastSeq);
      updateBadge();
      replaying = false;
      setStatus("");
      renderSessionCard();
      await refreshBoxInfo();
    } catch (err) {
      replaying = false;
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  function handleACPEvent(ev) {
    const delta = applyACPEventToState(timelineState, ev, decoder);
    if (timelineState.lastSeq > 0n) {
      writeLastSeq(activeSessionId, timelineState.lastSeq);
    }
    if (delta.permissionsChanged) {
      updateBadge();
      renderPermissions();
    }
    if (delta.changed) {
      renderTimeline(delta.lastItemUpdatedInPlace);
    }
    // Suppress refresh storms while historical replay is draining.
    if (delta.needsBoxRefresh && !replaying) {
      void refreshBoxInfo();
    }
  }

  async function spawnSession(event) {
    event.preventDefault();
    if (!client) return;
    const agentId = /** @type {HTMLSelectElement} */ ($("acp-agent-select")).value;
    const cwd = /** @type {HTMLInputElement} */ ($("acp-cwd-input")).value.trim();
    if (!cwd) {
      setStatus("", "Enter or tap a repository directory inside the box's allowed roots.");
      return;
    }
    setStatus(`Starting ${agentId || "agent"} in ${cwd}…`);
    try {
      const res = await client.createSession({ agentId, cwd });
      await refreshBoxInfo();
      if (res.session?.sessionId) {
        await attachSession(res.session.sessionId, 0n);
      }
      setStatus("");
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  function appendLocalMeta(text) {
    timelineState.items.push({
      id: `local_${Date.now()}_${Math.random()}`,
      kind: "meta",
      seq: Number(timelineState.lastSeq),
      text,
    });
    renderTimeline(false);
  }

  async function submitPrompt(event) {
    event.preventDefault();
    if (!client || !activeSessionId) return;
    const input = /** @type {HTMLTextAreaElement} */ ($("acp-prompt-input"));
    const text = input.value.trim();
    if (!text) return;

    const slash = parseACPSlashCommand(text);
    if (slash) {
      input.value = "";
      if (slash.kind === "error") {
        setStatus("", slash.message);
        return;
      }
      if (slash.kind === "help") {
        appendLocalMeta(
          "Commands: /mode mesh|public|both|offline  |  /model auto | <provider>[:<model>]  |  /usage [24h]  |  /help",
        );
        return;
      }
      if (slash.kind === "models") {
        const provs = (boxInfo?.gatewayProviders ?? []).join(", ") || "(none)";
        const mesh = (boxInfo?.meshModels ?? []).join(", ") || "(none)";
        appendLocalMeta(`Providers: ${provs}  |  Mesh models: ${mesh}`);
        return;
      }
      if (slash.kind === "usage") {
        setStatus(`Loading ${slash.window} gateway usage…`);
        try {
          const stats = await client.getUsage(slash.window);
          const t = stats?.totals;
          const reqs = Number(t?.requests ?? 0);
          const inTok = Number(t?.inputTokens ?? 0);
          const outTok = Number(t?.outputTokens ?? 0);
          const cost = Number(t?.estimatedCostUsd ?? 0).toFixed(4);
          appendLocalMeta(`Usage (${slash.window}): ${reqs} reqs · ${inTok} in / ${outTok} out tokens · $${cost} est.`);
          setStatus("");
        } catch (err) {
          setStatus("", err instanceof Error ? err.message : String(err));
        }
        return;
      }
      setStatus("Updating session LLM gateway route…");
      try {
        await client.setRoute({
          sessionId: activeSessionId,
          mode: slash.mode ? GATEWAY_MODE_ENUM[slash.mode] : 0,
          activeProvider: slash.activeProvider ?? "",
          activeModel: slash.activeModel ?? "",
          clearOverride: Boolean(slash.clearOverride),
        });
        appendLocalMeta(
          slash.clearOverride
            ? "Gateway route reset to automatic"
            : `Gateway route updated (${[slash.mode, slash.activeProvider, slash.activeModel].filter(Boolean).join(" / ")})`,
        );
        await refreshBoxInfo();
        setStatus("");
      } catch (err) {
        setStatus("", err instanceof Error ? err.message : String(err));
      }
      return;
    }

    input.value = "";
    setStatus("Prompt sent — agent is working…");
    // Fire prompt without locking composer so user can steer, cancel, or approve permissions.
    void client
      .sendPrompt(activeSessionId, text)
      .then(() => setStatus(""))
      .catch((err) => {
        setStatus("", err instanceof Error ? err.message : String(err));
      });
  }

  async function resolvePermission(permId, optionId, cancelled) {
    if (!client || !activeSessionId) return;
    setStatus(cancelled ? "Cancelling permission…" : "Sending approval…");
    try {
      await client.resolvePermission(activeSessionId, permId, optionId, cancelled);
      timelineState.pendingPerms.delete(permId);
      updateBadge();
      renderPermissions();
      setStatus("");
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  async function cancelTurn() {
    if (!client || !activeSessionId) return;
    setStatus("Cancelling current turn…");
    try {
      await client.cancelTurn(activeSessionId);
      setStatus("");
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  async function closeActiveSession() {
    if (!client || !activeSessionId) return;
    setStatus("Closing session…");
    try {
      await client.closeSession(activeSessionId);
      unsubscribe?.();
      unsubscribe = undefined;
      clearTimelineFor("");
      if (lastTarget) lastTarget.sessionId = undefined;
      await refreshBoxInfo();
      renderSessionCard();
      setStatus("");
    } catch (err) {
      setStatus("", err instanceof Error ? err.message : String(err));
    }
  }

  function renderStatus() {
    const busyEl = $("acp-busy");
    busyEl.hidden = !busyMessage;
    busyEl.textContent = busyMessage;

    const errEl = $("acp-error");
    errEl.hidden = !errorMessage;
    errEl.textContent = errorMessage;
  }

  function renderDeepLinkBanner() {
    const banner = $("acp-deeplink-banner");
    const online = Boolean(getSession());
    banner.hidden = !online || !pendingDeepLink;
    if (!pendingDeepLink) return;
    const text = $("acp-deeplink-text");
    const detail = pendingDeepLink.sessionId
      ? `acp://${pendingDeepLink.serviceName} (peer ${shortPeer(pendingDeepLink.peerId)}, session ${pendingDeepLink.sessionId})`
      : `acp://${pendingDeepLink.serviceName} (peer ${shortPeer(pendingDeepLink.peerId)})`;
    text.textContent = `A pairing link requested connecting to ${detail}. Confirm this is your dev box before sending your mesh identity.`;
  }

  function renderDiscoveredBoxes() {
    const discList = $("acp-discovered-list");
    const discEmpty = $("acp-discovered-empty");
    discList.replaceChildren();
    discEmpty.hidden = discoveredBoxes.length > 0;
    for (const box of discoveredBoxes) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn secondary acp-chip mono";
      btn.textContent = box.label || (box.serviceName ? `${box.serviceName} (${shortPeer(box.peerId)})` : shortPeer(box.peerId));
      btn.addEventListener("click", () => {
        const input = /** @type {HTMLInputElement} */ ($("acp-target-input"));
        input.value = box.serviceName ? `${box.peerId}/${box.serviceName}` : `${box.peerId}/`;
        input.focus();
      });
      discList.append(btn);
    }
  }

  function renderBoxCard() {
    const boxCard = $("acp-box-card");
    boxCard.hidden = !boxInfo;
    if (!boxInfo) return;

    $("acp-box-title").textContent = `${boxInfo.hostname || boxInfo.serviceName} (acp://${boxInfo.serviceName})`;
    const modeName = GATEWAY_MODE_NAME[boxInfo.gatewayMode] || "auto";
    const provs = (boxInfo.gatewayProviders ?? []).join(", ");
    const meshModels = (boxInfo.meshModels ?? []).length;
    const metaParts = [`Gateway: ${modeName}`, `Transport: ${client?.mode || ""}`];
    if (provs) metaParts.push(`Providers: ${provs}`);
    if (meshModels > 0) metaParts.push(`Mesh models: ${meshModels}`);
    $("acp-box-meta").textContent = metaParts.join(" · ");

    const sessList = $("acp-sessions-list");
    const sessEmpty = $("acp-sessions-empty");
    sessList.replaceChildren();
    const sessions = boxInfo.sessions ?? [];
    sessEmpty.hidden = sessions.length > 0;
    for (const s of sessions) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = s.sessionId === activeSessionId ? "acp-session-item active" : "acp-session-item";
      const top = document.createElement("div");
      top.className = "acp-session-top";
      const title = document.createElement("strong");
      title.textContent = s.title || `${s.agentId} · ${s.sessionId}`;
      const pill = document.createElement("span");
      const hasPerms = (s.pendingPermissions?.length ?? 0) > 0;
      pill.className = hasPerms ? "acp-pill warn" : s.status === 3 ? "acp-pill live" : "acp-pill";
      pill.textContent = hasPerms ? `${s.pendingPermissions.length} approval` : (STATUS_LABEL[s.status] || "Unknown");
      top.append(title, pill);

      const sub = document.createElement("span");
      sub.className = "acp-session-sub mono";
      const routeBits = [GATEWAY_MODE_NAME[s.gatewayMode], s.activeProvider, s.activeModel].filter(Boolean).join("/");
      const errBit = s.errorMessage ? ` · ${s.errorMessage}` : "";
      sub.textContent = `${s.cwd}${routeBits ? " · " + routeBits : ""}${errBit}`;

      item.append(top, sub);
      item.addEventListener("click", () => {
        void attachSession(s.sessionId, 0n);
      });
      sessList.append(item);
    }
  }

  function renderSessionHeader() {
    const sessCard = $("acp-session-card");
    sessCard.hidden = !activeSessionId;
    if (!activeSessionId) return;
    const cur = (boxInfo?.sessions ?? []).find((s) => s.sessionId === activeSessionId);
    $("acp-session-heading").textContent = cur?.title || activeSessionId;
    const errSuffix = cur?.errorMessage ? ` · ${cur.errorMessage}` : "";
    $("acp-session-subhead").textContent = cur
      ? `${cur.agentId} · ${STATUS_LABEL[cur.status] || ""} · seq ${timelineState.lastSeq}${errSuffix}`
      : `${activeSessionId} · seq ${timelineState.lastSeq}`;
  }

  function renderPermissions() {
    const permBox = $("acp-permissions");
    permBox.replaceChildren();
    permBox.hidden = timelineState.pendingPerms.size === 0;
    for (const perm of timelineState.pendingPerms.values()) {
      const card = document.createElement("div");
      card.className = "acp-perm-card";
      const h = document.createElement("div");
      h.className = "acp-msg-title";
      h.textContent = `Approval required: ${perm.title || "Agent action"}`;
      card.append(h);

      if (perm.toolCallJson) {
        appendToolCallPreview(card, perm.toolCallJson);
      }

      const actions = document.createElement("div");
      actions.className = "acp-perm-actions";
      let options = [];
      try {
        options = perm.optionsJson ? JSON.parse(perm.optionsJson) : [];
      } catch {
        options = [];
      }
      if (!Array.isArray(options) || options.length === 0) {
        options = [
          { optionId: "allow_once", name: "Approve once", kind: "allow_once" },
          { optionId: "reject_once", name: "Deny", kind: "reject_once" },
        ];
      }
      for (const opt of options) {
        const btn = document.createElement("button");
        btn.type = "button";
        const isReject = String(opt.kind || "").startsWith("reject");
        btn.className = isReject ? "btn danger-soft" : "btn primary";
        const kindTag = opt.kind ? ` [${opt.kind}]` : "";
        btn.textContent = `${opt.name || opt.optionId}${kindTag}`;
        btn.addEventListener("click", () => {
          void resolvePermission(perm.permissionId, opt.optionId, isReject && !opt.optionId);
        });
        actions.append(btn);
      }
      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn quiet";
      cancelBtn.textContent = "Cancel";
      cancelBtn.addEventListener("click", () => {
        void resolvePermission(perm.permissionId, "", true);
      });
      actions.append(cancelBtn);
      card.append(actions);
      permBox.append(card);
    }
  }

  function appendToolCallPreview(container, toolCallJson) {
    try {
      const tc = JSON.parse(toolCallJson);
      if (tc && typeof tc === "object") {
        if (Array.isArray(tc.content)) {
          for (const entry of tc.content) {
            if (entry?.type === "diff") {
              container.append(renderDiffElement(entry.path || "", entry.oldText || "", entry.newText || ""));
            }
          }
        }
        const pre = document.createElement("pre");
        pre.className = "acp-pre mono";
        pre.textContent = JSON.stringify(tc.rawInput ?? tc, null, 2);
        container.append(pre);
        return;
      }
    } catch {
      // fall back to raw string
    }
    const pre = document.createElement("pre");
    pre.className = "acp-pre mono";
    pre.textContent = toolCallJson;
    container.append(pre);
  }

  function renderDiffElement(path, oldText, newText) {
    const box = document.createElement("div");
    box.className = "acp-diff mono";
    if (path) {
      const p = document.createElement("div");
      p.className = "acp-diff-path";
      p.textContent = path;
      box.append(p);
    }
    if (oldText) {
      const del = document.createElement("div");
      del.className = "acp-diff-del";
      del.textContent = oldText
        .split("\n")
        .map((l) => "- " + l)
        .join("\n");
      box.append(del);
    }
    if (newText) {
      const add = document.createElement("div");
      add.className = "acp-diff-add";
      add.textContent = newText
        .split("\n")
        .map((l) => "+ " + l)
        .join("\n");
      box.append(add);
    }
    return box;
  }

  function renderTimeline(lastItemUpdatedInPlace) {
    const feed = $("acp-timeline");
    const wasNearBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 64;

    // Fast path for token-by-token streaming: mutate only the last text node in place
    // so DOM focus, selections, and scroll position stay rock-steady.
    if (lastItemUpdatedInPlace && feed.lastElementChild && timelineState.items.length > 0) {
      const lastItem = timelineState.items[timelineState.items.length - 1];
      const body = feed.lastElementChild.querySelector(".acp-msg-body");
      if (body && feed.lastElementChild.dataset.itemId === lastItem.id) {
        body.textContent = lastItem.text;
        if (wasNearBottom) feed.scrollTop = feed.scrollHeight;
        renderSessionHeader();
        return;
      }
    }

    feed.replaceChildren();
    for (const item of timelineState.items) {
      const el = document.createElement("div");
      el.className = `acp-msg acp-msg-${item.kind}`;
      el.dataset.itemId = item.id;
      if (item.title) {
        const t = document.createElement("div");
        t.className = "acp-msg-title";
        t.textContent = item.status ? `${item.title} (${item.status})` : item.title;
        el.append(t);
      }
      if (Array.isArray(item.diffs)) {
        for (const d of item.diffs) {
          el.append(renderDiffElement(d.path, d.oldText, d.newText));
        }
      }
      if (item.text) {
        const body = document.createElement(item.kind === "tool" || item.kind === "stderr" ? "pre" : "div");
        body.className = item.kind === "tool" || item.kind === "stderr" ? "acp-pre mono acp-msg-body" : "acp-msg-body";
        body.textContent = item.text;
        el.append(body);
      }
      feed.append(el);
    }
    if (wasNearBottom) {
      feed.scrollTop = feed.scrollHeight;
    }
    renderSessionHeader();
  }

  function renderSessionCard() {
    renderSessionHeader();
    renderPermissions();
    renderTimeline(false);
  }

  function renderAll() {
    const online = Boolean(getSession());
    $("acp-offline-note").hidden = online;
    $("acp-controls").hidden = !online;
    renderStatus();
    if (!online) return;
    renderDeepLinkBanner();
    renderDiscoveredBoxes();
    renderBoxCard();
    renderSessionCard();
  }

  // Bind DOM listeners once.
  $("acp-discover-btn").addEventListener("click", () => void discoverBoxes());
  $("acp-refresh-btn").addEventListener("click", () => void refreshBoxInfo());
  $("acp-disconnect-btn").addEventListener("click", () => void disconnectClient(false));
  $("acp-cancel-turn-btn").addEventListener("click", () => void cancelTurn());
  $("acp-close-session-btn").addEventListener("click", () => void closeActiveSession());
  $("acp-spawn-form").addEventListener("submit", (e) => void spawnSession(e));
  $("acp-prompt-form").addEventListener("submit", (e) => void submitPrompt(e));
  $("acp-prompt-input").addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void submitPrompt(e);
    }
  });
  $("acp-deeplink-accept").addEventListener("click", () => {
    if (!pendingDeepLink) return;
    const link = pendingDeepLink;
    savePendingDeepLink(undefined);
    renderDeepLinkBanner();
    void connectToBox(link.peerId, link.serviceName, link.pairCode ?? "", link.sessionId ?? "");
  });
  $("acp-deeplink-dismiss").addEventListener("click", () => {
    savePendingDeepLink(undefined);
    renderDeepLinkBanner();
  });
  $("acp-connect-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const raw = /** @type {HTMLInputElement} */ ($("acp-target-input")).value.trim();
    const pairCode = /** @type {HTMLInputElement} */ ($("acp-pair-code-input")).value.trim();
    const slash = raw.indexOf("/");
    if (slash <= 0 || slash === raw.length - 1) {
      setStatus("", "Enter target as <peer-id>/<service-name> (or scan a QR code from agentmesh-node pair).");
      return;
    }
    void connectToBox(raw.slice(0, slash).trim(), raw.slice(slash + 1).trim(), pairCode);
  });

  renderAll();

  return {
    /** Called when #acp=<peer>/<service> deep link is parsed on boot or hashchange. */
    applyDeepLink(link) {
      if (!link) return;
      savePendingDeepLink(link);
      const targetInput = /** @type {HTMLInputElement} */ ($("acp-target-input"));
      if (targetInput) targetInput.value = `${link.peerId}/${link.serviceName}`;
      onSelectAgentsTab();
      renderAll();
    },
    onSessionOnline() {
      renderAll();
      if (pendingDeepLink) {
        onSelectAgentsTab();
        renderDeepLinkBanner();
        return;
      }
      // Recover automatically after phone sleep or Wi-Fi/5G transition.
      if (client && !client.closed && activeSessionId) {
        void attachSession(activeSessionId, readLastSeq(activeSessionId));
      } else if (lastTarget && !connecting) {
        const resumeSeq = lastTarget.sessionId ? readLastSeq(lastTarget.sessionId) : 0n;
        void connectToBox(lastTarget.peerId, lastTarget.serviceName, "", lastTarget.sessionId ?? "", resumeSeq);
      }
    },
    onSessionOffline() {
      // Preserve lastTarget across transient offline->reconnecting->online cycles.
      void disconnectClient(true);
    },
    render: renderAll,
  };
}

function shortPeer(id) {
  if (!id || id.length <= 18) return id;
  return `${id.slice(0, 10)}…${id.slice(-6)}`;
}

function shortPathTail(p) {
  const trimmed = String(p || "").replace(/\/+$/, "");
  const idx = trimmed.lastIndexOf("/");
  return idx >= 0 && idx + 1 < trimmed.length ? trimmed.slice(idx + 1) : trimmed;
}
