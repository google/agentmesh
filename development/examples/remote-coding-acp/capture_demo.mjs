#!/usr/bin/env node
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

// Live end-to-end demo orchestrator and 1080p MP4 recorder for Remote Coding
// Agents (ACP) over Agent Mesh.
//
// Starts real binaries:
//   1. agentmesh-one (with --tunnel cloudflare by default, or local when USE_TUNNEL=0)
//   2. ops_mcp_server.py + agentmesh-node (ops-box publishing mcp://ops-telemetry)
//   3. agentmesh-node (devbox publishing acp://devbox supervising real `agy acp`)
//   4. Bundled sdk/js/examples/browser-acp running inside headless Chromium
//
// Drives all 5 acts against the live UI over Chrome DevTools Protocol (CDP)
// using Node's built-in WebSocket and pipes 1920x1080 PNG frames directly into
// ffmpeg to produce a crisp H.264 MP4 video.

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXAMPLE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(EXAMPLE_DIR, "../../..");
const BIN_DIR = process.env.BIN_DIR || path.join(REPO_ROOT, "bin");
const OUT_MP4 = process.env.OUT_MP4 || path.join(REPO_ROOT, "site/static/demo-remote-acp.mp4");
const USE_TUNNEL = (process.env.USE_TUNNEL ?? "1") !== "0";
const RECORD_VIDEO = (process.env.RECORD_VIDEO ?? "1") !== "0";
const FPS = Number.parseInt(process.env.DEMO_FPS || "10", 10);
const SIMULATE_GW = process.env.DEMO_SIMULATE_GATEWAY === "1";
const DIRECT_AGY_AUTH = process.env.DIRECT_AGY_AUTH === "1";
const SNAPSHOT_DIR = process.env.SNAPSHOT_DIR || "";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
    srv.on("error", reject);
  });
}

function findBinary(name, fallbacks = []) {
  const pathDirs = (process.env.PATH || "").split(path.delimiter);
  for (const dir of pathDirs) {
    const p = path.join(dir, name);
    if (fs.existsSync(p) && fs.statSync(p).isFile()) {
      return p;
    }
  }
  for (const p of fallbacks) {
    if (p && fs.existsSync(p) && fs.statSync(p).isFile()) {
      return p;
    }
  }
  return "";
}

function findChromium() {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) {
    return process.env.CHROME_BIN;
  }
  const cacheDir = path.join(os.homedir(), ".cache/ms-playwright");
  if (fs.existsSync(cacheDir)) {
    const dirs = fs.readdirSync(cacheDir).filter((d) => d.startsWith("chromium-")).sort().reverse();
    for (const d of dirs) {
      for (const rel of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
        const candidate = path.join(cacheDir, d, rel);
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  return findBinary("google-chrome", ["/usr/bin/chromium", "/usr/bin/chromium-browser"]);
}

function copyDirSync(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirSync(s, d);
    } else {
      fs.copyFileSync(s, d);
    }
  }
}

function mimeType(filePath) {
  switch (path.extname(filePath)) {
    case ".html": return "text/html; charset=utf-8";
    case ".css": return "text/css; charset=utf-8";
    case ".js":
    case ".mjs": return "application/javascript; charset=utf-8";
    case ".wasm": return "application/wasm";
    case ".json": return "application/json";
    default: return "application/octet-stream";
  }
}

// Optional local Gemini-dialect smoke-test backend for offline/zero-key CI
// verification of the real `agy acp` + `agentmesh-node` + browser pipeline.
// Never used for the real live docs recording unless DEMO_SIMULATE_GATEWAY=1.
function startSimulatedGenAIGateway(port, repoDir) {
  let turnStep = 0;
  const fixedGo = `// Copyright 2026 Google LLC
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

package ratelimit

// ErrorRatePercent computes the percentage of failed requests (0.0 to 100.0).
func ErrorRatePercent(failed, total int) float64 {
\tif total <= 0 {
\t\treturn 0
\t}
\treturn (float64(failed) / float64(total)) * 100.0
}

// ExceedsBudget reports whether the observed error rate exceeds maxPercent.
func ExceedsBudget(failed, total int, maxPercent float64) bool {
\treturn ErrorRatePercent(failed, total) > maxPercent
}
`;
  const fixedTestGo = `// Copyright 2026 Google LLC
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

package ratelimit

import "testing"

func TestErrorRateZeroFailures(t *testing.T) {
\tif got := ErrorRatePercent(0, 100); got != 0 {
\t\tt.Fatalf("ErrorRatePercent(0, 100) = %v, want 0", got)
\t}
}

func TestErrorRatePercentAndZeroTotal(t *testing.T) {
\tif got := ErrorRatePercent(5, 100); got != 5.0 {
\t\tt.Fatalf("ErrorRatePercent(5, 100) = %v, want 5.0", got)
\t}
\tif got := ErrorRatePercent(0, 0); got != 0.0 {
\t\tt.Fatalf("ErrorRatePercent(0, 0) = %v, want 0.0", got)
\t}
\tif !ExceedsBudget(5, 100, 1.0) {
\t\tt.Fatalf("ExceedsBudget(5, 100, 1.0) = false, want true")
\t}
}
`;

  function findToolDecl(tools, pred) {
    for (const t of tools) {
      for (const fn of t.functionDeclarations || []) {
        if (fn.name && pred(fn.name)) return fn;
      }
    }
    return null;
  }

  function extractPeerIdFromContents(contents) {
    const raw = JSON.stringify(contents || []);
    const m = /12D3Koo[1-9A-HJ-NP-Za-km-z]{40,}/.exec(raw);
    return m ? m[0] : "";
  }

  const srv = http.createServer((req, res) => {
    if (req.method === "GET" && (req.url.startsWith("/v1beta/models") || req.url.startsWith("/v1/models"))) {
      res.writeHead(200, { "content-type": "application/json" });
      if (req.url.startsWith("/v1/models")) {
        res.end(JSON.stringify({ object: "list", data: [{ id: "gemini-2.5-pro", object: "model" }] }));
      } else {
        res.end(JSON.stringify({
          models: [{
            name: "models/gemini-2.5-pro",
            displayName: "Gemini 2.5 Pro",
            supportedGenerationMethods: ["generateContent", "streamGenerateContent"],
          }],
        }));
      }
      return;
    }

    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      let body = {};
      try { body = JSON.parse(raw); } catch { body = {}; }
      const tools = body.tools || [];
      const findRemoteDecl = findToolDecl(tools, (n) => n.endsWith("find_remote_tools"));
      const callRemoteDecl = findToolDecl(tools, (n) => n.endsWith("call_remote_tool"));
      const writeDecl = findToolDecl(tools, (n) => n === "write_to_file" || n === "write_file");
      const runDecl = findToolDecl(tools, (n) => n === "run_command");

      let parts = [];
      if (tools.length === 0) {
        parts = [{ text: "Fix checkout-slo ErrorRatePercent" }];
      } else {
        turnStep += 1;
        console.log(`[sim-gw] turn ${turnStep}: find=${findRemoteDecl?.name || ""} call=${callRemoteDecl?.name || ""} write=${writeDecl?.name || ""} run=${runDecl?.name || ""}`);
        if (turnStep === 1 && findRemoteDecl) {
          const props = Object.keys(findRemoteDecl.parameters?.properties || {});
          const args = { service_name: "ops-telemetry" };
          if (props.includes("toolSummary")) args.toolSummary = "Discover remote ops-telemetry MCP tools";
          parts = [
            { text: "Discovering private `ops-telemetry` MCP tools across Agent Mesh.\n" },
            { functionCall: { name: findRemoteDecl.name, args } },
          ];
        } else if (turnStep === 2 && callRemoteDecl) {
          const props = Object.keys(callRemoteDecl.parameters?.properties || {});
          const opsPeerId = extractPeerIdFromContents(body.contents);
          const args = {
            peer_id: opsPeerId,
            tool_name: "mcp://ops-telemetry/get_canary_alert",
            arguments: { service: "checkout-api" },
          };
          if (props.includes("toolSummary")) {
            args.toolSummary = "Fetch checkout-api canary alert from ops-telemetry";
          }
          parts = [
            { text: `Calling \`mcp://ops-telemetry/get_canary_alert\` on peer \`${opsPeerId.slice(0, 14)}…\`.\n` },
            { functionCall: { name: callRemoteDecl.name, args } },
          ];
        } else if (turnStep === 3 && writeDecl) {
          parts = [
            { text: "Root cause confirmed from `mcp://ops-telemetry`: `ErrorRatePercent` omits `* 100.0` and divides by zero when `total <= 0`. Updating `ratelimit/budget.go` and adding unit tests in `ratelimit/budget_test.go`.\n" },
            {
              functionCall: {
                name: writeDecl.name,
                args: writeDecl.name === "write_to_file"
                  ? { TargetFile: path.join(repoDir, "ratelimit/budget.go"), CodeContent: fixedGo, Overwrite: true }
                  : { Path: path.join(repoDir, "ratelimit/budget.go"), Content: fixedGo, Overwrite: true },
              },
            },
            {
              functionCall: {
                name: writeDecl.name,
                args: writeDecl.name === "write_to_file"
                  ? { TargetFile: path.join(repoDir, "ratelimit/budget_test.go"), CodeContent: fixedTestGo, Overwrite: true }
                  : { Path: path.join(repoDir, "ratelimit/budget_test.go"), Content: fixedTestGo, Overwrite: true },
              },
            },
          ];
        } else if (turnStep === 4 && runDecl) {
          const props = Object.keys(runDecl.parameters?.properties || {});
          const args = {
            CommandLine: "go test -v ./...",
            WaitMsBeforeAsync: 10000,
          };
          if (props.includes("toolSummary")) args.toolSummary = "Run Go unit tests";
          if (props.includes("Cwd")) args.Cwd = repoDir;
          parts = [
            { text: "Running `go test -v ./...` on the devbox to verify the fix.\n" },
            { functionCall: { name: runDecl.name, args } },
          ];
        } else {
          parts = [
            {
              text:
                "Fixed `ErrorRatePercent` in `ratelimit/budget.go` to guard `total <= 0` and multiply by `100.0` so `5/100` reports `5.0%` instead of `0.05%`.\n\n" +
                "Added `TestErrorRatePercentAndZeroTotal` in `ratelimit/budget_test.go` and verified `go test -v ./...` passes on the devbox.",
            },
          ];
        }
      }

      const chunk = {
        candidates: [{
          content: { role: "model", parts },
          finishReason: "STOP",
        }],
        usageMetadata: { promptTokenCount: 420, candidatesTokenCount: 110, totalTokenCount: 530 },
      };

      if (req.url.includes("alt=sse")) {
        res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8" });
        res.write(`data: ${JSON.stringify(chunk)}\n\n`);
        res.end();
      } else {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(chunk));
      }
    });
  });

  return new Promise((resolve) => {
    srv.listen(port, "127.0.0.1", () => resolve(srv));
  });
}

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
    }
    return res.result?.value;
  }

  async evalInIframe(fnBody) {
    return this.eval(`(async () => {
      const frame = document.getElementById("browser-frame");
      const win = frame.contentWindow;
      const doc = frame.contentDocument;
      ${fnBody}
    })()`);
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function waitFor(fn, timeoutMs = 45000, intervalMs = 250, label = "condition") {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${label}${lastErr ? `: ${lastErr.message}` : ""}`);
}

async function main() {
  const agentmeshOneBin = path.join(BIN_DIR, "agentmesh-one");
  const agentmeshNodeBin = path.join(BIN_DIR, "agentmesh-node");
  for (const b of [agentmeshOneBin, agentmeshNodeBin]) {
    if (!fs.existsSync(b)) {
      throw new Error(`Missing binary ${b}; run 'make build' first`);
    }
  }

  const agyBin = process.env.AGY_BIN || findBinary("agy", [path.join(os.homedir(), ".gemini/bin/agy")]);
  if (!agyBin) {
    throw new Error("Could not locate `agy` binary. Put `agy` on PATH or set AGY_BIN=/path/to/agy");
  }

  const chromeBin = findChromium();
  if (!chromeBin) {
    throw new Error("Could not locate Chromium/Chrome binary. Set CHROME_BIN=/path/to/chrome");
  }

  // Verify LLM backend configuration upfront so live recordings fail clearly if unconfigured.
  const hasRealProvider = Boolean(
    process.env.GEMINI_API_KEY_PATH ||
    process.env.GEMINI_API_KEY ||
    process.env.OPENAI_API_KEY ||
    process.env.ANTHROPIC_API_KEY ||
    process.env.OLLAMA_URL ||
    DIRECT_AGY_AUTH,
  );
  if (!hasRealProvider && !SIMULATE_GW) {
    throw new Error(
      "No live LLM provider configured for Antigravity (`agy`).\n" +
      "Set GEMINI_API_KEY_PATH=/path/to/key, GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, OLLAMA_URL, or DIRECT_AGY_AUTH=1.\n" +
      "For an offline smoke test of the pipeline without API keys, pass DEMO_SIMULATE_GATEWAY=1.",
    );
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentmesh-acp-demo-"));
  const repoDir = path.join(workDir, "checkout-slo");
  const oneDataDir = path.join(workDir, "one-data");
  const opsDataDir = path.join(workDir, "ops-data");
  const devboxDataDir = path.join(workDir, "devbox-data");
  const uiDistDir = path.join(workDir, "browser-acp-dist");
  const chromeProfileDir = path.join(workDir, "chrome-profile");
  fs.mkdirSync(oneDataDir, { recursive: true });
  fs.mkdirSync(opsDataDir, { recursive: true });
  fs.mkdirSync(devboxDataDir, { recursive: true });
  copyDirSync(path.join(EXAMPLE_DIR, "sample-repo"), repoDir);
  execFileSync("git", ["init", "-q"], { cwd: repoDir });
  execFileSync("git", ["config", "user.email", "demo@example.com"], { cwd: repoDir });
  execFileSync("git", ["config", "user.name", "Demo Developer"], { cwd: repoDir });
  execFileSync("git", ["add", "."], { cwd: repoDir });
  execFileSync("git", ["-c", "commit.gpgsign=false", "commit", "-q", "-m", "initial checkout-slo"], { cwd: repoDir });

  // Bundle sdk/js/examples/browser-acp into uiDistDir.
  console.log("[demo] Bundling sdk/js/examples/browser-acp...");
  execFileSync("node", [
    path.join(REPO_ROOT, "sdk/js/scripts/bundle-browser.mjs"),
    path.join(REPO_ROOT, "sdk/js/examples/browser-acp/app.js"),
    uiDistDir,
    "--no-sourcemap",
  ], { cwd: path.join(REPO_ROOT, "sdk/js"), stdio: "inherit" });

  const children = [];
  const sseClients = new Set();
  const eventHistory = [];

  function emit(msg) {
    eventHistory.push(msg);
    const frame = `data: ${JSON.stringify(msg)}\n\n`;
    for (const res of sseClients) {
      res.write(frame);
    }
  }
  const termLine = (kind, text) => {
    console.log(`[term:${kind}] ${text}`);
    emit({ type: "line", kind, text });
  };
  const setAct = (act, step, caption) => {
    console.log(`[act ${act}] ${step}: ${caption}`);
    emit({ type: "act", act, step, caption });
  };

  const stagePort = await findFreePort();
  const stageServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, `http://127.0.0.1:${stagePort}`);
    if (reqUrl.pathname === "/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-store",
      });
      for (const past of eventHistory) {
        res.write(`data: ${JSON.stringify(past)}\n\n`);
      }
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }
    if (reqUrl.pathname === "/" || reqUrl.pathname === "/stage.html") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(fs.readFileSync(path.join(EXAMPLE_DIR, "stage.html")));
      return;
    }
    if (reqUrl.pathname.startsWith("/acp")) {
      const rel = reqUrl.pathname.replace(/^\/acp\/?/, "") || "index.html";
      const filePath = path.resolve(uiDistDir, rel);
      if (!filePath.startsWith(uiDistDir) || !fs.existsSync(filePath)) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      res.writeHead(200, { "content-type": mimeType(filePath) });
      res.end(fs.readFileSync(filePath));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });
  await new Promise((r) => stageServer.listen(stagePort, "127.0.0.1", r));

  let simServer = null;
  let ffmpegProc = null;
  let cdp = null;
  let recording = false;

  const cleanup = () => {
    recording = false;
    try { cdp?.close(); } catch {}
    for (const p of children.reverse()) {
      try { p.kill("SIGTERM"); } catch {}
    }
    try { simServer?.close(); } catch {}
    try { stageServer.close(); } catch {}
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
  };

  try {
    const opsMcpPort = await findFreePort();
    const devboxGwPort = await findFreePort();
    const simGwPort = SIMULATE_GW ? await findFreePort() : 0;

    if (SIMULATE_GW) {
      simServer = await startSimulatedGenAIGateway(simGwPort, repoDir);
    }

    // Launch headless Chromium on the split-screen stage BEFORE Act 1 starts so
    // the recording captures the live startup commands and banner.
    const cdpPort = await findFreePort();
    let chromeStderr = "";
    const chrome = spawn(chromeBin, [
      "--headless=new",
      "--no-sandbox",
      "--disable-setuid-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--hide-scrollbars",
      "--window-size=1920,1080",
      "--force-device-scale-factor=1",
      `--user-data-dir=${chromeProfileDir}`,
      `--remote-debugging-port=${cdpPort}`,
      `http://127.0.0.1:${stagePort}/stage.html`,
    ], { stdio: ["ignore", "ignore", "pipe"] });
    chrome.stderr.on("data", (d) => {
      chromeStderr = (chromeStderr + d.toString()).slice(-2000);
    });
    chrome.on("exit", (code, sig) => {
      if (code && code !== 0 && !sig) {
        console.error(`[demo] Chromium exited (${code}):\n${chromeStderr}`);
      }
    });
    children.push(chrome);

    const targets = await waitFor(async () => {
      const r = await fetch(`http://127.0.0.1:${cdpPort}/json`);
      const list = await r.json();
      return list.find((t) => t.type === "page" && t.url.includes("stage.html"));
    }, 20000, 200, `Chromium CDP target (stderr: ${chromeStderr})`).catch((err) => {
      throw new Error(`${err.message}\n[chromium stderr]\n${chromeStderr}`);
    });

    cdp = new CDPClient(targets.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1920,
      height: 1080,
      deviceScaleFactor: 1,
      mobile: false,
    });

    // Start ffmpeg PNG frame pipe if recording is enabled.
    let capturePromise = Promise.resolve();
    if (RECORD_VIDEO) {
      fs.mkdirSync(path.dirname(OUT_MP4), { recursive: true });
      ffmpegProc = spawn("ffmpeg", [
        "-y",
        "-f", "image2pipe",
        "-framerate", String(FPS),
        "-vcodec", "png",
        "-i", "-",
        "-c:v", "libx264",
        "-pix_fmt", "yuv420p",
        "-crf", "20",
        "-preset", "medium",
        "-r", "30",
        "-movflags", "+faststart",
        OUT_MP4,
      ], { stdio: ["pipe", "ignore", "pipe"] });
      let ffErr = "";
      ffmpegProc.stderr.on("data", (d) => (ffErr += d.toString()));
      ffmpegProc.on("exit", (code) => {
        if (code !== 0) console.error("[ffmpeg stderr]", ffErr.slice(-1500));
      });

      recording = true;
      const frameMs = Math.max(50, Math.round(1000 / FPS));
      capturePromise = (async () => {
        while (recording) {
          const t0 = Date.now();
          try {
            const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
            if (recording && ffmpegProc.stdin.writable) {
              ffmpegProc.stdin.write(Buffer.from(data, "base64"));
            }
          } catch {
            if (!recording) break;
          }
          const wait = frameMs - (Date.now() - t0);
          if (wait > 0) await sleep(wait);
        }
      })();
    }

    async function saveSnap(name) {
      if (!SNAPSHOT_DIR || !cdp) return;
      fs.mkdirSync(SNAPSHOT_DIR, { recursive: true });
      const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(SNAPSHOT_DIR, `${name}.png`), Buffer.from(data, "base64"));
    }

    // =========================================================================
    // ACT 1: Start agentmesh-one (Cloudflare Quick Tunnel) + ops-box + devbox
    // =========================================================================
    setAct(
      1,
      "ACT 1 · MESH STARTUP",
      USE_TUNNEL
        ? "Start agentmesh-one with Cloudflare Quick Tunnel — zero open inbound ports on the devbox."
        : "Start agentmesh-one control plane, private ops-telemetry MCP node, and devbox ACP supervisor.",
    );
    emit({
      type: "transport",
      text: USE_TUNNEL ? "Cloudflare Quick Tunnel · WSS · Noise E2E · Biscuit" : "Local Mesh · WSS · Noise E2E · Biscuit",
    });

    const oneArgs = [
      "--data-dir", oneDataDir,
      "--policy-file", path.join(EXAMPLE_DIR, "policy.json"),
      "--bind-address", "127.0.0.1",
      "--port", "0",
      "--enroll-qr=false",
      "--log-level", "warn",
    ];
    if (USE_TUNNEL) {
      oneArgs.push("--tunnel", "cloudflare", "--tunnel-install");
      termLine("cmd", "$ agentmesh-one --bind-address 127.0.0.1 --port 0 --tunnel cloudflare --tunnel-install --policy-file policy.json");
    } else {
      termLine("cmd", "$ agentmesh-one --bind-address 127.0.0.1 --port 0 --policy-file policy.json");
    }

    const oneProc = spawn(agentmeshOneBin, oneArgs, { stdio: ["ignore", "pipe", "pipe"] });
    children.push(oneProc);

    let apiURL = "";
    let joinToken = "";
    let oneOut = "";
    const onOneData = (chunk) => {
      const text = chunk.toString();
      oneOut += text;
      for (const line of text.split(/\r?\n/)) {
        const t = line.trim();
        if (!t) continue;
        const mUrl = /^API URL:\s+(\S+)/.exec(t);
        if (mUrl) apiURL = mUrl[1];
        const mTok = /^Join Token:\s+(\S+)/.exec(t);
        if (mTok) joinToken = mTok[1];
        if (t.startsWith("API URL:") || t.startsWith("Tunnel:") || t.startsWith("Router Peer:")) {
          termLine("ok", "  " + t);
        }
      }
    };
    oneProc.stdout.on("data", onOneData);
    oneProc.stderr.on("data", onOneData);

    await waitFor(() => apiURL && joinToken, 60000, 250, "agentmesh-one API URL & join token");
    const joinTokenFile = path.join(workDir, "join-token");
    fs.writeFileSync(joinTokenFile, joinToken + "\n", { mode: 0o600 });
    termLine("dim", "  join token written with mode 0600 (never passed as CLI flag)");
    await sleep(1000);

    // Start ops_mcp_server.py + ops-box agentmesh-node
    termLine("cmd", `$ python3 ops_mcp_server.py & agentmesh-node run --config node-ops.yaml`);
    const opsPy = spawn("python3", [path.join(EXAMPLE_DIR, "ops_mcp_server.py")], {
      env: { ...process.env, OPS_MCP_PORT: String(opsMcpPort) },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(opsPy);
    opsPy.stdout.on("data", (d) => {
      for (const l of d.toString().split(/\r?\n/)) {
        if (l.trim()) termLine("mcp", "  " + l.trim());
      }
    });

    const opsCfgPath = path.join(workDir, "node-ops.yaml");
    fs.writeFileSync(
      opsCfgPath,
      fs.readFileSync(path.join(EXAMPLE_DIR, "node-ops.yaml.tmpl"), "utf8").replace("__OPS_MCP_PORT__", String(opsMcpPort)),
    );
    const opsNode = spawn(agentmeshNodeBin, [
      "run",
      "--control-plane", apiURL,
      "--bootstrap-token-path", joinTokenFile,
      "--config", opsCfgPath,
      "--data-dir", opsDataDir,
      "--bind-addr=",
      "--allow-loopback",
      "--discovery-interval", "500ms",
      "--log-level", "warn",
    ], { stdio: ["ignore", "pipe", "pipe"] });
    children.push(opsNode);
    termLine("ok", "  ops-box joined mesh -> publishing mcp://ops-telemetry (loopback-only backend)");

    // Render node-devbox.yaml
    let gwProvidersYAML = "  providers: []";
    const geminiModel = process.env.GEMINI_MODEL || "gemini-3.1-pro-preview";
    if (process.env.GEMINI_API_KEY_PATH) {
      gwProvidersYAML =
        `  providers:\n` +
        `    - name: gemini\n` +
        `      protocol: gemini\n` +
        `      trust_zone: public\n` +
        `      base_url: "https://generativelanguage.googleapis.com"\n` +
        `      api_key_path: "${process.env.GEMINI_API_KEY_PATH}"\n` +
        `      models: ["${geminiModel}"]`;
    } else if (process.env.GEMINI_API_KEY) {
      gwProvidersYAML =
        `  providers:\n` +
        `    - name: gemini\n` +
        `      protocol: gemini\n` +
        `      trust_zone: public\n` +
        `      base_url: "https://generativelanguage.googleapis.com"\n` +
        `      api_key_env: GEMINI_API_KEY\n` +
        `      models: ["${geminiModel}"]`;
    } else if (process.env.OPENAI_API_KEY) {
      gwProvidersYAML = `  providers:\n    - name: openai\n      protocol: openai-chat\n      trust_zone: public\n      base_url: "https://api.openai.com"\n      api_key_env: OPENAI_API_KEY\n      models: ["gpt-4.1", "gpt-4.1-mini"]`;
    } else if (process.env.ANTHROPIC_API_KEY) {
      gwProvidersYAML = `  providers:\n    - name: anthropic\n      protocol: anthropic\n      trust_zone: public\n      base_url: "https://api.anthropic.com"\n      api_key_env: ANTHROPIC_API_KEY\n      models: ["claude-sonnet-4-6"]`;
    } else if (process.env.OLLAMA_URL) {
      gwProvidersYAML = `  providers:\n    - name: ollama\n      protocol: openai-chat\n      trust_zone: on-device\n      auth: none\n      base_url: "${process.env.OLLAMA_URL}"\n      models: ["${process.env.OLLAMA_MODEL || "qwen2.5-coder:7b"}"]`;
    } else if (SIMULATE_GW) {
      gwProvidersYAML = `  providers:\n    - name: demo-gemini\n      protocol: gemini\n      trust_zone: on-device\n      auth: none\n      base_url: "http://127.0.0.1:${simGwPort}"\n      models: ["gemini-2.5-pro", "gemini-3.1-pro-preview"]`;
    }

    const customAgentsYAML =
      `  agents:\n` +
      `    - id: agy\n` +
      `      name: "Antigravity"\n` +
      `      command: ["${agyBin}", "acp", "--process-per-session"]`;

    const devboxCfgPath = path.join(workDir, "node-devbox.yaml");
    fs.writeFileSync(
      devboxCfgPath,
      fs.readFileSync(path.join(EXAMPLE_DIR, "node-devbox.yaml.tmpl"), "utf8")
        .replace("__REPO_DIR__", repoDir)
        .replace("__GATEWAY_PROVIDERS__", gwProvidersYAML)
        .replace("__CUSTOM_AGENTS__", customAgentsYAML),
    );

    termLine("cmd", "$ agentmesh-node run --config node-devbox.yaml  # hosts acp://devbox + LLM gateway");
    const devboxArgs = [
      "run",
      "--control-plane", apiURL,
      "--bootstrap-token-path", joinTokenFile,
      "--config", devboxCfgPath,
      "--data-dir", devboxDataDir,
      "--allow-loopback",
      "--log-level", "info",
    ];
    if (DIRECT_AGY_AUTH) {
      devboxArgs.push("--bind-addr=");
    } else {
      devboxArgs.push("--bind-addr", `127.0.0.1:${devboxGwPort}`);
    }
    const devboxNode = spawn(agentmeshNodeBin, devboxArgs, {
      env: { ...process.env, PATH: `${path.dirname(agyBin)}:${process.env.PATH}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(devboxNode);
    let devboxRawLog = "";
    const onDevboxLog = (chunk) => {
      const s = chunk.toString();
      devboxRawLog = (devboxRawLog + s).slice(-4000);
      for (const line of s.split(/\r?\n/)) {
        const t = line.trim();
        if (!t) continue;
        if (t.includes("ACP caller denied")) {
          termLine("err", "  [devbox] " + t.replace(/^.*ACP caller denied/, "DENY · ACP caller denied"));
        } else if (t.includes("permission") && (t.includes("ACP") || t.includes("acp"))) {
          termLine("warn", "  [devbox] " + t);
        }
      }
    };
    devboxNode.stdout.on("data", onDevboxLog);
    devboxNode.stderr.on("data", onDevboxLog);

    // Wait for devbox ACP status to report PeerID & acp://devbox ready.
    const devboxPeerId = await waitFor(() => {
      try {
        const out = execFileSync(agentmeshNodeBin, ["acp", "status", "--data-dir", devboxDataDir], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
        const m = /peer:?\s+(12D3Koo[^)\s]+)/.exec(out);
        if (m) return m[1];
      } catch {}
      return "";
    }, 30000, 300, "devbox acp status peerId").catch((err) => {
      throw new Error(`${err.message}\n[devbox log]\n${devboxRawLog}`);
    });

    termLine("ok", `  devbox ready -> acp://devbox (peer ${devboxPeerId})`);
    termLine("dim", `  pinned workspace root: ${repoDir} (require_pair_code=true)`);

    // Load Browser ACP app inside the right-hand iframe.
    const qs = new URLSearchParams({
      controlPlaneUrl: apiURL,
      peerId: devboxPeerId,
      service: "devbox",
    });
    const hash = new URLSearchParams({
      bootstrapToken: joinToken,
    });
    emit({
      type: "load_iframe",
      url: `/acp/index.html?${qs.toString()}#${hash.toString()}`,
      displayUrl: `${USE_TUNNEL ? apiURL : "https://browser-acp.local"}/browser-acp  (@agentmesh-p2p/sdk · no local daemon)`,
    });
    await waitFor(() => cdp.evalInIframe(`return Boolean(doc?.getElementById("btn-join"))`), 15000, 200, "browser-acp iframe");
    await sleep(1200);

    // Click "1. Join Mesh" in the real browser page.
    await cdp.evalInIframe(`doc.getElementById("btn-join").click();`);
    const browserPeerId = await waitFor(
      () => cdp.evalInIframe(`return win.__acpBrowserState?.().peerId || ""`),
      30000,
      300,
      "browser peer enrollment",
    );
    termLine("ok", `  browser tab enrolled via @agentmesh-p2p/sdk -> Peer ${browserPeerId}`);
    await sleep(1400);
    await saveSnap("01-enrolled");

    // =========================================================================
    // ACT 2: Zero-Trust Deny -> agentmesh-node pair -> Paired (Peer-Bound)
    // =========================================================================
    setAct(
      2,
      "ACT 2 · ZERO-TRUST PAIR",
      "Default-deny: unpaired browser peer is refused (403) until it redeems a single-use code from `agentmesh-node pair`.",
    );
    await cdp.evalInIframe(`doc.getElementById("btn-connect").click();`);
    await waitFor(
      () => cdp.evalInIframe(`return doc.getElementById("alert-banner").textContent.includes("pair_code")`),
      15000,
      200,
      "403 pair_code refusal",
    );
    await saveSnap("02a-refused");
    await sleep(2200);

    termLine("cmd", "$ agentmesh-node pair --no-qr");
    const pairOut = execFileSync(agentmeshNodeBin, ["pair", "--data-dir", devboxDataDir, "--no-qr"], { encoding: "utf8" });
    let pairCode = "";
    for (const line of pairOut.split(/\r?\n/)) {
      const t = line.trim();
      if (!t) continue;
      if (t.startsWith("Service URI:") || t.startsWith("IDE attach:") || t.startsWith("Pair code:")) {
        termLine("warn", "  " + t);
      }
      const m = /^Pair code:\s+(\S+)/.exec(t);
      if (m) pairCode = m[1];
    }
    if (!pairCode) {
      throw new Error(`Could not parse Pair code from:\n${pairOut}`);
    }
    await sleep(1000);

    await cdp.evalInIframe(`
      const input = doc.getElementById("pair-code");
      input.value = ${JSON.stringify(pairCode)};
      input.dispatchEvent(new Event("input", { bubbles: true }));
      doc.getElementById("btn-connect").click();
    `);
    await waitFor(
      () => cdp.evalInIframe(`return doc.getElementById("auth-badge").textContent.includes("Paired")`),
      15000,
      200,
      "browser paired state",
    );
    termLine("ok", `  ALLOW · browser Peer ${browserPeerId.slice(0, 14)}… cryptographically paired to acp://devbox`);
    await sleep(1800);
    await saveSnap("02-paired");

    // =========================================================================
    // ACT 3: Spawn Antigravity (agy) + Remote Mesh MCP Tool Call
    // =========================================================================
    setAct(
      3,
      "ACT 3 · ANTIGRAVITY + MESH MCP",
      "Launch Antigravity (`agy acp`) on devbox — `agentmesh-node` injects private `mcp://ops-telemetry` tools automatically.",
    );
    await cdp.evalInIframe(`doc.getElementById("btn-new-session").click();`);
    const sessionId = await waitFor(
      () => cdp.evalInIframe(`return win.__acpBrowserState?.().activeSessionId || ""`),
      30000,
      300,
      "Antigravity session/new",
    );
    termLine("ok", `  spawned Antigravity (agy acp --process-per-session) -> session ${sessionId}`);
    termLine("dim", "  injected local Agent Mesh /mcp server (ephemeral session bearer token)");
    await sleep(1200);

    const promptText =
      "Use the Agent Mesh MCP tool `find_remote_tools` (service_name: \"ops-telemetry\") and then " +
      "`call_remote_tool` (`mcp://ops-telemetry/get_canary_alert` for service \"checkout-api\") to fetch " +
      "the canary alert. Fix the bug in `ratelimit/budget.go`, add unit tests in `ratelimit/budget_test.go`, " +
      "and run `go test -v ./...`. Keep your final summary to 2 concise sentences.";

    await cdp.evalInIframe(`
      const box = doc.getElementById("prompt-input");
      box.value = ${JSON.stringify(promptText)};
      box.dispatchEvent(new Event("input", { bubbles: true }));
      doc.getElementById("btn-send").click();
    `);

    // =========================================================================
    // ACT 4: Held Permission -> FULL BROWSER RELOAD -> SSE Replay -> Approve!
    // =========================================================================
    let didReloadDemo = false;
    let turnFinished = false;
    const turnDeadline = Date.now() + 180_000;
    while (Date.now() < turnDeadline) {
      const state = await cdp.evalInIframe(`return win.__acpBrowserState ? win.__acpBrowserState() : null`);
      if (!state) {
        await sleep(300);
        continue;
      }

      if (state.pendingPermissions && state.pendingPermissions.length > 0) {
        if (!didReloadDemo) {
          didReloadDemo = true;
          setAct(
            4,
            "ACT 4 · RELOAD & APPROVE",
            "Agent paused on permission! Reloading the browser tab — IndexedDB resumes identity & SQLite replays events.",
          );
          termLine("warn", "  [devbox] session/request_permission held in supervisor -> reloading browser tab to prove durability");
          await sleep(2200);

          // Trigger a REAL full reload of the browser-acp iframe (zero token in URL!).
          await cdp.evalInIframe(`doc.getElementById("btn-reload").click();`);
          await sleep(900);

          // Wait for iframe to reload, resume the SAME PeerID from IndexedDB,
          // reconnect SSE from acp.db, and re-display the pending permission!
          const resumedPeer = await waitFor(
            () => cdp.evalInIframe(`
              const st = win.__acpBrowserState ? win.__acpBrowserState() : null;
              return st && st.peerId && st.pendingPermissions && st.pendingPermissions.length > 0 ? st.peerId : "";
            `),
            35000,
            300,
            "reloaded browser SSE replay + pending permission",
          );
          termLine("ok", `  reloaded browser resumed SAME PeerID (${resumedPeer.slice(0, 14)}…) & replayed acp.db!`);
          await sleep(2200);
          await saveSnap("04-reloaded-perm");
        }

        // Approve the first pending permission button.
        await cdp.evalInIframe(`
          const btn = doc.querySelector(".perm-actions .btn-approve");
          if (btn) btn.click();
        `);
        termLine("ok", "  [browser -> devbox] permission APPROVED over Noise/Biscuit -> Antigravity resumed");
        setAct(
          4,
          "ACT 4 · APPROVED & LIVE",
          "Permission approved over Noise + Biscuit — Antigravity runs remote MCP, patches code, and verifies `go test`.",
        );
        await sleep(1000);
        continue;
      }

      const doneText = await cdp.evalInIframe(`return doc.getElementById("timeline")?.textContent || ""`);
      if (state.status === "idle" && doneText.includes("Turn complete")) {
        turnFinished = true;
        break;
      }
      await sleep(350);
    }
    if (!turnFinished) {
      const dbg = await cdp.evalInIframe(`return { state: win.__acpBrowserState?.(), alert: doc.getElementById("alert-banner")?.textContent, timeline: doc.getElementById("timeline")?.textContent?.slice(-800) }`);
      console.error("[demo] WARNING: turn loop hit deadline:", JSON.stringify(dbg, null, 2));
      console.error("[demo] devbox log tail:\n" + devboxRawLog.slice(-1500));
    }

    // If the agent didn't pause on a permission (e.g., all read-only / auto-approved),
    // still demonstrate a real tab reload + durable SSE replay from acp.db!
    if (!didReloadDemo) {
      setAct(
        4,
        "ACT 4 · DURABLE RELOAD",
        "Reloading browser tab with zero token — IndexedDB resumes the same PeerID and replays the session from acp.db.",
      );
      await sleep(1200);
      await cdp.evalInIframe(`doc.getElementById("btn-reload").click();`);
      await waitFor(
        () => cdp.evalInIframe(`
          const st = win.__acpBrowserState ? win.__acpBrowserState() : null;
          return st && st.peerId && st.lastSeq > 0 ? st.peerId : "";
        `),
        30000,
        300,
        "reloaded browser SSE replay",
      );
      termLine("ok", "  reloaded browser resumed SAME PeerID & replayed full conversation from acp.db");
      await sleep(1800);
    }

    // =========================================================================
    // ACT 5: Verify Real Status, Git Diff, and `go test -v ./...` on Devbox
    // =========================================================================
    setAct(
      5,
      "ACT 5 · REAL DIFF & TESTS",
      "Real edits live on the devbox: inspect `agentmesh-node acp status`, `git diff`, and `go test -v ./...`.",
    );

    termLine("cmd", "$ agentmesh-node acp status");
    const statusOut = execFileSync(agentmeshNodeBin, ["acp", "status", "--data-dir", devboxDataDir], { encoding: "utf8" });
    for (const l of statusOut.split(/\r?\n/)) {
      if (l.trim()) termLine("ok", "  " + l);
    }
    await sleep(1200);

    termLine("cmd", "$ git diff ratelimit/budget.go");
    const diffOut = execFileSync("git", ["diff", "--no-color", "ratelimit/budget.go"], { cwd: repoDir, encoding: "utf8" });
    if (!diffOut.trim()) {
      throw new Error("Expected real edit in ratelimit/budget.go, but git diff was empty");
    }
    for (const l of diffOut.split(/\r?\n/)) {
      if (!l) continue;
      if (l.startsWith("+") && !l.startsWith("+++")) termLine("add", "  " + l);
      else if (l.startsWith("-") && !l.startsWith("---")) termLine("del", "  " + l);
      else termLine("dim", "  " + l);
    }
    await sleep(1400);

    termLine("cmd", "$ go test -count=1 -v ./...");
    const testOut = execFileSync("go", ["test", "-count=1", "-v", "./..."], { cwd: repoDir, encoding: "utf8" });
    for (const l of testOut.split(/\r?\n/)) {
      if (!l.trim()) continue;
      termLine(l.includes("PASS") || l.startsWith("ok") ? "ok" : "plain", "  " + l);
    }
    await sleep(3200);
    await saveSnap("05-final");
    const finalTimeline = await cdp.evalInIframe(`return doc.getElementById("timeline")?.textContent || ""`);
    console.log(`[demo] didReloadDemo=${didReloadDemo} finalTimelineChars=${finalTimeline.length}`);
    console.log(`[demo] finalTimeline excerpt:\n${finalTimeline.slice(0, 1000)}`);

    // Finalize video recording cleanly.
    recording = false;
    await capturePromise;
    if (ffmpegProc) {
      ffmpegProc.stdin.end();
      await new Promise((resolve) => ffmpegProc.on("close", resolve));
      const stat = fs.statSync(OUT_MP4);
      console.log(`[demo] Recorded ${OUT_MP4} (${(stat.size / (1024 * 1024)).toFixed(2)} MiB)`);
    }
    console.log("[demo] SUCCESS — all 5 acts verified end-to-end!");
  } finally {
    cleanup();
  }
}

main().catch((err) => {
  console.error("[demo] FAILED:", err);
  process.exit(1);
});
