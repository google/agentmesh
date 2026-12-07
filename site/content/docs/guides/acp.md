---
title: "Remote coding agents (ACP)"
linkTitle: "Coding agents (ACP)"
weight: 4
description: "Supervise and steer coding agents (Antigravity, Claude Code, Codex, Gemini CLI) on your devbox from a phone (iOS/Android PWA) or editor (Zed, JetBrains, VS Code, Neovim, Emacs) over Agent Mesh with zero inbound ports, pairing codes, cross-mesh MCP tool injection, and disconnect-safe SSE replay."
---

Run your coding agent where your code, toolchain, and git credentials live—your
Linux workstation, remote VM, or build server—and steer it securely from your
**phone** (iOS Safari or Android Chrome via the **Agent Mesh Connect** web app)
or your **editor** (**Zed**, **JetBrains IDEs**, **VS Code**, **Neovim**, or
**Emacs**) over an Agent Mesh without opening inbound firewall ports, exposing
SSH, or trusting a cloud proxy with plaintext code.

<video controls playsinline preload="metadata" style="width:100%; border-radius:8px; box-shadow:0 4px 20px rgba(0,0,0,0.4); margin-bottom: 1.5rem;">
  <source src="../../../demo-remote-acp.mp4" type="video/mp4">
</video>

Source for the live walkthrough:
[`development/examples/remote-coding-acp/`](https://github.com/google/agentmesh/tree/main/development/examples/remote-coding-acp)
and the browser client in
[`sdk/js/examples/browser-acp/`](https://github.com/google/agentmesh/tree/main/sdk/js/examples/browser-acp).

---

## Architecture

Agent Mesh keeps the core mesh transport thin and protocol-agnostic
(`SERVICE_TYPE_ACP`, raw `/mesh/acp/1.0.0` stdio pass-through plus private
`/libp2p-http` transport), while `agentmesh-node` hosts an isolated in-process
**ACP supervisor** (`acp://<name>`) that owns coding-agent subprocesses,
SQLite WAL event history (`acp.db`), held permission prompts, and local
[LLM gateway](../llm-gateway/) session scoping:

```mermaid
flowchart LR
  subgraph Client["Laptop or Phone (zero inbound ports)"]
    Browser["Phone / Browser (Agent Mesh Connect PWA)<br/>IndexedDB Biscuit + session.fetch()"]
    IDE["Zed / JetBrains / VS Code / Neovim / Emacs<br/>agentmesh-node acp attach (stdio ACP)"]
  end

  subgraph Relay["Relay & Control Plane (agentmesh-one)"]
    One["agentmesh-one --tunnel cloudflare<br/>WSS Relay (Noise E2E encrypted)"]
  end

  subgraph Devbox["Devbox (agentmesh-node)"]
    Sup["ACP Supervisor (acp://devbox)<br/>• Pinned allowed_roots<br/>• Peer-bound pair codes<br/>• SQLite WAL (acp.db) + SSE replay"]
    GW["Local LLM Gateway & /mcp<br/>Ephemeral session tokens"]
    Agent["Coding Agent Subprocess<br/>agy / claude / codex / gemini"]
  end

  subgraph Ops["Private Ops Node (agentmesh-node)"]
    MCP["mcp://ops-telemetry<br/>Loopback-only MCP server"]
  end

  Browser -- "WSS + Noise + Biscuit<br/>POST/GET /acp (JSON-RPC + SSE)" --> One
  IDE -- "Noise + Biscuit" --> One
  One --> Sup
  Sup -- "stdin/stdout ACP" --> Agent
  Agent -- "LLM + injected /mcp" --> GW
  GW -- "Noise + Biscuit" --> MCP
```

Key properties:

- **Private to the mesh:** ACP services explicitly forbid external router HTTP
  ingress (`ExternalIngressAllowed() == false`). Only authenticated mesh peers
  with valid Biscuit credentials can dial `acp://<name>` over Noise-encrypted
  libp2p streams.
- **Disconnect-safe supervision:** Agent processes stay alive inside
  `agentmesh-node` even when a phone locks or a browser tab reloads. Every
  `session/update` and `session/request_permission` event is persisted to
  `acp.db` and replayed via `GET /acp?sessionId=<id>&afterSeq=<n>` (or
  `Last-Event-ID`).
- **Held permission approvals:** When an agent asks to edit a file or execute a
  command (`session/request_permission`), the supervisor holds the JSON-RPC
  request open until an authorized peer resolves it, optionally firing a
  content-free wake-up ping to `ntfy` or a webhook.
- **Automatic MCP & gateway integration:** For agents that advertise HTTP MCP
  capabilities (such as Antigravity `agy acp --process-per-session`),
  `agentmesh-node` automatically injects its local `/mcp` endpoint with a
  per-session capability token so the coding agent can invoke private remote MCP
  tools across the mesh when `acp.allow_remote_mcp_tools: true` is enabled.

---

## Quick start with `agentmesh-one --tunnel cloudflare`

### 1. Start a private mesh with a Cloudflare Quick Tunnel

No DNS, TLS certificates, or inbound firewall rules are needed. Cloudflare
carries Noise-encrypted libp2p WebSocket frames and never sees prompts, tool
outputs, or code:

```bash
agentmesh-one \
  --data-dir ./one-data \
  --tunnel cloudflare \
  --tunnel-install \
  --policy-file development/examples/remote-coding-acp/policy.json
```

Save the printed **Join Token** into a `0600` file (never pass tokens as CLI
flag values):

```bash
umask 077
printf '%s\n' "<JOIN_TOKEN>" > ./join-token
```

### 2. Configure and start `agentmesh-node` on your devbox

Create `node-devbox.yaml` pinning the allowed repository directory and requiring
a single-use pairing code:

```yaml
version: "v1alpha1"

gateway:
  enabled: true
  mode: both
  preference: mesh-first
  providers:
    - name: gemini
      protocol: gemini
      trust_zone: public
      base_url: "https://generativelanguage.googleapis.com"
      api_key_env: GEMINI_API_KEY
      models: ["gemini-3.1-pro-preview"]

acp:
  enabled: true
  service_name: devbox
  allowed_roots:
    - "/path/to/your/repo"
  # For OIDC-enrolled meshes, omit allowed_principals to bind strictly to your
  # own attested email. For bootstrap-enrolled agentmesh-one meshes without
  # OIDC, list exact peer IDs ("node:<peer-id>") or combine
  # "mesh:system:authenticated" with require_pair_code: true.
  allowed_principals:
    - "mesh:system:authenticated"
  require_pair_code: true
  allow_remote_mcp_tools: true
  auto_detect_agents: true
```

Start the devbox daemon:

```bash
export GEMINI_API_KEY="your-key"
agentmesh-node run \
  --control-plane https://<random>.trycloudflare.com \
  --bootstrap-token-path ./join-token \
  --config ./node-devbox.yaml \
  --data-dir ./devbox-data
```

Verify the supervisor and detected coding agents (`agy`, `claude`, `codex`,
`gemini`):

```bash
agentmesh-node acp status --data-dir ./devbox-data
```

You can also expose any directory ad-hoc on an already running daemon without
editing YAML:

```bash
agentmesh-node acp serve --dir . --agent agy --require-pair-code
```

### 3. Mint a single-use pairing code

When `require_pair_code: true` is enabled, any un-paired peer receives
`403 Forbidden: pair_code is required`. Mint a short-lived code on the devbox:

```bash
agentmesh-node pair --data-dir ./devbox-data
```

The first remote peer to present that code in the `X-AgentMesh-Pair-Code` header
spends the code and receives a peer-bound pairing grant persisted in `acp.db`.

### 4. Connect from a phone or browser (Agent Mesh Connect PWA)

The built-in **Agent Mesh Connect** web app (`agentmesh-webapp`, also mounted at
`/node/` on public testnets such as `https://bananas.sam-mesh.dev/node/`)
includes an **Agents** tab powered directly by `@agentmesh-p2p/sdk`. It works on
both **iOS Safari** and **Android Chrome** with no native install and no local
daemon.

See [Mobile integration (iOS and Android)](#mobile-integration-ios-and-android)
below for the QR pairing flow, **Add to Home Screen** setup, and push wake-ups,
or use the minimal standalone SDK example in
[`sdk/js/examples/browser-acp/`](https://github.com/google/agentmesh/tree/main/sdk/js/examples/browser-acp)
when building a custom browser UI.

---

## Mobile integration (iOS and Android)

Supervise running coding agents from your phone using **Agent Mesh Connect**
([preview guide](../../preview/webapp/)). Your phone joins the mesh as a
first-class libp2p peer over WebSocket/WebTransport + Noise, stores its key and
Biscuit credential in IndexedDB, and talks ACP JSON-RPC 2.0 + SSE directly to
your devbox.

### 1. Print a pairing QR code on the devbox

If your mesh serves Agent Mesh Connect at `<control-plane>/node/` (such as
`hub.sam-mesh.dev` or `bananas.sam-mesh.dev`), `agentmesh-node pair` targets it
automatically. If you run `agentmesh-webapp` at another HTTPS origin, pass
`--webapp-url` (or set `AGENTMESH_WEBAPP_URL`):

```bash
# Ad-hoc directory supervision + QR code:
agentmesh-node acp serve --dir . --agent agy --require-pair-code \
  --webapp-url https://app.example.com/

# Or mint a fresh single-use QR for an already configured daemon:
agentmesh-node pair --data-dir ./devbox-data --require-pair-code \
  --webapp-url https://app.example.com/
```

The QR code encodes a fragment-only deep link:

```text
https://app.example.com/#server=https://mesh.example.com&acp=<devbox-peer-id>/devbox&pair_code=<one-time-code>
```

Because every parameter sits after `#`, browsers never send `pair_code` to an
HTTP server, and Agent Mesh Connect strips the fragment from the address bar on
startup before any network request runs.

### 2. Pair and install on your phone

1. **Scan the QR code** with your iPhone or Android camera to open Agent Mesh
   Connect.
2. **Enroll once** (if this phone is not on the mesh yet): tap **Sign in** for
   OIDC-enabled meshes, or paste your mesh enrollment code/token and tap
   **Join**.
3. **Install as a PWA** so the browser keeps your PeerID and pairing grant:
   - **iOS Safari:** tap **Share → Add to Home Screen**. Safari can evict site
     storage for unpinned tabs after 7 days without a visit.
   - **Android Chrome:** open the menu and tap **Install app** (or **Add to Home
     screen**).
4. **Supervise from the Agents tab:** once the node is online, Agent Mesh
   Connect opens the **Agents** tab, redeems the single-use `pair_code` from
   memory (never written to `localStorage` or `sessionStorage`), binds your
   phone's PeerID in `acp.db`, and clears the code immediately.
5. You can also tap **Discover** in the **Agents** tab (or type `acp://devbox`)
   to find ACP hosts on your mesh without scanning a QR code once paired.

### 3. Screen lock, network switches, and push wake-ups

- **Disconnect-safe replay:** Locking your phone, switching between Wi-Fi and
  5G, or reloading the browser does not interrupt the coding agent on the devbox.
  When you return, Agent Mesh Connect resumes the same PeerID from IndexedDB,
  re-attaches to the active session without needing another pair code, and
  replays buffered events and any held `session/request_permission` card from
  SQLite WAL (`acp.db`).
- **Pending approval badge:** When a permission prompt is held on the devbox,
  the **Agents** tab lights up an indicator dot and pins a touch-friendly
  **Approval required** card with **Allow once** and **Reject** buttons.
- **Content-free push wake-ups (`ntfy`):** Configure an `ntfy` topic on the
  devbox so your phone buzzes while locked. Payloads carry only the service
  name, session ID, and opaque permission ID—never code, prompts, or diffs:

```yaml
acp:
  notifications:
    ntfy_url: "https://ntfy.sh/my-private-devbox-topic"
    ntfy_token_path: "/home/me/.config/agentmesh/ntfy.token"
    min_interval: "15s"
```

### Choosing between the web app and the Android app

| Client | Platforms | Best for |
| --- | --- | --- |
| **Agent Mesh Connect (Web / PWA)** ([docs](../../preview/webapp/)) | iOS Safari, Android Chrome, desktop browsers | Remote coding-agent supervision (**Agents** tab), QR deep-link pairing, held permission approvals, zero app-store install. |
| **Agent Mesh Connect (Android)** ([docs](../../preview/mobile/)) | Android 10+ | The same web app, **Agents** tab included, installed as an app: it needs no web server, and a scanned or shared `mesh://enroll` code opens it. A pairing QR code opens the web app in the browser instead. |
| **`sdk/js/examples/browser-acp/`** | Any modern browser | Minimal standalone reference app for embedding ACP into your own web UI with `@agentmesh-p2p/sdk`. |

---

## Editor integrations (Zed, JetBrains, VS Code, Neovim, Emacs)

Any ACP-capable editor that spawns a stdio ACP server can attach directly to
your remote devbox over the mesh via `agentmesh-node acp attach`—no TCP port
forwarding, SSH tunnel, or blind WebSocket proxy is needed.

### Prerequisites on your laptop

1. Join your laptop's `agentmesh-node` to the same mesh and keep it running in
   the background:

   ```bash
   agentmesh-node run --daemonize
   ```

2. Find the absolute path to `agentmesh-node` (`which agentmesh-node`). GUI
   editors on macOS and Linux often inherit a minimal `PATH` that omits
   `/usr/local/bin` or `~/go/bin`, so always use the full path in editor config.
3. If the devbox enforces `require_pair_code: true`, pair your laptop once from
   a terminal so you never put secrets inside editor configuration files:

   ```bash
   # Save the single-use code printed by `agentmesh-node pair` on the devbox:
   umask 077
   printf '%s\n' "<PAIR_CODE>" > /tmp/devbox-pair.code

   # Redeem once via an initialize handshake (binds your laptop PeerID in acp.db):
   printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}\n' \
     | agentmesh-node acp attach acp://devbox --pair-code-path /tmp/devbox-pair.code
   rm -f /tmp/devbox-pair.code
   ```

4. **Workspace paths (`--cwd` and auto-remap):** Editors pass your local laptop
   folder as `cwd` in `session/new`. When the devbox exposes a single directory
   in `acp.allowed_roots`, `acp attach` automatically remaps a mismatched local
   `cwd` to that remote root. When the devbox exposes multiple roots, pass
   `--cwd /path/to/remote/repo` explicitly.
5. **Target form:** Use `acp://devbox` to discover the devbox through the mesh
   DHT, or `<devbox-peer-id>/devbox` to pin a specific peer ID.

### Zed

Add a custom ACP agent server in `~/.config/zed/settings.json`:

```json
{
  "agent_servers": {
    "Devbox (Agent Mesh)": {
      "type": "custom",
      "command": "/usr/local/bin/agentmesh-node",
      "args": [
        "acp",
        "attach",
        "acp://devbox",
        "--agent",
        "agy",
        "--cwd",
        "/path/to/your/repo"
      ]
    }
  }
}
```

Open the Agent Panel in Zed and select **Devbox (Agent Mesh)**.

### JetBrains IDEs (IntelliJ IDEA, GoLand, PyCharm, WebStorm)

Configure a custom ACP agent in `~/.jetbrains/acp.json`:

```json
{
  "agent_servers": {
    "Devbox (Agent Mesh)": {
      "type": "custom",
      "command": "/usr/local/bin/agentmesh-node",
      "args": [
        "acp",
        "attach",
        "acp://devbox",
        "--agent",
        "claude",
        "--cwd",
        "/path/to/your/repo"
      ]
    }
  }
}
```

Reload the AI Assistant tool window and pick **Devbox (Agent Mesh)** from the
agent selector.

### VS Code

Install the **ACP Client** extension (`formulahendry.vscode-acp`) and add the
server in your VS Code `settings.json`:

```json
{
  "acp.agents": [
    {
      "name": "Devbox (Agent Mesh)",
      "command": "/usr/local/bin/agentmesh-node",
      "args": [
        "acp",
        "attach",
        "acp://devbox",
        "--agent",
        "agy",
        "--cwd",
        "/path/to/your/repo"
      ]
    }
  ]
}
```

### Neovim (`codecompanion.nvim`)

Extend a `codecompanion.nvim` ACP adapter so its stdio command runs
`agentmesh-node acp attach`:

```lua
require("codecompanion").setup({
  adapters = {
    acp = {
      devbox = function()
        return require("codecompanion.adapters").extend("claude_code", {
          commands = {
            default = {
              "/usr/local/bin/agentmesh-node",
              "acp",
              "attach",
              "acp://devbox",
              "--agent",
              "claude",
              "--cwd",
              "/path/to/your/repo",
            },
          },
        })
      end,
    },
  },
  interactions = {
    chat = { adapter = "devbox" },
  },
})
```

### Emacs (`agent-shell`)

Register an ACP config in `init.el` with `agent-shell`:

```elisp
(add-to-list
 'agent-shell-agent-configs
 (agent-shell-make-agent-config
  :identifier 'devbox-agentmesh
  :mode-line-name "Devbox (Agent Mesh)"
  :buffer-name "Devbox (Agent Mesh)"
  :shell-prompt "devbox> "
  :client-maker
  (lambda (buffer)
    (agent-shell--make-acp-client
     :command "/usr/local/bin/agentmesh-node"
     :command-params '("acp" "attach" "acp://devbox"
                       "--agent" "claude"
                       "--cwd" "/path/to/your/repo")
     :context-buffer buffer))))
```

### IDE ↔ Phone session handoff

Because sessions live inside the devbox supervisor (`acp.db`), you can start a
task in your editor and keep steering it from your phone—or vice versa—without
restarting the agent:

- **IDE → Phone:** List active session IDs with `agentmesh-node acp status` on
  the devbox, then run `agentmesh-node pair --session <session-id>` to print a
  QR code that opens directly into that live session in Agent Mesh Connect.
- **Phone → IDE:** Pass `--session <session-id> --after-seq 0` in your editor's
  `acp attach` args. When the editor sends `session/new`, `acp attach`
  transparently maps it onto `session/load` for `<session-id>` and replays the
  buffered transcript from `acp.db`.

---

## Supported coding agents

`agentmesh-node` auto-detects these ACP agents on `PATH` and lets you add or
override any ACP-compatible command under `acp.agents:`:

| ID | Agent | Binary probed on `PATH` | Default args |
| --- | --- | --- | --- |
| `agy` | Antigravity | `agy` | `acp --process-per-session` |
| `claude` | Claude Code | `claude-agent-acp` (fallback `claude-code-acp`) | _(none)_ |
| `codex` | Codex | `codex-acp` | _(none)_ |
| `gemini` | Gemini CLI | `gemini` | `--acp` |

---

## Security defaults

| Control | Default behavior |
| --- | --- |
| Workspace scope | **Deny by default.** `acp.allowed_roots` must be set; roots are canonicalized and pinned at startup to block symlink escapes and path traversal. |
| Caller identity | **Same-owner binding** on OIDC-enrolled hosts (matches attested `email`). **Fail closed** on bootstrap-enrolled nodes unless `acp.allowed_principals` is explicitly configured. |
| Pairing codes | Sent exclusively in the `X-AgentMesh-Pair-Code` header (never URL query parameters), verified in constant time, single-use, and bound to the redeeming PeerID. |
| External ingress | Always refused (`ExternalIngressAllowed() == false`); ACP is strictly mesh-internal. |
| Push notifications | Optional `ntfy_url` / `webhook_url` payloads are strictly content-free wake-ups (service name, session ID, opaque permission ID—no code, prompts, or diffs). |

---

## Run the full example and automated tests

The complete 5-act demo—including `ops-box` (`mcp://ops-telemetry`), `devbox`
(`acp://devbox` + Antigravity), and the standalone browser client—lives in
[`development/examples/remote-coding-acp/`](https://github.com/google/agentmesh/tree/main/development/examples/remote-coding-acp):

```bash
export GEMINI_API_KEY="your-key"
make -C development/examples/remote-coding-acp run
```

To run the automated unit, editor integration, and mobile PWA tests locally:

```bash
# Webapp ACP deep-link, SSE parser, and asset/CSP unit tests
node --test internal/webapp/model.test.mjs
go test -race ./internal/webapp/... ./internal/acp/...

# Real-binary stdio editor integration test (pairing, cwd auto-remap, DHT discovery, replay)
go test -v -race -run TestACPEditorAttach ./tests/integration/...

# Mobile-viewport (390x844 touch) Playwright E2E test against real binaries
make all
cd tests/ui && npx playwright test acp-mobile.spec.js
```
