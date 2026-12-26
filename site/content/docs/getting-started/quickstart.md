---
title: "Quick start"
linkTitle: "Quick start"
weight: 1
aliases:
  - /docs/quickstart/
---

This page installs `agentmesh-node`, enrolls it in the public `bananas.sam-mesh.dev`
testnet, and calls a tool hosted by another node. It takes a few minutes.

The testnet is a shared developer playground with no uptime commitment. See
[About the public testnets](../../#about-the-public-testnets). The steps are
the same for any mesh: replace the URL with your own control plane.

## 1. Install

All official install scripts verify SHA-256 checksums against `checksums.txt`
before installing.

### macOS

**Option A — Homebrew (recommended; includes `brew services` and builds native `agentmesh-tray`):**

```bash
brew tap google/agentmesh https://github.com/google/agentmesh
brew install agentmesh
brew services start agentmesh
agentmesh-tray &
```

*(Pass `--HEAD` to `brew install` if you want the latest `main` build ahead of a release tag.)*

**Option B — Shell installer:**

```bash
curl -sL https://google.github.io/agentmesh/install.sh | bash
agentmesh-node init --service
agentmesh-tray &
```

Installs `agentmesh-node`, `agentmesh-tray`, `agentmesh-one`, `mcp-client`, and
friends into `/usr/local/bin` (override with `AGENTMESH_INSTALL_DIR`).

### Linux

**Option A — Native distro package (recommended for Debian, Ubuntu, Fedora, RHEL, Alpine):**

Download the `.deb`, `.rpm`, or `.apk` package for `amd64` or `arm64` from the
[releases page](https://github.com/google/agentmesh/releases):

```bash
# Debian / Ubuntu:
sudo apt install ./agentmesh_*_amd64.deb

# Fedora / RHEL:
sudo dnf install ./agentmesh-*.x86_64.rpm

# Alpine:
sudo apk add --allow-untrusted ./agentmesh_*_x86_64.apk
```

The package installs `agentmesh-node`, `agentmesh-tray`, `agentmesh-control-plane`,
`agentmesh-router`, `agentmesh-one`, and `agentmesh-console` in `/usr/bin`, the
`systemd --user` service unit at `/usr/lib/systemd/user/agentmesh-node.service`,
and the portable Agent Plugins v1.0.0 package at `/usr/share/agentmesh/plugin/`.
Enable the user service and launch the tray:

```bash
systemctl --user enable --now agentmesh-node.service
agentmesh-tray &
```

*(On GNOME desktops, ensure the AppIndicator / StatusNotifierItem extension is
enabled so system tray icons appear in the top bar.)*

**Option B — Signed APT / DNF repository (automatic `apt upgrade` / `dnf upgrade`):**

Install from the signed repositories published at `google.github.io/agentmesh`:

```bash
# Debian / Ubuntu (APT):
curl -fsSL https://google.github.io/agentmesh/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/agentmesh-archive-keyring.gpg
curl -fsSL https://google.github.io/agentmesh/apt/agentmesh.sources | sudo tee /etc/apt/sources.list.d/agentmesh.sources >/dev/null
sudo apt update && sudo apt install agentmesh

# Fedora / RHEL (DNF):
sudo curl -fsSL https://google.github.io/agentmesh/rpm/agentmesh.repo -o /etc/yum.repos.d/agentmesh.repo
sudo dnf install agentmesh
```

**Option C — Shell installer (any Linux distro):**

```bash
curl -sL https://google.github.io/agentmesh/install.sh | bash
agentmesh-node init --service      # installs ~/.config/systemd/user/agentmesh-node.service
agentmesh-tray &
```

### Windows

**Option A — Scoop:**

```powershell
scoop install agentmesh
# or from the repository bucket directly:
# scoop bucket add agentmesh https://github.com/google/agentmesh
# scoop install agentmesh/agentmesh
```

**Option B — PowerShell installer (includes `agentmesh-tray.exe`):**

Run in PowerShell (5.1+ or PowerShell 7+):

```powershell
irm https://google.github.io/agentmesh/install.ps1 | iex
```

Installs `agentmesh-node.exe`, `agentmesh-tray.exe`, and companion tools into
`%LOCALAPPDATA%\AgentMesh\bin` and adds that folder to your user `PATH`
(override with `$env:AGENTMESH_INSTALL_DIR`). Then register the user-level logon
service (no administrator elevation required) and launch the system tray:

```powershell
agentmesh-node init --service
agentmesh-tray
```

### Build from source

With Go 1.27+:

```bash
go install github.com/google/agentmesh/cmd/agentmesh-node@latest
go install github.com/google/agentmesh/cmd/agentmesh-tray@latest
go install github.com/google/agentmesh/cmd/mcp-client@latest
```

### Optional: start immediately as a local LLM gateway (no mesh required)

If you want to wrap coding agents (`agy`, `claude`, `codex`, `gemini`) with
multi-provider routing, trust-zone switching (`public`, `mesh`, `both`,
`offline`), and token/spend tracking before joining a control plane, run:

```bash
agentmesh-node init --service         # detect CLIs/keys/Ollama, install skills, enable OS background service
agentmesh-tray &                      # optional: desktop menu bar / system tray switcher
agentmesh-node wrap -- agy            # or claude, codex, gemini
agentmesh-node usage --by zone        # view tokens, public spend, and avoided spend
```

You can hot-attach the running gateway to a mesh control plane at any time with
`agentmesh-node join <url>` without restarting your agent. See the
[Local-first LLM gateway guide](../../guides/llm-gateway/) for full options and
a recorded walkthrough.

## 2. Enroll with a control plane

Every node joins a mesh by enrolling with a running **control plane** at its
**URL**:

- **Shared public testnet (used below)**: `https://bananas.sam-mesh.dev` is an already-running control plane open to any developer; it authenticates in your browser.
- **Your own control plane**: start your own control plane with `agentmesh-one` on your workstation or in the cloud ([Your own mesh](../your-own-mesh/), [Cloud Run](../../guides/cloud-run/), or [SkyPilot](../../guides/skypilot/)) and copy the `API URL` and `agentmesh-node join` command printed in the `agentmesh-one` startup banner.

Enroll your node against the public testnet control plane:

```bash
agentmesh-node join https://bananas.sam-mesh.dev
```

The command opens a browser for the login. If no browser is available, it
prints a URL and a code to enter on another device. (When joining your own
`agentmesh-one` server before setting up OIDC, pass `--bootstrap-token-path <join-token-file>`
as shown in the `agentmesh-one` banner instead of logging in through a browser.)
When enrollment completes, the credential is stored under `~/.config/agentmesh/`.
You do this once per machine. Later starts reuse the stored identity and renew
it automatically.

## 3. Run the node

```bash
agentmesh-node run --daemonize
```

The node starts in the background, connects to the mesh, and prints where its
local API is:

```text
agentmesh-node is running in the background.
  PID       48213
  Endpoint  http://127.0.0.1:8080/mcp
  Socket    /home/you/.config/agentmesh/agentmesh.sock
  Token     /home/you/.config/agentmesh/api-token
  Logs      /home/you/.config/agentmesh/agentmesh-node.log
  Stop      kill 48213
```

The local API is served on two listeners. The TCP port requires the token
from the file shown. The Unix socket requires no token, because only your
user can open it. `--daemonize` generates the token on first use. To choose
the token yourself, set `AGENTMESH_API_TOKEN` or pass `--api-token-path`. Run the
command without `--daemonize` to keep the node in the foreground.

You can run `agentmesh-node run --daemonize` again at any time. If a node is
already running, the command does not start a second one. It prints the
address of the running node and exits.

## 4. Call a tool on the mesh

The node's local API is an MCP server. `mcp-client` is included with the shell
installers (`install.sh` / `install.ps1`) and `go install`, and is the quickest
way to talk to it from the command line. If you installed via Homebrew
(`agentmesh-node`, `agentmesh-one`, `agentmesh-tray`), `.deb`/`.rpm`/`.apk`
(which omit `mcp-client`), or Scoop (`agentmesh-node.exe`, `agentmesh-one.exe`),
either install `mcp-client` with
`go install github.com/google/agentmesh/cmd/mcp-client@latest` or connect any
MCP client (see [Connecting agents](../../guides/connecting-agents/)).

`mcp-client` reads the token from `AGENTMESH_API_TOKEN` or from the file named
by `-token-path`. Export the token once:

```bash
export AGENTMESH_API_TOKEN=$(cat ~/.config/agentmesh/api-token)
```

List the tools the node itself offers:

```bash
mcp-client -url http://127.0.0.1:8080/mcp -list
```

Find MCP services other nodes are publishing:

```bash
mcp-client -url http://127.0.0.1:8080/mcp \
  -tool discover_remote_services -args '{"type":"mcp"}'
```

Each result carries a `peer_id`. Ask one of them which tools it hosts:

```bash
mcp-client -url http://127.0.0.1:8080/mcp \
  -tool find_remote_tools -args '{"peer_id":"<peer-id>"}'
```

Then call one. The testnet runs the MCP reference `everything` server as a
demo. Its `add` tool adds two numbers:

```bash
mcp-client -url http://127.0.0.1:8080/mcp \
  -tool call_remote_tool \
  -args '{"peer_id":"<peer-id>","tool_name":"mcp://everything/add","arguments":{"a":2,"b":3}}'
```

The call left your machine over an authenticated peer-to-peer connection.
The node that hosts the service checked the mesh policy, ran the tool, and
returned the result the same way. Any MCP client can make the same calls.

MCP is one of three service types. The testnet also publishes `inference`
services, and the same node offers their models on an OpenAI-compatible
endpoint. The Unix socket needs no token:

```bash
curl -s --unix-socket ~/.config/agentmesh/agentmesh.sock http://localhost/v1/models
```

A completion request to `/v1/chat/completions` for one of those models is
routed to the node that serves it. The third type, `a2a`, is an agent that
speaks the A2A protocol; [Your own mesh](../your-own-mesh/) publishes a
model from your laptop and shows where each type fits.

## 5. Give your agent the skill

The MCP tools tell an agent what it can do. The Agent Mesh skill tells it when and
how to use them: start a node, discover services, describe a tool before
calling it, reach a mesh inference model. Install it once:

```bash
agentmesh-node skill install
```

This writes `SKILL.md` into the directories that the common agent harnesses
read: `~/.claude/skills/agentmesh/` for Claude Code and Claude Desktop,
`~/.gemini/config/skills/agentmesh/` for Antigravity,
`~/.gemini/skills/agentmesh/` for Gemini CLI, and
`~/.codex/skills/agentmesh/` for Codex CLI. Then register the node's
MCP endpoint with your agent. [Connecting agents](../../guides/connecting-agents/)
has the configuration for each client.

With the skill installed, you can ask an agent to "connect to the mesh" and
it brings a node online by itself. The one step it cannot do for you is the
`agentmesh-node join` login, which requires a person.

## Starting over

The node reuses whatever is in its data directory. To forget the mesh
identity but keep the node's key:

```bash
agentmesh-node reset
```

To delete everything the node stores, including its key (the node gets a new
peer ID and must enroll again):

```bash
agentmesh-node reset --all
```

Both commands refuse to run while a node is up. Stop the node first with the
`kill` command from the `--daemonize` output.

## Next

- [Local-first LLM gateway](../../guides/llm-gateway/) wraps Claude Code, Codex
  CLI, and Gemini CLI with trust-zone switching, usage tracking, and hot mesh
  attach.
- [Your own mesh](../your-own-mesh/) runs a control plane and router on your
  laptop in one command.
- [Exposing services](../../guides/exposing-services/) publishes a tool or a
  model from your node.
- [Architecture](../../concepts/architecture/) explains what just happened.
