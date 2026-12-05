# Agent Mesh

<p align="center">
  <img alt="Agent Mesh" src="site/content/docs/agentmesh_logo.png" width="480" />
</p>

**Agent Mesh** is a private network for AI agents. A
node runs next to an agent and gives it three things: a way to publish tools
and models to the network, a way to find and call what other nodes publish,
and an identity every other node can verify. Nodes connect directly when they
can and through relays when they cannot, so the network works across laptops,
containers, clusters and phones behind NAT.

> **Note:** We have updated the name to **Agent Mesh** to better align with the goals of the project in the ecosystem.

Two properties hold everywhere:

- **Nothing is reachable by default.** A node exposes no services until its
  configuration says so, and no node may call a service the mesh policy has
  not granted. Grants are evaluated on service names, never on addresses.
- **Identity comes from your identity provider.** A node enrolls with an
  OpenID Connect token or a bootstrap token, and the control plane
  turns that into a short-lived, offline-verifiable credential bound to the
  node's own key.

## Try it

### Local LLM gateway for coding agents (no mesh required)

Use `agentmesh-node` immediately as a local multi-protocol LLM gateway for
Google Antigravity (`agy`), Claude Code, Codex CLI, and Gemini CLI—with a
desktop menu bar / system tray switcher (`agentmesh-tray`), OS background
service management (`launchd` / `systemd --user` / Windows Task Scheduler),
live trust-zone switching (`public`, `mesh`, `both`, `offline`), and token/cost
tracking.

**Install on your OS:**

- **macOS (Homebrew or install script):**
  ```bash
  brew tap google/agentmesh https://github.com/google/agentmesh
  brew install agentmesh && brew services start agentmesh
  # or: curl -sL https://google.github.io/agentmesh/install.sh | bash
  ```
- **Linux (`.deb` / `.rpm` / `.apk`, signed APT/DNF repos, or install script):**
  ```bash
  curl -sL https://google.github.io/agentmesh/install.sh | bash
  ```
  Native `.deb`, `.rpm`, and `.apk` packages are attached to every
  [GitHub Release](https://github.com/google/agentmesh/releases) (bundling
  `agentmesh-node`, `agentmesh-tray`, the `systemd --user` unit, and the
  portable Agent Plugin at `/usr/share/agentmesh/plugin/`). See
  [Quick start](https://google.github.io/agentmesh/docs/getting-started/quickstart/#linux)
  for signed APT/DNF repository setup.
- **Windows (Scoop or PowerShell):**
  ```powershell
  scoop install agentmesh
  # or from the in-repo bucket:
  # scoop bucket add agentmesh https://github.com/google/agentmesh && scoop install agentmesh/agentmesh
  # or via PowerShell installer (also installs agentmesh-tray.exe):
  irm https://google.github.io/agentmesh/install.ps1 | iex
  ```

**Start the background service, desktop tray, and wrap your coding agent:**

```bash
agentmesh-node init --service                 # detect CLIs/keys/Ollama, install skills, enable OS service
agentmesh-tray &                              # macOS menu bar / Linux & Windows system tray switcher
agentmesh-node wrap -- agy                    # or claude, codex, gemini — injects ephemeral session tokens
agentmesh-node usage --by zone                # view tokens, public spend, and avoided spend
```

<p align="center">
  <img alt="Agent Mesh desktop menu bar and system tray switcher showing live trust-zone modes and active model pinning across private mesh, local Ollama, and cloud models" src="site/static/images/agentmesh-tray-models.png" width="760" />
</p>

Switch providers or trust zones live from `agentmesh-tray`, the CLI
(`agentmesh-node mode mesh|public|both|offline`, `agentmesh-node use <provider>:<model>`),
or the local web dashboard (`agentmesh-node ui`), and hot-attach to a private
Agent Mesh at any time with `agentmesh-node join <control-plane-url>`. Install
the portable [Agent Plugins v1.0.0](agents/plugin.json) package (`agents/`) to
expose live gateway & private mesh MCP tools (`agentmesh-node mcp-stdio`) across
Antigravity, Claude Code, Codex, Cursor, and VS Code with zero hardcoded tokens.
See the [LLM gateway guide & recorded demo](https://google.github.io/agentmesh/docs/guides/llm-gateway/).

### Join an Agent Mesh

```bash
curl -sL https://google.github.io/agentmesh/install.sh | bash  # agentmesh-node, mcp-client and friends
agentmesh-node join https://bananas.sam-mesh.dev               # one-time login
agentmesh-node run --daemonize                                 # local MCP server on 127.0.0.1:8080
agentmesh-node skill install                                   # teach your agent to use it
```

Your agent now has tools that discover and call services across the mesh,
and an OpenAI-compatible endpoint that routes model requests to whoever
serves the model. `bananas.sam-mesh.dev` is a shared developer testnet with
no uptime promise; the [quick start](https://google.github.io/agentmesh/docs/getting-started/quickstart/)
walks through it, and [your own mesh](https://google.github.io/agentmesh/docs/getting-started/your-own-mesh/)
runs a control plane on your laptop in one command.

To run a control plane of your own without installing anything, open a
GitHub codespace with the released binaries and run `make testnet`. It
starts on a public `https` URL that your laptop and phone can enroll into,
on your GitHub account's free quota:

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/google/agentmesh?quickstart=1&devcontainer_path=.devcontainer%2Ftestnet%2Fdevcontainer.json)

The [Codespaces guide](https://google.github.io/agentmesh/docs/guides/codespaces/) has the
steps, what persists and what stops.

## What is in a mesh

| Program | Role |
|---|---|
| `agentmesh-control-plane` | Verifies who is joining, issues each node a signed credential, and holds the policy that says who may call what. |
| `agentmesh-router` | A well-known peer that nodes connect to first. Relays traffic between nodes that cannot reach each other and hosts the discovery table. |
| `agentmesh-node` | Runs next to your agent or service. Works standalone as a local-first multi-protocol LLM gateway (`init`, `service`, `wrap`, `mode`, `usage`, `ui`, `mcp-stdio`) and hot-attaches to a mesh to serve local backends and expose remote MCP tools, A2A agents, and inference models. |
| `agentmesh-tray` | Optional desktop menu bar / system tray switcher for macOS, Linux, and Windows. Switches trust-zone modes, pins `mesh:*` or local models, shows 5h spend/savings, and opens `/ui` over `operator.sock`. |
| `agentmesh-one` | The control plane, a router and a web console in one binary, for laptops and small deployments. |

## Documentation

[google.github.io/agentmesh/docs](https://google.github.io/agentmesh/docs/) is built from `site/`.

- [Getting started](https://google.github.io/agentmesh/docs/getting-started/): one node on the testnet, then a mesh of your own.
- [Concepts](https://google.github.io/agentmesh/docs/concepts/): architecture, identity and enrollment, authorization, networking.
- [Guides](https://google.github.io/agentmesh/docs/guides/): local-first LLM gateway, exposing services, connecting agent clients, headless enrollment, Kubernetes, Cloud Run.
- [Reference](https://google.github.io/agentmesh/docs/reference/): every flag, configuration key, HTTP route and policy field.
- [Preview](https://google.github.io/agentmesh/docs/preview/): sandboxed agents and the mobile app, which work but are still settling.
- [Contributing](https://google.github.io/agentmesh/docs/contributing/): building, testing and the local kind environment.

The repository has a dev container with the Go, Node and Python toolchains
and Docker, so you can build and test in a codespace or in VS Code without
installing anything:

[![Develop in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/google/agentmesh?quickstart=1)

## Status

Agent Mesh is pre-1.0. The node, routers, control plane, identity and policy model
are stable in shape and exercised by the test suite and two public testnets;
see [ROADMAP.md](ROADMAP.md) for the release plan. Sandboxed agent blueprints
and the mobile app are in preview.

## License and disclaimer

Apache-2.0; see [LICENSE](LICENSE). This is not an officially supported
Google product, and it is not eligible for the
[Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security).
