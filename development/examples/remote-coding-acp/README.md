# Remote Coding Agents (ACP) over Agent Mesh

Steer a real **Antigravity (`agy acp --process-per-session`)** coding agent running inside a pinned repo on your devbox directly from a **zero-install Browser tab** (`@agentmesh-p2p/sdk`) over **`agentmesh-one --tunnel cloudflare`**, with zero open inbound ports and automatic cross-mesh MCP tool injection (`mcp://ops-telemetry`).

## Components

1. **`agentmesh-one --tunnel cloudflare --tunnel-install`** — Control Plane + libp2p WebSocket relay router behind a public `https://<id>.trycloudflare.com` URL. Cloudflare only sees Noise-encrypted libp2p frames.
2. **`ops-box` (`agentmesh-node` + `ops_mcp_server.py`)** — Publishes private `mcp://ops-telemetry` (`get_canary_alert`, `get_slo_target`) backed by a loopback-only MCP server.
3. **`devbox` (`agentmesh-node`)** — Hosts `acp://devbox` pinned to `sample-repo/`, requires a single-use pairing code (`require_pair_code: true`), runs the local LLM gateway, and spawns `agy acp --process-per-session` with `/mcp` automatically injected.
4. **Browser ACP Client (`sdk/js/examples/browser-acp/`)** — Enrolls directly in Chromium/Safari/Firefox using `@agentmesh-p2p/sdk`, persists its Biscuit credential in IndexedDB, talks ACP JSON-RPC + SSE over `/libp2p-http`, and survives full page reloads with durable replay from `acp.db`.

## Run interactively

```bash
export GEMINI_API_KEY="your-key"   # or OPENAI_API_KEY / ANTHROPIC_API_KEY / OLLAMA_URL / DIRECT_AGY_AUTH=1
make run
```

To run locally without Cloudflare Quick Tunnel:

```bash
USE_TUNNEL=0 make run
```

## Record the 1080p docs walkthrough MP4

```bash
export GEMINI_API_KEY="your-key"
make record
```

See [SCRIPT.md](./SCRIPT.md) for the full 5-act scene breakdown.
