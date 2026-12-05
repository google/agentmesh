# Remote Coding Agents (ACP): 5-Act Recording Script

`record.sh` runs `capture_demo.mjs` against real `agentmesh-one`, two real `agentmesh-node` processes, real `agy acp --process-per-session`, and the real Browser ACP client (`sdk/js/examples/browser-acp/`) rendered inside headless Chromium at 1920×1080 and encoded via `ffmpeg` to `site/static/demo-remote-acp.mp4`.

## Prerequisites

- Built Go binaries: `make build` (`./bin/agentmesh-one`, `./bin/agentmesh-node`)
- Built JS SDK: `cd sdk/js && npm run build`
- Antigravity CLI (`agy`) on `PATH` or at `~/.gemini/bin/agy`
- Live LLM credentials for the recorded demo: `GEMINI_API_KEY` (or `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OLLAMA_URL`, or `DIRECT_AGY_AUTH=1` after `agy acp --login`)
- Headless Chromium (`CHROME_BIN` or Playwright cache) and `ffmpeg`

## Acts

1. **Act 1 · Quick Tunnel & Browser Enrollment**
   - Starts `agentmesh-one --tunnel cloudflare --tunnel-install` with Default-Deny `policy.json`.
   - Starts `ops-box` publishing `mcp://ops-telemetry` and `devbox` hosting `acp://devbox` pinned to `checkout-slo/`.
   - Browser tab clicks **1. Join Mesh**, enrolls via `@agentmesh-p2p/sdk`, stores its Biscuit in IndexedDB, and strips the join token from the URL bar.
2. **Act 2 · Zero-Trust Pair (Deny → Pair → Allow)**
   - Browser clicks **2. Connect ACP** without a pair code → refused with `403 Forbidden: pair_code is required`.
   - Operator runs `agentmesh-node pair --no-qr` on the devbox to mint a single-use code.
   - Browser sends the code in `X-AgentMesh-Pair-Code` → binds its PeerID to `acp://devbox` (**Paired (Peer-Bound)**).
3. **Act 3 · Antigravity + Cross-Mesh MCP Tool Injection**
   - Browser starts a new session (`session/new`), spawning `agy acp --process-per-session` on the devbox with `agentmesh`'s local `/mcp` server injected automatically.
   - Prompt asks Antigravity to query `mcp://ops-telemetry` (`get_canary_alert`), fix `ratelimit/budget.go`, add tests, and run `go test -v ./...`.
4. **Act 4 · Disconnect-Safe Reload & Permission Approval**
   - When Antigravity pauses on `session/request_permission`, the browser clicks **↻ Reload Tab** (`location.reload()` with zero token).
   - The reloaded tab resumes the exact same PeerID from IndexedDB, calls `session/load`, replays all durable events from SQLite WAL (`acp.db`) over SSE, and re-displays the held permission card.
   - Clicking **Allow** resumes Antigravity on the devbox.
5. **Act 5 · Real Diff & Passing Tests**
   - Devbox runs `agentmesh-node acp status`, `git diff ratelimit/budget.go`, and `go test -v ./...` showing the real code change and passing tests.
