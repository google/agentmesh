#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Starts the live Remote Coding Agents (ACP) stack interactively so you can
# open the Browser ACP client in Chrome or on your phone over a Cloudflare
# Quick Tunnel (zero inbound ports on the devbox).
#
# Environment knobs:
#   USE_TUNNEL=1          Use `agentmesh-one --tunnel cloudflare --tunnel-install` (default: 1)
#   GEMINI_API_KEY=...    Gemini Developer API key for Antigravity gateway routing
#   OPENAI_API_KEY=...    OpenAI API key (alternative)
#   ANTHROPIC_API_KEY=... Anthropic API key (alternative)
#   OLLAMA_URL=...        Local Ollama URL (alternative)
#   DIRECT_AGY_AUTH=1     Use direct `agy acp --login` session instead of local gateway
#   AGY_BIN=...           Explicit path to `agy` binary (auto-detected on PATH or ~/.gemini/bin/agy)

set -euo pipefail

EXAMPLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../../.." && pwd)"
BIN_DIR="${BIN_DIR:-$REPO_ROOT/bin}"
USE_TUNNEL="${USE_TUNNEL:-1}"
UI_PORT="${UI_PORT:-8095}"
OPS_MCP_PORT="${OPS_MCP_PORT:-19890}"
DEVBOX_GW_PORT="${DEVBOX_GW_PORT:-18080}"

if [[ ! -x "$BIN_DIR/agentmesh-one" || ! -x "$BIN_DIR/agentmesh-node" ]]; then
  echo "Building agentmesh-one and agentmesh-node..."
  mkdir -p "$BIN_DIR"
  (cd "$REPO_ROOT" && go build -o "$BIN_DIR/agentmesh-one" ./cmd/agentmesh-one && go build -o "$BIN_DIR/agentmesh-node" ./cmd/agentmesh-node)
fi

AGY_BIN="${AGY_BIN:-$(command -v agy 2>/dev/null || true)}"
if [[ -z "$AGY_BIN" && -x "$HOME/.gemini/bin/agy" ]]; then
  AGY_BIN="$HOME/.gemini/bin/agy"
fi
if [[ -z "$AGY_BIN" ]]; then
  echo "Error: could not find 'agy' on PATH or at \$HOME/.gemini/bin/agy" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agentmesh-acp-live-XXXXXX")"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

REPO_COPY="$WORK_DIR/checkout-slo"
cp -R "$EXAMPLE_DIR/sample-repo" "$REPO_COPY"
(cd "$REPO_COPY" && git init -q && git config user.email "demo@example.com" && git config user.name "Demo" && git add . && git -c commit.gpgsign=false commit -q -m "initial checkout-slo")

echo "Bundling sdk/js/examples/browser-acp..."
(cd "$REPO_ROOT/sdk/js" && npm run build >/dev/null && node scripts/bundle-browser.mjs examples/browser-acp/app.js "$WORK_DIR/browser-acp" --no-sourcemap >/dev/null)

mkdir -p "$WORK_DIR/one" "$WORK_DIR/ops" "$WORK_DIR/devbox"
ONE_LOG="$WORK_DIR/one.log"

if [[ "$USE_TUNNEL" == "1" ]]; then
  echo "Starting agentmesh-one with Cloudflare Quick Tunnel..."
  "$BIN_DIR/agentmesh-one" \
    --data-dir "$WORK_DIR/one" \
    --policy-file "$EXAMPLE_DIR/policy.json" \
    --tunnel cloudflare \
    --tunnel-install \
    --enroll-qr=false \
    --log-level warn >"$ONE_LOG" 2>&1 &
else
  echo "Starting local agentmesh-one on 127.0.0.1..."
  "$BIN_DIR/agentmesh-one" \
    --data-dir "$WORK_DIR/one" \
    --policy-file "$EXAMPLE_DIR/policy.json" \
    --bind-address 127.0.0.1 \
    --port 0 \
    --enroll-qr=false \
    --log-level warn >"$ONE_LOG" 2>&1 &
fi
PIDS+=($!)

API_URL=""
JOIN_TOKEN=""
for _ in $(seq 1 120); do
  API_URL="$(awk '/^API URL:/ {print $3; exit}' "$ONE_LOG" 2>/dev/null || true)"
  JOIN_TOKEN="$(awk '/^Join Token:/ {print $3; exit}' "$ONE_LOG" 2>/dev/null || true)"
  if [[ -n "$API_URL" && -n "$JOIN_TOKEN" ]]; then
    break
  fi
  sleep 0.5
done
if [[ -z "$API_URL" || -z "$JOIN_TOKEN" ]]; then
  echo "Failed waiting for agentmesh-one startup:" >&2
  cat "$ONE_LOG" >&2
  exit 1
fi

umask 077
printf '%s\n' "$JOIN_TOKEN" >"$WORK_DIR/join-token"

echo "Starting private ops-telemetry MCP server and ops-box node..."
OPS_MCP_PORT="$OPS_MCP_PORT" python3 "$EXAMPLE_DIR/ops_mcp_server.py" >"$WORK_DIR/ops-mcp.log" 2>&1 &
PIDS+=($!)

sed "s|__OPS_MCP_PORT__|$OPS_MCP_PORT|g" "$EXAMPLE_DIR/node-ops.yaml.tmpl" >"$WORK_DIR/node-ops.yaml"
"$BIN_DIR/agentmesh-node" run \
  --control-plane "$API_URL" \
  --bootstrap-token-path "$WORK_DIR/join-token" \
  --config "$WORK_DIR/node-ops.yaml" \
  --data-dir "$WORK_DIR/ops" \
  --bind-addr= \
  --allow-loopback \
  --discovery-interval 500ms \
  --log-level warn >"$WORK_DIR/ops-node.log" 2>&1 &
PIDS+=($!)

GW_PROVIDERS="  providers: []"
GEMINI_MODEL="${GEMINI_MODEL:-gemini-3.1-pro-preview}"
if [[ -n "${GEMINI_API_KEY_PATH:-}" ]]; then
  GW_PROVIDERS=$(cat <<EOF
  providers:
    - name: gemini
      protocol: gemini
      trust_zone: public
      base_url: "https://generativelanguage.googleapis.com"
      api_key_path: "$GEMINI_API_KEY_PATH"
      models: ["$GEMINI_MODEL"]
EOF
)
elif [[ -n "${GEMINI_API_KEY:-}" ]]; then
  GW_PROVIDERS=$(cat <<EOF
  providers:
    - name: gemini
      protocol: gemini
      trust_zone: public
      base_url: "https://generativelanguage.googleapis.com"
      api_key_env: GEMINI_API_KEY
      models: ["$GEMINI_MODEL"]
EOF
)
elif [[ -n "${OPENAI_API_KEY:-}" ]]; then
  GW_PROVIDERS=$(cat <<'EOF'
  providers:
    - name: openai
      protocol: openai-chat
      trust_zone: public
      base_url: "https://api.openai.com"
      api_key_env: OPENAI_API_KEY
      models: ["gpt-4.1", "gpt-4.1-mini"]
EOF
)
elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
  GW_PROVIDERS=$(cat <<'EOF'
  providers:
    - name: anthropic
      protocol: anthropic
      trust_zone: public
      base_url: "https://api.anthropic.com"
      api_key_env: ANTHROPIC_API_KEY
      models: ["claude-sonnet-4-6"]
EOF
)
elif [[ -n "${OLLAMA_URL:-}" ]]; then
  GW_PROVIDERS=$(cat <<EOF
  providers:
    - name: ollama
      protocol: openai-chat
      trust_zone: on-device
      auth: none
      base_url: "$OLLAMA_URL"
      models: ["${OLLAMA_MODEL:-qwen2.5-coder:7b}"]
EOF
)
fi

CUSTOM_AGENTS=$(cat <<EOF
  agents:
    - id: agy
      name: "Antigravity"
      command: ["$AGY_BIN", "acp", "--process-per-session"]
EOF
)

python3 - "$EXAMPLE_DIR/node-devbox.yaml.tmpl" "$WORK_DIR/node-devbox.yaml" "$REPO_COPY" "$GW_PROVIDERS" "$CUSTOM_AGENTS" <<'PY'
import sys
tmpl_path, out_path, repo_dir, gw_prov, custom_agents = sys.argv[1:6]
raw = open(tmpl_path, encoding="utf-8").read()
raw = raw.replace("__REPO_DIR__", repo_dir).replace("__GATEWAY_PROVIDERS__", gw_prov).replace("__CUSTOM_AGENTS__", custom_agents)
open(out_path, "w", encoding="utf-8").write(raw)
PY

echo "Starting devbox node (acp://devbox)..."
BIND_FLAG="--bind-addr=127.0.0.1:$DEVBOX_GW_PORT"
if [[ "${DIRECT_AGY_AUTH:-0}" == "1" ]]; then
  BIND_FLAG="--bind-addr="
fi
PATH="$(dirname "$AGY_BIN"):$PATH" "$BIN_DIR/agentmesh-node" run \
  --control-plane "$API_URL" \
  --bootstrap-token-path "$WORK_DIR/join-token" \
  --config "$WORK_DIR/node-devbox.yaml" \
  --data-dir "$WORK_DIR/devbox" \
  "$BIND_FLAG" \
  --allow-loopback \
  --log-level info >"$WORK_DIR/devbox.log" 2>&1 &
PIDS+=($!)

DEVBOX_PEER=""
for _ in $(seq 1 60); do
  DEVBOX_PEER="$("$BIN_DIR/agentmesh-node" acp status --data-dir "$WORK_DIR/devbox" 2>/dev/null | sed -n 's/.*peer: \(12D3Koo[^ )]*\).*/\1/p' | head -n1 || true)"
  if [[ -n "$DEVBOX_PEER" ]]; then
    break
  fi
  sleep 0.5
done
if [[ -z "$DEVBOX_PEER" ]]; then
  echo "Failed waiting for devbox ACP supervisor:" >&2
  cat "$WORK_DIR/devbox.log" >&2
  exit 1
fi

python3 -m http.server "$UI_PORT" --bind 127.0.0.1 --directory "$WORK_DIR/browser-acp" >/dev/null 2>&1 &
PIDS+=($!)

ALLOW_INSECURE="false"
[[ "$USE_TUNNEL" == "0" ]] && ALLOW_INSECURE="true"

echo ""
echo "══════════════════════════════════════════════════════════════════"
echo "Remote Coding Agents (ACP) Live Stack Ready!"
echo ""
echo "Mesh Control Plane:  $API_URL"
echo "Devbox Peer ID:      $DEVBOX_PEER"
echo "ACP Service:         acp://devbox  (root: $REPO_COPY)"
echo "Ops MCP Service:     mcp://ops-telemetry"
echo ""
echo "1. Open the Browser ACP client:"
echo "   http://127.0.0.1:$UI_PORT/?controlPlaneUrl=$API_URL&peerId=$DEVBOX_PEER&service=devbox&allowInsecure=$ALLOW_INSECURE"
echo "   Join token (paste in Join Token field): $JOIN_TOKEN"
echo ""
echo "2. Mint a one-time pairing code from another terminal:"
echo "   $BIN_DIR/agentmesh-node pair --data-dir $WORK_DIR/devbox"
echo ""
echo "Press Ctrl-C to stop all demo processes."
echo "══════════════════════════════════════════════════════════════════"
wait
