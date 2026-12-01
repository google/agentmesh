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

# Runs the native, zero-sidecar Signed Egress (RFC 9421 + Web Bot Auth + UCP
# 2026-08-25) example live against https://flowers.ucpsandbox.com using only
# stock agentmesh-one and agentmesh-node binaries.
#
# Usage:
#   ./development/examples/egress-commerce/run.sh
#   TUNNEL=cloudflare ./development/examples/egress-commerce/run.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
BIN_DIR="${REPO_ROOT}/bin"
HUB_PORT="${HUB_PORT:-28080}"
NODE_PORT="${NODE_PORT:-28081}"
TUNNEL="${TUNNEL:-}"

if [[ ! -x "${BIN_DIR}/agentmesh-one" || ! -x "${BIN_DIR}/agentmesh-node" ]]; then
  echo "==> Building agentmesh binaries..."
  make -C "${REPO_ROOT}" build
fi

WORK_DIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "${pid}" 2>/dev/null || true
  done
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

DATA_DIR="${WORK_DIR}/one"
NODE_DIR="${WORK_DIR}/node"
SECRETS_DIR="${WORK_DIR}/secrets"
mkdir -p "${DATA_DIR}" "${NODE_DIR}" "${SECRETS_DIR}"

# Generate a fresh P-256 PKCS#8 signing key in --secrets-dir (never in CLI flags).
openssl ecparam -name prime256v1 -genkey -noout \
  | openssl pkcs8 -topk8 -nocrypt -out "${SECRETS_DIR}/commerce-operator.pem"
chmod 600 "${SECRETS_DIR}/commerce-operator.pem"

API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
printf '%s\n' "${API_TOKEN}" > "${WORK_DIR}/api-token"
chmod 600 "${WORK_DIR}/api-token"

local_curl() {
  curl --noproxy 127.0.0.1,localhost "$@"
}

ONE_ARGS=(
  --data-dir "${DATA_DIR}"
  --bind-address 127.0.0.1
  --port "${HUB_PORT}"
  --enroll-qr=false
)
if [[ "${TUNNEL}" == "cloudflare" ]]; then
  ONE_ARGS+=(--tunnel cloudflare --tunnel-install)
fi

echo "==> Starting agentmesh-one (port ${HUB_PORT}${TUNNEL:+, tunnel=${TUNNEL}})..."
"${BIN_DIR}/agentmesh-one" "${ONE_ARGS[@]}" > "${WORK_DIR}/one.log" 2>&1 &
PIDS+=($!)

EXTERNAL_URL="http://127.0.0.1:${HUB_PORT}"
for _ in $(seq 1 90); do
  if [[ -f "${DATA_DIR}/admin-token" && -f "${DATA_DIR}/join-token" ]]; then
    if [[ "${TUNNEL}" == "cloudflare" ]]; then
      if TUNNEL_URL="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "${WORK_DIR}/one.log" | head -n1)" && [[ -n "${TUNNEL_URL}" ]]; then
        EXTERNAL_URL="${TUNNEL_URL}"
        break
      fi
    elif local_curl -sf "http://127.0.0.1:${HUB_PORT}/readyz" >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 0.5
done

ADMIN_TOKEN="$(tr -d '\r\n' < "${DATA_DIR}/admin-token")"
for _ in $(seq 1 40); do
  if local_curl -sf "http://127.0.0.1:${HUB_PORT}/info" | grep -q "${EXTERNAL_URL}/ingress"; then
    break
  fi
  sleep 0.5
done
echo "    Control plane / ingress base: ${EXTERNAL_URL}"

echo "==> Posting native policy.json (RFC 9421 + DHT ingress_documents + transforms)..."
local_curl -fsS -X POST "http://127.0.0.1:${HUB_PORT}/policies" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary "@${SCRIPT_DIR}/policy.json" >/dev/null

echo "==> Enrolling and starting stock agentmesh-node PEP (zero sidecars)..."
"${BIN_DIR}/agentmesh-node" join "http://127.0.0.1:${HUB_PORT}" \
  --bootstrap-token-path "${DATA_DIR}/join-token" \
  --data-dir "${NODE_DIR}" \
  --allow-loopback \
  > "${WORK_DIR}/join.log" 2>&1

"${BIN_DIR}/agentmesh-node" run \
  --data-dir "${NODE_DIR}" \
  --secrets-dir "${SECRETS_DIR}" \
  --bind-addr "127.0.0.1:${NODE_PORT}" \
  --listen /ip4/127.0.0.1/tcp/0 \
  --api-token-path "${WORK_DIR}/api-token" \
  --discovery-interval 500ms \
  --control-plane-sync-interval 2s \
  --allow-loopback \
  > "${WORK_DIR}/node.log" 2>&1 &
PIDS+=($!)

PEER_ID=""
for _ in $(seq 1 60); do
  if INFO_JSON="$(local_curl -sf -H "Authorization: Bearer ${API_TOKEN}" "http://127.0.0.1:${NODE_PORT}/debug/mesh-info" 2>/dev/null)"; then
    PEER_ID="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("peer_id") or d.get("PeerID") or "")' <<< "${INFO_JSON}")"
    if [[ -n "${PEER_ID}" ]]; then
      break
    fi
  fi
  sleep 0.25
done
if [[ -z "${PEER_ID}" ]]; then
  echo "ERROR: agentmesh-node did not start" >&2
  cat "${WORK_DIR}/node.log" >&2
  exit 1
fi

DOC_BASE="${EXTERNAL_URL}/ingress/${PEER_ID}"
echo "==> 1. Verifying signed DHT documents served directly by router (zero inbound hop to PEP)..."
for path in ".well-known/jwks.json" ".well-known/http-message-signatures-directory" ".well-known/ucp-profile.json"; do
  URL="${DOC_BASE}/${path}"
  for _ in $(seq 1 40); do
    if [[ "${EXTERNAL_URL}" == https://* ]]; then
      curl -fsS -D "${WORK_DIR}/hdr.txt" "${URL}" -o "${WORK_DIR}/body.json" 2>/dev/null && break
    else
      local_curl -fsS -D "${WORK_DIR}/hdr.txt" "${URL}" -o "${WORK_DIR}/body.json" 2>/dev/null && break
    fi
    sleep 0.5
  done
  echo "  GET ${URL}"
  grep -iE '^(HTTP/|content-type:|x-content-type-options:|content-security-policy:|signature:|signature-input:|content-digest:)' "${WORK_DIR}/hdr.txt" || true
done

echo "==> 2. Calling live UCP MCP search_catalog (flowers.ucpsandbox.com/mcp)..."
local_curl -fsS -X POST "http://127.0.0.1:${NODE_PORT}/egress/flowers.ucpsandbox.com/mcp" \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_catalog","arguments":{"catalog":{"query":"roses"}}}}' \
  | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d["result"]["structuredContent"]["products"]
print("  Returned {} live products; first: {} - {}".format(len(items), items[0]["id"], items[0]["title"]))
'

echo "==> 3. Calling live UCP MCP create_checkout (flowers.ucpsandbox.com/mcp)..."
local_curl -fsS -X POST "http://127.0.0.1:${NODE_PORT}/egress/flowers.ucpsandbox.com/mcp" \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"checkout":{"line_items":[{"item":{"id":"bouquet_roses"},"quantity":1}],"currency":"USD"}}}}' \
  | python3 -c '
import json, sys
sc = json.load(sys.stdin)["result"]["structuredContent"]
print("  checkout id={} status={} continue_url={}".format(sc["id"], sc["status"], sc["continue_url"]))
'

echo "==> 4. Calling live UCP REST checkout (flowers.ucpsandbox.com/ucp/checkout-sessions)..."
local_curl -fsS -D "${WORK_DIR}/rest-hdr.txt" -o "${WORK_DIR}/rest-body.json" \
  -X POST "http://127.0.0.1:${NODE_PORT}/egress/flowers.ucpsandbox.com/ucp/checkout-sessions" \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"line_items":[{"item":{"id":"bouquet_roses"},"quantity":1}],"currency":"USD"}'
head -n 1 "${WORK_DIR}/rest-hdr.txt"
python3 - "${WORK_DIR}/rest-body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  checkout id={d['id']} status={d['status']} continue_url={d['continue_url']}")
PY

echo "==> Done."
