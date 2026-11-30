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

# Web Bot Auth signing at the egress node, on loopback: agentmesh-one, one
# egress node serving egress://shop.example with an oidc_federation broker and
# the example signer as its ext_proc inspector, and demo-site playing both the
# provider STS and a shop that only lets signed bots in.
#
# Usage: ./run.sh   (exits non-zero on any failed check)

set -euo pipefail

unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
AGENTMESH_ONE="${REPO_ROOT}/bin/agentmesh-one"
AGENTMESH_NODE="${REPO_ROOT}/bin/agentmesh-node"
WORK_DIR="${WORK_DIR:-$(mktemp -d /tmp/agentmesh-wba-XXXXXX)}"

CP_PORT="${CP_PORT:-18890}"
NODE_PORT="${NODE_PORT:-18891}"
SIGNER_PORT="${SIGNER_PORT:-18892}"
SITE_PORT="${SITE_PORT:-18893}"
CP_URL="http://127.0.0.1:${CP_PORT}"
NODE_URL="http://127.0.0.1:${NODE_PORT}"
SIGNATURE_AGENT="https://agents.example/.well-known/http-message-signatures-directory"
AUDIENCE="//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agents/providers/agentmesh"

FAILED=0
pass() { printf "  PASS  %-62s %s\n" "$1" "$2"; }
fail() { printf "  FAIL  %-62s %s\n" "$1" "$2" >&2; FAILED=1; }

stop() {
  local pid
  pid="$(cat "$1")"
  rm -f "$1"
  { kill "${pid}" && wait "${pid}"; } 2>/dev/null || true
}

cleanup() {
  for pidfile in "${WORK_DIR}"/*.pid; do
    [[ -f "${pidfile}" ]] && stop "${pidfile}"
  done
  if [[ "${KEEP_WORK_DIR:-0}" != "1" ]]; then rm -rf "${WORK_DIR}"; fi
}
trap cleanup EXIT

wait_http() {
  for _ in $(seq 1 60); do
    curl -sf "$1" >/dev/null 2>&1 && return 0
    sleep 0.25
  done
  echo "Timed out waiting for $2 at $1 (logs in ${WORK_DIR})" >&2
  exit 1
}

json_field() {
  python3 -c 'import json, sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"
}

if [[ ! -x "${AGENTMESH_ONE}" || ! -x "${AGENTMESH_NODE}" ]]; then
  echo "Building agentmesh-one and agentmesh-node..."
  make -C "${REPO_ROOT}" build >/dev/null
fi
(cd "${REPO_ROOT}" && go build -o "${WORK_DIR}/signer" ./development/examples/web-bot-auth/signer \
  && go build -o "${WORK_DIR}/demo-site" ./development/examples/web-bot-auth/demo-site)
mkdir -p "${WORK_DIR}/one" "${WORK_DIR}/node"

echo "== The operator's signing key and the directory sites fetch it from"
"${WORK_DIR}/signer" -generate-key "${WORK_DIR}/signing-key.pem"
"${WORK_DIR}/signer" -key "${WORK_DIR}/signing-key.pem" -directory > "${WORK_DIR}/directory.json"
KEY_ID="$(json_field keys < "${WORK_DIR}/directory.json" | python3 -c 'import ast, sys; print(ast.literal_eval(sys.stdin.read())[0]["kid"])')"
echo "  keyid ${KEY_ID}, to be served at ${SIGNATURE_AGENT}"

"${WORK_DIR}/demo-site" -addr "127.0.0.1:${SITE_PORT}" -directory "${WORK_DIR}/directory.json" \
  -audience "${AUDIENCE}" >"${WORK_DIR}/demo-site.log" 2>&1 &
echo $! > "${WORK_DIR}/demo-site.pid"

"${WORK_DIR}/signer" -listen "127.0.0.1:${SIGNER_PORT}" -key "${WORK_DIR}/signing-key.pem" \
  -signature-agent "${SIGNATURE_AGENT}" -v >"${WORK_DIR}/signer.log" 2>&1 &
echo $! > "${WORK_DIR}/signer.pid"

sed -e "s|127.0.0.1:18892|127.0.0.1:${SIGNER_PORT}|g" -e "s|127.0.0.1:18893|127.0.0.1:${SITE_PORT}|g" \
  "${SCRIPT_DIR}/policy.json" > "${WORK_DIR}/policy.json"

echo "== Booting agentmesh-one and the egress node"
"${AGENTMESH_ONE}" --bind-address 127.0.0.1 --port "${CP_PORT}" --data-dir "${WORK_DIR}/one" \
  --no-join-token --enroll-qr=false --policy-file "${WORK_DIR}/policy.json" \
  >"${WORK_DIR}/one.log" 2>&1 &
echo $! > "${WORK_DIR}/one.pid"
wait_http "${CP_URL}/readyz" "agentmesh-one"

"${AGENTMESH_ONE}" token create --server "${CP_URL}" --data-dir "${WORK_DIR}/one" \
  --max-usages 1 --description "egress node" 2>/dev/null \
  | awk '/^Token:/ {print $2}' > "${WORK_DIR}/node-token"
openssl rand -hex 16 > "${WORK_DIR}/api-token"
chmod 600 "${WORK_DIR}/node-token" "${WORK_DIR}/api-token"
API_TOKEN="$(cat "${WORK_DIR}/api-token")"

"${AGENTMESH_NODE}" run --control-plane "${CP_URL}" \
  --bootstrap-token-path "${WORK_DIR}/node-token" \
  --config "${SCRIPT_DIR}/node.yaml" --data-dir "${WORK_DIR}/node" \
  --listen /ip4/127.0.0.1/tcp/0 --bind-addr "127.0.0.1:${NODE_PORT}" \
  --api-token-path "${WORK_DIR}/api-token" --allow-loopback \
  --control-plane-sync-interval 2s \
  >"${WORK_DIR}/node.log" 2>&1 &
echo $! > "${WORK_DIR}/node.pid"
wait_http "${NODE_URL}/readyz" "agentmesh-node"

egress() {
  curl -s -o "${WORK_DIR}/resp.json" -w "%{http_code}" \
    -H "X-Mesh-Authentication: Bearer ${API_TOKEN}" "$@" "${NODE_URL}/egress/shop.example/products/42"
}

echo ""
echo "== An agent calls egress://shop.example through the node"
STATUS="000"
for _ in $(seq 1 40); do
  STATUS="$(egress)"
  [[ "${STATUS}" == "200" ]] && break
  sleep 0.25
done
if [[ "${STATUS}" == "200" && "$(json_field signed_by < "${WORK_DIR}/resp.json")" == "${KEY_ID}" ]]; then
  pass "shop verified the operator's signature" "keyid ${KEY_ID}"
else
  fail "shop verified the operator's signature" "status ${STATUS}: $(cat "${WORK_DIR}/resp.json")"
fi
if [[ "$(json_field broker_token_received < "${WORK_DIR}/resp.json")" == "True" ]]; then
  pass "oidc_federation token arrived alongside the signature" "Authorization: Bearer ..."
else
  fail "oidc_federation token arrived alongside the signature" "$(cat "${WORK_DIR}/resp.json")"
fi

STATUS="$(egress -H 'Signature-Agent: sig1="https://attacker.example/dir"' -H 'Signature: sig1=:AAAA:')"
if [[ "${STATUS}" == "200" && "$(json_field signature_agent < "${WORK_DIR}/resp.json")" == "sig1=\"${SIGNATURE_AGENT}\"" ]]; then
  pass "a caller's own Signature-Agent is replaced" "200"
else
  fail "a caller's own Signature-Agent is replaced" "status ${STATUS}: $(cat "${WORK_DIR}/resp.json")"
fi

echo ""
echo "== Without the mesh, or without the signer"
STATUS="$(curl -s -o /dev/null -w "%{http_code}" -H "Host: shop.example" "http://127.0.0.1:${SITE_PORT}/products/42")"
[[ "${STATUS}" == "403" ]] && pass "unsigned request straight to the shop is refused" "403" \
  || fail "unsigned request straight to the shop is refused" "got ${STATUS}"

stop "${WORK_DIR}/signer.pid"
STATUS="$(egress)"
[[ "${STATUS}" != "200" ]] && pass "signer down: the node fails the request closed" "${STATUS}" \
  || fail "signer down: the node fails the request closed" "got 200"

echo ""
if [[ "${FAILED}" -ne 0 ]]; then
  echo "Some checks failed; logs in ${WORK_DIR} (set KEEP_WORK_DIR=1 to keep them)."
  exit 1
fi
echo "All checks passed."
