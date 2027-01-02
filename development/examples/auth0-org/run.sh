#!/usr/bin/env bash
# Copyright 2027 Google LLC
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

# Runs policy.json on a local mesh: agentmesh-one, a node that publishes both
# services and one node that Sam and Alex share. demo-server stands in for
# Auth0. The last part removes a role and follows the token issued before.
# Everything listens on 127.0.0.1 and is removed on exit. KEEP_WORK_DIR=1
# keeps the work directory: logs, binaries, keys and tokens.

set -euo pipefail
umask 077
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy

cd "$(dirname "${BASH_SOURCE[0]}")"
IDP_PORT="${IDP_PORT:-18980}"
OTHER_IDP_PORT="${OTHER_IDP_PORT:-18981}"
CP_PORT="${CP_PORT:-18982}"
PROVIDER_PORT="${PROVIDER_PORT:-18983}"
SHARED_PORT="${SHARED_PORT:-18984}"

# An Auth0 ID token lasts 10h by default and the mesh credential for it 1h.
# These keep the token longer than the credential and let the script finish.
CREDENTIAL_TTL=30
ID_TOKEN_LIFETIME=60

IDP="http://127.0.0.1:${IDP_PORT}/"
OTHER_IDP="http://127.0.0.1:${OTHER_IDP_PORT}/"
CP="http://127.0.0.1:${CP_PORT}"
WORK_DIR="$(mktemp -d)"
failures=0

cleanup() {
  local pid
  for pid in $(jobs -p); do
    kill -9 "${pid}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [[ "${KEEP_WORK_DIR:-0}" == "1" ]]; then
    echo "Work directory kept: ${WORK_DIR}"
  else
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

http() {
  curl --silent --show-error --max-time 10 "$@"
}

# expect NAME WANT GOT prints one result line and counts a mismatch.
expect() {
  if [[ "$3" == "$2" ]]; then
    printf '  PASS  %-62s %s\n' "$1" "$3"
  else
    printf '  FAIL  %-62s got %s, want %s\n' "$1" "$3" "$2"
    failures=$((failures + 1))
  fi
}

# wait_for NAME COMMAND... retries COMMAND for 30s, then shows NAME's log.
wait_for() {
  local name=$1
  shift
  local deadline=$((SECONDS + 30))
  while ((SECONDS < deadline)); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "${name} did not become ready" >&2
  tail -n 20 "${WORK_DIR}/${name}.log" >&2
  exit 1
}

# start_node NAME PORT [ARGS...] runs a node enrolled with the join token.
start_node() {
  local name=$1 port=$2
  shift 2
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${WORK_DIR}/${name}.token"
  "${WORK_DIR}/agentmesh-node" run --control-plane "${CP}" \
    --bootstrap-token-path "${WORK_DIR}/one/join-token" --data-dir "${WORK_DIR}/${name}" \
    --api-token-path "${WORK_DIR}/${name}.token" --bind-addr "127.0.0.1:${port}" \
    --listen /ip4/127.0.0.1/tcp/0 --allow-loopback "$@" >"${WORK_DIR}/${name}.log" 2>&1 &
  wait_for "${name}" http -f "http://127.0.0.1:${port}/readyz"
}

# login FILE USER ORG [CLIENT_ID] [ISSUER] writes the user's ID token to FILE
# as a header, so that it never appears in a command line.
login() {
  local token
  token=$(http -f "${5:-${IDP}}login" -d "user=$2" -d "org=$3" -d "client_id=${4:-example-client}")
  printf 'X-Mesh-Authentication: Bearer %s\n' "${token}" >"${WORK_DIR}/$1"
}

INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"auth0-org","version":"0"}}}'

# call FILE SERVICE calls mcp://SERVICE through the shared node with the
# token in FILE and prints the HTTP status. It keeps what the shared node
# logged if it refused the call itself.
call() {
  local logged
  logged=$(wc -l <"${WORK_DIR}/shared.log")
  http -o /dev/null -w '%{http_code}' -X POST -H "@${WORK_DIR}/$1" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data "${INIT}" "http://127.0.0.1:${SHARED_PORT}/mesh/${PROVIDER}/mcp/$2"
  tail -n "+$((logged + 1))" "${WORK_DIR}/shared.log" |
    sed -n 's/.*"target": "\([^"]*\)".*"decision": "deny", "reason": "\(.*\)"}/\1: \2/p' >"${WORK_DIR}/denial"
}

mesh_ready() {
  login probe sam org_North && [[ "$(call probe status)" == 200 ]]
}

# denial prints the service and the reason the shared node logged for the last
# call, if the credential of the caller doesn't grant the service.
denial() {
  cat "${WORK_DIR}/denial"
}

# refusal prints why the control plane last refused to exchange a token. The
# node answers 403 whatever the reason is.
refusal() {
  sed -n 's/.*"endpoint": "\/token\/exchange", "decision": "deny".*JWT validation failed: \(.*\)"}/\1/p' \
    "${WORK_DIR}/one.log" | tail -n 1 | sed 's/ (Token Expiry.*//'
}

# exchanges prints how many exchanges the control plane has granted.
exchanges() {
  grep -cF '"endpoint": "/token/exchange", "decision": "allow"' "${WORK_DIR}/one.log" || true
}

# sleep_until SECONDS waits until SECONDS after the first exchange of the
# token under test.
sleep_until() {
  local left=$((exchanged_at + $1 - $(date +%s)))
  if ((left > 0)); then
    echo "   waiting ${left}s"
    sleep "${left}"
  fi
}

for port in "${IDP_PORT}" "${OTHER_IDP_PORT}" "${CP_PORT}" "${PROVIDER_PORT}" "${SHARED_PORT}"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
    echo "port ${port} is in use" >&2
    exit 1
  fi
done

echo "== Building and starting the issuer, agentmesh-one and two nodes"
# GOTMPDIR: an interrupted build leaves nothing outside WORK_DIR.
(cd ../../.. && GOTMPDIR="${WORK_DIR}" go build -o "${WORK_DIR}/" ./cmd/agentmesh-one ./cmd/agentmesh-node ./development/examples/auth0-org/demo-server)
"${WORK_DIR}/demo-server" --addr "127.0.0.1:${IDP_PORT}" --other-addr "127.0.0.1:${OTHER_IDP_PORT}" \
  --id-token-lifetime "${ID_TOKEN_LIFETIME}s" >"${WORK_DIR}/issuer.log" 2>&1 &
wait_for issuer http -f "${IDP}.well-known/openid-configuration"
wait_for issuer http -f "${OTHER_IDP}.well-known/openid-configuration"

sed "s|https://login.example.com/|${IDP}|" policy.json >"${WORK_DIR}/policy.json"
# The TTL also applies to the router's own credential, which it renews on a
# sync with the control plane: every 5 minutes by default.
"${WORK_DIR}/agentmesh-one" --bind-address 127.0.0.1 --port "${CP_PORT}" --data-dir "${WORK_DIR}/one" \
  --enroll-qr=false --policy-file "${WORK_DIR}/policy.json" \
  --issuer "${IDP}" --allowed-audiences example-client \
  --control-plane-biscuit-ttl "${CREDENTIAL_TTL}s" --router-control-plane-sync-interval 2s \
  >"${WORK_DIR}/one.log" 2>&1 &
wait_for one http -f "${CP}/readyz"

sed "s|127.0.0.1:18980|127.0.0.1:${IDP_PORT}|" node-provider.yaml >"${WORK_DIR}/node-provider.yaml"
start_node provider "${PROVIDER_PORT}" --config "${WORK_DIR}/node-provider.yaml"
start_node shared "${SHARED_PORT}"
wait_for provider grep -qF 'Registered and announced SERVICE_TYPE_MCP/calc' "${WORK_DIR}/provider.log"
PROVIDER=$(sed -n 's/.*PeerID: \(12D3KooW[1-9A-HJ-NP-Za-km-z]*\).*/\1/p' "${WORK_DIR}/provider.log" | head -n 1)
[[ -n "${PROVIDER}" ]] || { echo "could not read the provider's peer ID" >&2; exit 1; }
wait_for shared mesh_ready

echo
echo "== Same node, different organization or user"
login sam-north sam org_North
login sam-south sam org_South
login alex-north alex org_North
expect "Sam at North, mcp://status" 200 "$(call sam-north status)"
expect "Sam at North, mcp://calc" 200 "$(call sam-north calc)"
expect "Sam at South, mcp://status" 200 "$(call sam-south status)"
expect "Sam at South, mcp://calc" 403 "$(call sam-south calc)"
expect "  shared node log" "mcp://calc: biscuit: denied by no matching policies" "$(denial)"
expect "Alex at North, mcp://status" 403 "$(call alex-north status)"
expect "  shared node log" "mcp://status: biscuit: denied by no matching policies" "$(denial)"
expect "Alex at North, mcp://calc" 200 "$(call alex-north calc)"
printf 'X-Mesh-Authentication: Bearer %s\n' "$(<"${WORK_DIR}/shared.token")" >"${WORK_DIR}/node"
expect "the shared node's own API token, mcp://calc" 403 "$(call node calc)"
expect "  shared node log" "mcp://calc: biscuit: denied by no matching policies" "$(denial)"

echo
echo "== Tokens the control plane does not exchange"
login other-app sam org_North other-client
expect "Sam at North, token for another application" 403 "$(call other-app calc)"
expect "  control plane log" "untrusted audience(s): other-client" "$(refusal)"
login other-tenant sam org_North example-client "${OTHER_IDP}"
expect "Sam at North, token from another tenant" 403 "$(call other-tenant calc)"
expect "  control plane log" "unknown issuer: ${OTHER_IDP}" "$(refusal)"

echo
echo "== Sam loses the analyst role at North"
login before sam org_North
expect "token issued before the removal, mcp://calc" 200 "$(call before calc)"
exchanged_at=$(date +%s)
http -f -X DELETE "${IDP}role?user=sam&org=org_North&role=analyst"
login after sam org_North
expect "new login, mcp://status" 200 "$(call after status)"
expect "new login, mcp://calc" 403 "$(call after calc)"
expect "  shared node log" "mcp://calc: biscuit: denied by no matching policies" "$(denial)"
granted=$(exchanges)
expect "earlier token, mcp://calc" 200 "$(call before calc)"
expect "  exchanges needed for that call" 0 "$(($(exchanges) - granted))"
sleep_until $((CREDENTIAL_TTL + 1))
expect "earlier token, its mesh credential expired, mcp://calc" 200 "$(call before calc)"
expect "  exchanges needed for that call" 1 "$(($(exchanges) - granted))"
sleep_until $((ID_TOKEN_LIFETIME + 1))
expect "earlier token after its own expiry, mcp://calc" 403 "$(call before calc)"
expect "  control plane log" "oidc: token is expired" "$(refusal)"

echo
if ((failures > 0)); then
  echo "${failures} check(s) failed. KEEP_WORK_DIR=1 keeps the work directory with the logs."
  exit 1
fi
echo "All checks passed."
