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

# SPIFFE/SPIRE as a workload identity provider for Agent Mesh. Brings
# compose.yaml up in order, mints JWT-SVIDs from SPIRE, and verifies
# enrollment, token exchange, audience checks, and SVID renewal.
#
#   ./run.sh        bring the mesh up and run every case
#   ./run.sh down   stop everything and delete the generated tokens

set -euo pipefail
umask 022
export MSYS_NO_PATHCONV=1

cd "$(dirname "${BASH_SOURCE[0]}")"
RUN_DIR=.run
COMPOSE=(docker compose --progress=quiet)

if [[ "${1:-}" == "down" ]]; then
  "${COMPOSE[@]}" --profile cases down --volumes --remove-orphans
  rm -rf "${RUN_DIR}"
  exit 0
fi

# Ensure a clean slate from any previous runs
"${COMPOSE[@]}" --profile cases down --volumes --remove-orphans >/dev/null 2>&1 || true
rm -rf "${RUN_DIR}"

failures=0

expect() {
  if [[ "$3" == "$2" ]]; then
    printf '  PASS  %-66s %s\n' "$1" "$3"
  else
    printf '  FAIL  %-66s got %s, want %s\n' "$1" "$3" "$2"
    failures=$((failures + 1))
  fi
}

http() {
  "${COMPOSE[@]}" run --rm --no-deps -T tools -s "$@"
}

admin() {
  local method=$1 path=$2
  shift 2
  http -X "${method}" -H "@/example/${RUN_DIR}/admin.header" "$@" "http://control-plane:8080${path}"
}

random_token() {
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

mint_bootstrap() {
  admin POST /admin/bootstrap-tokens -H 'Content-Type: application/json' \
    -d "{\"role\":\"$1\",\"ttl_hours\":1,\"max_usages\":1,\"description\":\"spire example $2\"}" |
    sed -n 's/.*"token": *"\([^"]*\)".*/\1/p' >"${RUN_DIR}/$2.token"
  [[ -s "${RUN_DIR}/$2.token" ]] || { echo "could not mint a bootstrap token for $2" >&2; exit 1; }
}

# mint_svid NAME SPIFFE_ID AUDIENCE TTL mints a real JWT-SVID from spire-server
# and writes both .jwt (for --jwt-path enrollment) and .header (for gateway calls).
mint_svid() {
  local name=$1 spiffe_id=$2 audience=$3 ttl=${4:-300s}
  local token
  token=$("${COMPOSE[@]}" exec -T spire-server /opt/spire/bin/spire-server jwt mint \
    -socketPath /run/spire/server/private/api.sock \
    -spiffeID "${spiffe_id}" \
    -audience "${audience}" \
    -ttl "${ttl}" | tr -d '\r\n')
  [[ -n "${token}" ]] || { echo "could not mint JWT-SVID for ${spiffe_id}" >&2; exit 1; }
  printf '%s' "${token}" >"${RUN_DIR}/${name}.jwt"
  printf 'X-Mesh-Authentication: Bearer %s\n' "${token}" >"${RUN_DIR}/${name}.header"
}

wait_log() {
  for _ in $(seq 1 90); do
    if "${COMPOSE[@]}" logs "$1" 2>/dev/null | grep -qF "$2"; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for \"$2\" from $1" >&2
  "${COMPOSE[@]}" logs --tail 20 "$1" >&2
  exit 1
}

enroll() {
  local name="spire-member-$1"
  docker rm -f "${name}" >/dev/null 2>&1 || true
  "${COMPOSE[@]}" run -d --no-deps --name "${name}" member run \
    --control-plane=http://control-plane:8080 --insecure-control-plane \
    --jwt-path="/run/example/$2" --data-dir=/tmp/member \
    --api-token-path=/run/example/member-api.token >/dev/null
  local result=timeout
  for _ in $(seq 1 30); do
    if docker logs "${name}" 2>&1 | grep -qF 'Agent Mesh Node Online'; then
      result=admitted
      break
    fi
    if [[ "$(docker inspect -f '{{.State.Running}}' "${name}")" == false ]]; then
      result=$(docker logs "${name}" 2>&1 | sed -n 's/.*enrollment failed with status \([0-9]*\).*/\1/p' | head -n 1)
      break
    fi
    sleep 1
  done
  docker rm -f "${name}" >/dev/null 2>&1 || true
  echo "${result:-exited}"
}

INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"spire-example","version":"0"}}}'

call_calc() {
  http -o /dev/null -w '%{http_code}' -X POST -H "@/example/${RUN_DIR}/$1" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data "${INIT}" "http://gateway:8080/mesh/${PROVIDER}/mcp/calc"
}

echo "== Generating test-only tokens in ${RUN_DIR}/"
mkdir -p "${RUN_DIR}"
random_token >"${RUN_DIR}/admin.token"
printf 'Authorization: Bearer %s\n' "$(cat "${RUN_DIR}/admin.token")" >"${RUN_DIR}/admin.header"
for name in provider-api gateway-api member-api; do
  random_token >"${RUN_DIR}/${name}.token"
done
printf 'X-Mesh-Authentication: Bearer %s\n' "$(cat "${RUN_DIR}/gateway-api.token")" >"${RUN_DIR}/gateway-own.header"

echo "== Starting SPIRE server, OIDC discovery provider, control plane, and calc MCP server"
"${COMPOSE[@]}" up -d --build spire-server spire-oidc control-plane calc

oidc_ready=false
for _ in $(seq 1 60); do
  if [[ "$(http -o /dev/null -w '%{http_code}' http://spire-oidc:8008/.well-known/openid-configuration || true)" == 200 ]]; then
    oidc_ready=true
    break
  fi
  sleep 2
done
if [[ "${oidc_ready}" == false ]]; then
  echo "spire-oidc did not answer /.well-known/openid-configuration within 120s" >&2
  "${COMPOSE[@]}" logs --tail 20 spire-oidc >&2
  exit 1
fi

control_plane_ready=false
for _ in $(seq 1 60); do
  if [[ "$(http -o /dev/null -w '%{http_code}' http://control-plane:8080/info || true)" == 200 ]]; then
    control_plane_ready=true
    break
  fi
  sleep 2
done
if [[ "${control_plane_ready}" == false ]]; then
  echo "the control plane did not answer /info within 120s" >&2
  "${COMPOSE[@]}" logs --tail 20 control-plane >&2
  exit 1
fi

echo "== Loading the mesh policy (calc-user bound to spiffe://mesh.example/workload/calc-client)"
expect "load policy.json" 200 "$(admin POST /policies -H 'Content-Type: application/json' \
  --data-binary @/example/policy.json -o /dev/null -w '%{http_code}')"

echo "== Starting the router, the calc provider, and the shared gateway node"
mint_bootstrap mesh:role:router router
mint_bootstrap mesh:role:node provider
mint_bootstrap mesh:role:node gateway
"${COMPOSE[@]}" up -d router provider gateway
wait_log provider 'Registered and announced SERVICE_TYPE_MCP/calc'
wait_log gateway 'Agent Mesh Node Online'
PROVIDER=$("${COMPOSE[@]}" logs provider | sed -n 's/.*PeerID: \(12D3KooW[1-9A-HJ-NP-Za-km-z]*\).*/\1/p' | tail -n 1)
[[ -n "${PROVIDER}" ]] || { echo "could not read the provider's peer ID" >&2; exit 1; }

echo "== Minting JWT-SVIDs from SPIRE"
mint_svid calc-client "spiffe://mesh.example/workload/calc-client" agentmesh 300s
mint_svid rogue "spiffe://mesh.example/workload/rogue" agentmesh 300s
mint_svid wrong-aud "spiffe://mesh.example/workload/calc-client" other-service 300s

echo
echo "== Enrollment of a node with its own JWT-SVID (no bootstrap secret)"
expect "calc-client (bound to mesh:role:node)" admitted "$(enroll calc-client calc-client.jwt)"
expect "rogue workload (not bound in policy)" 403 "$(enroll rogue rogue.jwt)"
expect "calc-client with wrong audience (other-service)" 401 "$(enroll wrong-aud wrong-aud.jwt)"

echo
echo "== Calling mcp://calc through the shared node (JWT-SVID exchange)"
expect "calc-client (bound to calc-user)" 200 "$(call_calc calc-client.header)"
expect "rogue workload (no calc-user binding)" 403 "$(call_calc rogue.header)"
expect "calc-client with wrong audience (other-service)" 403 "$(call_calc wrong-aud.header)"
expect "shared node's own API token (no gateway identity leak)" 403 "$(call_calc gateway-own.header)"

echo
echo "== JWT-SVID expiry and renewal"
mint_svid short-lived "spiffe://mesh.example/workload/calc-client" agentmesh 20s
issued_at=$(date +%s)
expect "short-lived JWT-SVID before expiry (20s TTL)" 200 "$(call_calc short-lived.header)"
wait_for=$((issued_at + 25 - $(date +%s)))
if ((wait_for > 0)); then
  echo "   waiting ${wait_for}s for the short-lived JWT-SVID to expire"
  sleep "${wait_for}"
fi
expect "same JWT-SVID after expiry" 403 "$(call_calc short-lived.header)"
mint_svid renewed "spiffe://mesh.example/workload/calc-client" agentmesh 300s
expect "freshly rotated JWT-SVID after renewal" 200 "$(call_calc renewed.header)"

echo
echo "== Where each refusal is logged"
echo "-- control plane: JWT-SVID verification and exchange"
"${COMPOSE[@]}" logs --no-log-prefix control-plane | grep -E 'JWT verification failed|"decision": "deny"' | tail -n 4 || true
echo "-- provider: requests refused by mesh policy"
"${COMPOSE[@]}" logs --no-log-prefix provider | grep -F 'AuthZ Denied' | tail -n 3 || true

echo
if [[ "${failures}" -eq 0 ]]; then
  echo "All cases passed. The mesh is still running; ./run.sh down removes it."
else
  echo "${failures} case(s) failed. The mesh is still running for inspection; ./run.sh down removes it."
  exit 1
fi
