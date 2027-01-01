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

# Two Kubernetes Agent Sandboxes on the mesh, each under its own service
# account. Sets everything up in a kind cluster and runs the cases in README.md.
#
#   ./run.sh        create everything and run every case
#   ./run.sh down   delete the kind cluster and .run/

set -euo pipefail
export MSYS_NO_PATHCONV=1

cd "$(dirname "${BASH_SOURCE[0]}")"
RUN_DIR=.run
CLUSTER=agentmesh-agent-sandbox
K=(kubectl --context "kind-${CLUSTER}")
HELM=(helm --kube-context "kind-${CLUSTER}")
CHARTS=../../../charts
TOKEN=/var/run/secrets/mesh/token
AGENT_SANDBOX_VERSION=v1.0.15
AGENTMESH_REGISTRY=${AGENTMESH_REGISTRY:-ghcr.io/google}
AGENTMESH_TAG=${AGENTMESH_TAG:-v0.4.0}

if [[ "${1:-}" == "down" ]]; then
  kind delete cluster --name "${CLUSTER}"
  rm -rf "${RUN_DIR}"
  exit 0
fi

for bin in kind kubectl helm docker; do
  command -v "${bin}" >/dev/null 2>&1 || { echo "missing prerequisite: ${bin}" >&2; exit 1; }
done
if grep -qx "${CLUSTER}" <<<"$(kind get clusters 2>/dev/null)"; then
  echo "kind cluster '${CLUSTER}' already exists; remove it first: ./run.sh down" >&2
  exit 1
fi

failures=0

# expect NAME WANT GOT prints one result line and counts a mismatch.
expect() {
  if [[ "$3" == "$2" ]]; then
    printf '  PASS  %-66s %s\n' "$1" "$3"
  else
    printf '  FAIL  %-66s got %s, want %s\n' "$1" "$3" "$2"
    failures=$((failures + 1))
  fi
}

# logged NAME COMMAND... keeps the output of a slow step in .run/NAME.log and
# prints the end of it if the step fails.
logged() {
  local log="${RUN_DIR}/$1.log"
  shift
  "$@" >"${log}" 2>&1 || { tail -n 20 "${log}" >&2; exit 1; }
}

# node RELEASE NAMESPACE [HELM ARGS] installs an agentmesh-node that enrolls
# with its own service account token.
node() {
  local release=$1 namespace=$2
  shift 2
  logged "helm-${release}" "${HELM[@]}" upgrade --install "${release}" "${CHARTS}/agentmesh-node" \
    --namespace "${namespace}" --create-namespace \
    --set controlPlaneUrl=http://agentmesh-control-plane.agentmesh:8080 \
    --set image.repository="${AGENTMESH_REGISTRY}/agentmesh-node" --set image.tag="${AGENTMESH_TAG}" "$@"
}

sandboxes() {
  "${K[@]}" apply -f sandboxes.yaml >/dev/null
  "${K[@]}" -n sandboxes wait --for=condition=Ready sandbox/agent-a sandbox/agent-b --timeout=180s >/dev/null
}

# to_tools NAME TEXT writes TEXT to /tmp/NAME in the tools pod. kubectl exec
# can lose a short stdin, so an empty file is written again.
to_tools() {
  for _ in 1 2 3; do
    # shellcheck disable=SC2016 # expanded by the shell in the pod
    if printf '%s' "$2" | "${K[@]}" -n agentmesh exec -i tools -- sh -c 'cat >"/tmp/$1"; [ -s "/tmp/$1" ]' sh "$1"; then
      return 0
    fi
  done
  echo "could not write /tmp/$1 in the tools pod" >&2
  exit 1
}

# call_calc NAMESPACE POD [TOKEN_FILE] calls add(2, 3) on mcp://calculator
# through the edge node, as the owner of the token in TOKEN_FILE. Prints the
# result, "refused" if the provider turned the caller away, or the HTTP status.
call_calc() {
  local out status text
  # shellcheck disable=SC2016 # expanded by the shell in the pod
  out=$("${K[@]}" -n "$1" exec "$2" -- sh -c '
    if [ -n "$2" ]; then printf "X-Mesh-Authentication: Bearer %s\n" "$(cat "$2")"; fi |
      curl -s --max-time 30 -w "\n%{http_code}" http://edge-node.agentmesh:8080/mcp -H @- \
      -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
      -d "$1"' sh \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"call_remote_tool\",\"arguments\":{\"peer_id\":\"${PROVIDER}\",\"tool_name\":\"mcp://calculator/add\",\"arguments\":{\"a\":2,\"b\":3}}}}" \
    "${3:-}" || true)
  status=$(tail -n 1 <<<"${out}")
  text=$(sed -n 's/.*"text":"\([^"]*\)".*/\1/p' <<<"${out}" | head -n 1)
  if [[ "${status}" != 200 ]]; then
    echo "${status}"
  elif [[ "${text}" == "auth rejected by ${PROVIDER}"* ]]; then
    echo refused
  else
    echo "${text}"
  fi
}

# reach NAMESPACE POD ADDRESS prints reached or blocked.
reach() {
  local status=0
  "${K[@]}" -n "$1" exec "$2" -- curl -s -o /dev/null --connect-timeout 5 "http://$3/" 2>/dev/null || status=$?
  case "${status}" in
    0) echo reached ;;
    28) echo blocked ;; # a timeout: the packets were dropped
    *) echo "curl exit ${status}" ;;
  esac
}

rm -rf "${RUN_DIR}"
mkdir -p "${RUN_DIR}"

echo "== Creating the kind cluster '${CLUSTER}'"
logged kind kind create cluster --name "${CLUSTER}" --wait 120s

echo "== Installing Agent Sandbox ${AGENT_SANDBOX_VERSION}"
logged agent-sandbox "${K[@]}" apply --server-side -f \
  "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox.yaml"

echo "== Building the calculator MCP server"
logged calc-build docker build -t calc-mcp:local ../calc-mcp
logged calc-load kind load docker-image --name "${CLUSTER}" calc-mcp:local

echo "== Installing the mesh ${AGENTMESH_TAG}, which trusts the cluster's service account tokens"
"${K[@]}" apply -f mesh.yaml >/dev/null
ISSUER=$("${K[@]}" get --raw /.well-known/openid-configuration | sed -n 's/.*"issuer":"\([^"]*\)".*/\1/p')
# insecureSkipTlsVerify: the cluster serves its issuer with its own CA.
# externalAddrs: the router's default address only resolves in its own namespace.
logged helm-agentmesh "${HELM[@]}" upgrade --install agentmesh "${CHARTS}/agentmesh" \
  --namespace agentmesh --timeout 5m \
  --set global.imageTag="${AGENTMESH_TAG}" \
  --set controlPlane.image.repository="${AGENTMESH_REGISTRY}/agentmesh-control-plane" \
  --set router.image.repository="${AGENTMESH_REGISTRY}/agentmesh-router" \
  --set controlPlane.oidcIssuer="${ISSUER}" --set controlPlane.workloadIssuer="${ISSUER}" \
  --set controlPlane.insecureSkipTlsVerify=true \
  --set 'router.externalAddrs={/dns4/agentmesh-router.agentmesh.svc.cluster.local/tcp/4501}' \
  --set controlPlane.replicaCount=1 --set console.enabled=false --set router.minReadySeconds=0
"${K[@]}" -n agentmesh rollout status deploy/agentmesh-control-plane --timeout=300s >/dev/null
"${K[@]}" -n agentmesh rollout status statefulset/agentmesh-router --timeout=300s >/dev/null
"${K[@]}" -n agentmesh wait --for=condition=Ready pod/tools --timeout=120s >/dev/null

echo "== Loading the mesh policy (calc-user to agent-a only)"
to_tools admin.header "$("${K[@]}" -n agentmesh get secret agentmesh-secrets \
  -o go-template='Authorization: Bearer {{index .data "admin-token" | base64decode}}')"
to_tools policy.json "$(cat policy.json)"
expect "load policy.json" 200 "$("${K[@]}" -n agentmesh exec tools -- curl -s -o /dev/null -w '%{http_code}' \
  -H @/tmp/admin.header -H 'Content-Type: application/json' --data-binary @/tmp/policy.json \
  http://agentmesh-control-plane:8080/policies)"

echo "== Starting the edge node, the provider of mcp://calculator and the sandboxes"
node edge agentmesh --set bindAddr=0.0.0.0:8080
node calc remote -f ../calc-mcp/values.yaml --set 'extraArgs={--discovery-interval=1s}'
sandboxes
"${K[@]}" -n agentmesh rollout status deploy/edge-agentmesh-node --timeout=300s >/dev/null
"${K[@]}" -n remote rollout status deploy/calc-agentmesh-node --timeout=300s >/dev/null
PROVIDER=$("${K[@]}" -n remote logs deploy/calc-agentmesh-node -c agentmesh-node |
  sed -n 's/.*PeerID: \(12D3KooW[1-9A-HJ-NP-Za-km-z]*\).*/\1/p' | head -n 1)
[[ -n "${PROVIDER}" ]] || { echo "could not read the provider's peer ID" >&2; exit 1; }
# The provider can be ready before the server next to it answers.
CALC=$("${K[@]}" -n remote get pod -l app.kubernetes.io/instance=calc -o jsonpath='{.items[0].status.podIP}')
logged calc-ready "${K[@]}" -n agentmesh exec tools -- curl -sS -o /dev/null \
  --retry 30 --retry-delay 1 --retry-connrefused "http://${CALC}:7777/"

echo
echo "== Each sandbox calls mcp://calculator with its own token"
expect "agent-a (calc-user) adds 2 and 3" 5.0 "$(call_calc sandboxes agent-a "${TOKEN}")"
expect "agent-b (no role)" refused "$(call_calc sandboxes agent-b "${TOKEN}")"
expect "agent-a without its token" 401 "$(call_calc sandboxes agent-a)"

echo
echo "== The network policy keeps a sandbox from going around the mesh"
expect "the calculator itself, from a pod without the policy" reached "$(reach agentmesh tools "${CALC}:7777")"
expect "the calculator itself, from agent-a" blocked "$(reach sandboxes agent-a "${CALC}:7777")"

echo
echo "== agent-a is deleted and recreated"
# The edge node has never seen this token, so the answer is not from its cache.
to_tools agent-a.token "$("${K[@]}" -n sandboxes create token agent-a --audience agentmesh-audience \
  --duration 600s --bound-object-kind Pod --bound-object-name agent-a)"
"${K[@]}" -n sandboxes delete sandbox agent-a >/dev/null
"${K[@]}" -n sandboxes wait --for=delete pod/agent-a --timeout=120s >/dev/null
expect "a token of the old agent-a, after its pod is gone" 5.0 "$(call_calc agentmesh tools /tmp/agent-a.token)"
sandboxes
expect "the new agent-a, with nothing handed to it" 5.0 "$(call_calc sandboxes agent-a "${TOKEN}")"

echo
echo "== Where each decision is logged"
echo "-- control plane: each token it exchanged, with the roles of its owner"
"${K[@]}" -n agentmesh logs deploy/agentmesh-control-plane | grep -F '/token/exchange' | tail -n 3 | sed 's/^/   /' || true
echo "-- provider: the call it refused and the last one it allowed"
"${K[@]}" -n remote logs deploy/calc-agentmesh-node -c agentmesh-node | grep -F 'AuthZ Denied' | tail -n 1 | sed 's/^/   /' || true
"${K[@]}" -n remote logs deploy/calc-agentmesh-node -c agentmesh-node | grep -F 'Audit Traceability' | tail -n 1 | sed 's/^/   /' || true

echo
if [[ "${failures}" -eq 0 ]]; then
  echo "All cases passed. The cluster is still running; ./run.sh down removes it."
else
  echo "${failures} case(s) failed. The cluster is still running for inspection; ./run.sh down removes it."
  exit 1
fi
