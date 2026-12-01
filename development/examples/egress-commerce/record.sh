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

# Records a live end-to-end demo of native Signed Egress (RFC 9421 + Web Bot
# Auth + Signed Kademlia DHT Ingress Documents + UCP REST & MCP) against
# https://flowers.ucpsandbox.com using only stock agentmesh-one and
# agentmesh-node binaries (zero sidecars).
#
# Output: site/static/demo-signed-egress.mp4

set -o errexit
set -o nounset
set -o pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$HERE/../../.." && pwd)
OUT=$HERE/out
SESSION=samsignedegress
COLS=${COLS:-172}
ROWS=${ROWS:-46}
SPEED=${SPEED:-1.2}
IDLE_MAX=${IDLE_MAX:-2.2}
CAPTION_CPS=${CAPTION_CPS:-26}
CAPTION_FILE=/tmp/samsignedegress-caption.txt
CAPTIONS=$OUT/captions.tsv
SRT=$OUT/demo.srt
WORK_DIR=/tmp/sam-record-signed-egress
HUB_PORT=${HUB_PORT:-28280}
NODE_PORT=${NODE_PORT:-28281}

AGENTMESH_ONE=$REPO_ROOT/bin/agentmesh-one
AGENTMESH_NODE=$REPO_ROOT/bin/agentmesh-node

if [[ ! -x "$AGENTMESH_ONE" || ! -x "$AGENTMESH_NODE" ]]; then
  make -C "$REPO_ROOT" build
fi

for tool in tmux asciinema agg ffmpeg openssl python3 curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not found in PATH" >&2
    exit 1
  fi
done

mkdir -p "$OUT"
rm -f "$SRT" "$CAPTIONS"
: > "$CAPTION_FILE"

local_curl() {
  curl --noproxy 127.0.0.1,localhost "$@"
}

type_in() {
  local pane=$1 text=$2 i c
  for ((i = 0; i < ${#text}; i++)); do
    c=${text:i:1}
    if [[ "$c" == ";" ]]; then
      tmux send-keys -t "$pane" -H 3b
    else
      tmux send-keys -t "$pane" -l -- "$c"
    fi
    sleep "0.0$((RANDOM % 3 + 2))"
  done
  sleep 0.35
  tmux send-keys -t "$pane" Enter
  sleep 0.6
}

wait_for() {
  local pane=$1 re=$2 timeout=${3:-60} i
  for ((i = 0; i < timeout * 2; i++)); do
    if tmux capture-pane -J -p -t "$pane" -S -300 | grep -qE -- "$re"; then
      return 0
    fi
    sleep 0.5
  done
  echo "timed out waiting for /$re/ in $pane" >&2
  tmux capture-pane -J -p -t "$pane" -S -40 >&2
  return 1
}

count() {
  tmux capture-pane -J -p -t "$1" -S -300 | grep -cE -- "$2" || true
}

wait_prompt() {
  local pane=$1 timeout=${2:-30} i
  for ((i = 0; i < timeout * 4; i++)); do
    if tmux capture-pane -p -t "$pane" | sed -e :a -e '/^\s*$/{$d;N;ba' -e '}' | tail -1 | grep -qE '\$ ?$'; then
      return 0
    fi
    sleep 0.25
  done
  return 0
}

expect() {
  local pane=$1 cmd=$2 re=$3 timeout=${4:-60} before i
  before=$(count "$pane" "$re")
  type_in "$pane" "$cmd"
  for ((i = 0; i < timeout * 2; i++)); do
    if (( $(count "$pane" "$re") > before )); then
      wait_prompt "$pane"
      return 0
    fi
    sleep 0.5
  done
  echo "timed out waiting for new /$re/ in $pane after: $cmd" >&2
  tmux capture-pane -J -p -t "$pane" -S -40 >&2
  return 1
}

caption() {
  printf '%s\t%s\n' "$(date +%s.%N)" "$1" >> "$CAPTIONS"
  printf '%s\n' "$1" > "$CAPTION_FILE"
  sleep "$(python3 -c 'import sys; print(len(sys.argv[1]) / float(sys.argv[2]) + 1.2)' "$1" "$CAPTION_CPS")"
}

pause() { sleep "${1:-2.0}"; }

cleanup() {
  tmux kill-session -t "$SESSION" 2>/dev/null || true
  tmux kill-session -t "${SESSION}-rec" 2>/dev/null || true
  if [[ -d "$WORK_DIR" ]]; then
    for pidfile in "$WORK_DIR"/*.pid; do
      [[ -f "$pidfile" ]] && kill -9 "$(cat "$pidfile")" 2>/dev/null || true
    done
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

cleanup
mkdir -p "$WORK_DIR/one" "$WORK_DIR/node" "$WORK_DIR/secrets"

# Prepare operator P-256 signing key in --secrets-dir and local API token.
openssl ecparam -name prime256v1 -genkey -noout \
  | openssl pkcs8 -topk8 -nocrypt -out "$WORK_DIR/secrets/commerce-operator.pem"
chmod 600 "$WORK_DIR/secrets/commerce-operator.pem"

API_TOKEN="demo-local-api-token"
printf '%s\n' "$API_TOKEN" > "$WORK_DIR/api-token"
chmod 600 "$WORK_DIR/api-token"
printf 'noproxy = "127.0.0.1,localhost"\n' > "$WORK_DIR/.curlrc"

# Start agentmesh-one with Cloudflare HTTPS tunnel BEFORE recording so viewers
# see live HTTPS immediately without tunnel-install delay.
CP_URL="http://127.0.0.1:${HUB_PORT}"
"$AGENTMESH_ONE" \
  --data-dir "$WORK_DIR/one" \
  --bind-address 127.0.0.1 \
  --port "$HUB_PORT" \
  --tunnel cloudflare \
  --tunnel-install \
  --enroll-qr=false \
  --log-level warn > "$WORK_DIR/one.log" 2>&1 &
echo $! > "$WORK_DIR/one.pid"

PUBLIC_URL=""
for _ in $(seq 1 90); do
  if [[ -s "$WORK_DIR/one/admin-token" && -s "$WORK_DIR/one/join-token" ]]; then
    if PUBLIC_URL="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "$WORK_DIR/one.log" | head -n1)" && [[ -n "$PUBLIC_URL" ]]; then
      break
    fi
  fi
  sleep 0.5
done
if [[ -z "$PUBLIC_URL" ]]; then
  echo "ERROR: agentmesh-one Cloudflare tunnel did not start" >&2
  cat "$WORK_DIR/one.log" >&2
  exit 1
fi
for _ in $(seq 1 40); do
  if local_curl -sf "$CP_URL/info" | grep -q "${PUBLIC_URL}/ingress"; then
    break
  fi
  sleep 0.5
done
ADMIN_TOKEN=$(tr -d '\r\n' < "$WORK_DIR/one/admin-token")

# Enroll the PEP node cleanly before recording; we start it live in Act 1.
"$AGENTMESH_NODE" join "$CP_URL" \
  --bootstrap-token-path "$WORK_DIR/one/join-token" \
  --data-dir "$WORK_DIR/node" \
  --allow-loopback > "$WORK_DIR/join.log" 2>&1

# --- tmux window ------------------------------------------------------------

tmux new-session -d -s "$SESSION" -x "$COLS" -y "$ROWS" -c "$HERE"
tmux set -t "$SESSION" -g pane-border-status top
tmux set -t "$SESSION" -g pane-border-format ' #{pane_title} '
tmux set -t "$SESSION" -g status off

NODE=$(tmux display-p -t "$SESSION:0.0" '#{pane_id}' 2>/dev/null || tmux display-message -p -t "$SESSION:0.0" '#{pane_id}')
CAPTION=$(tmux split-window -P -F '#{pane_id}' -v -l 4 -t "$NODE" -c "$HERE")
CALLER=$(tmux split-window -P -F '#{pane_id}' -h -l 54% -t "$NODE" -c "$HERE")
ADMIN=$(tmux split-window -P -F '#{pane_id}' -v -l 20 -t "$NODE" -c "$HERE")

tmux select-pane -t "$NODE" -T 'pep node · stock agentmesh-node (--secrets-dir · zero sidecars)'
tmux select-pane -t "$ADMIN" -T 'admin & router · policy.json + signed Kademlia DHT ingress docs'
tmux select-pane -t "$CALLER" -T 'agent caller · zero external secrets (live flowers.ucpsandbox.com)'
tmux select-pane -t "$CAPTION" -T ''

cat > /tmp/samsignedegress-caption.py <<'EOF'
import sys, textwrap, time
path, cols, cps = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
last = None
while True:
    try:
        text = open(path).read().strip()
    except FileNotFoundError:
        text = ""
    if text != last:
        last = text
        sys.stdout.write("\033[2J\033[H")
        for line in textwrap.wrap(text, cols - 4)[:3]:
            sys.stdout.write("  \033[1m")
            for ch in line:
                sys.stdout.write(ch)
                sys.stdout.flush()
                time.sleep(1 / cps)
            sys.stdout.write("\033[0m\n")
        sys.stdout.flush()
    time.sleep(0.1)
EOF
tmux send-keys -t "$CAPTION" "python3 /tmp/samsignedegress-caption.py $CAPTION_FILE $COLS $CAPTION_CPS" Enter

ENV_SETUP="export PATH=$REPO_ROOT/bin:\$PATH CURL_HOME=$WORK_DIR CP_URL=$CP_URL PUBLIC_URL=$PUBLIC_URL ADMIN_TOKEN=$ADMIN_TOKEN API_TOKEN=$API_TOKEN WORK_DIR=$WORK_DIR NODE_URL=http://127.0.0.1:${NODE_PORT}"
tmux send-keys -t "$NODE" "$ENV_SETUP; PS1='pep\$ '; clear" Enter
tmux send-keys -t "$ADMIN" "$ENV_SETUP; PS1='admin\$ '; clear" Enter
tmux send-keys -t "$CALLER" "$ENV_SETUP; PS1='agent\$ '; clear" Enter
wait_for "$NODE" 'pep\$' 10
wait_for "$ADMIN" 'admin\$' 10
wait_for "$CALLER" 'agent\$' 10

# --- record -----------------------------------------------------------------

tmux new-session -d -s "${SESSION}-rec" -x "$COLS" -y "$ROWS" \
  "asciinema rec -q --overwrite --cols $COLS --rows $ROWS -c 'tmux attach -t $SESSION' '$OUT/demo.cast'"
sleep 1.5

caption "Native Signed Egress in Agent Mesh: RFC 9421 signing, signed Kademlia DHT ingress documents, and declarative transforms — zero sidecars, zero secrets in the agent."
pause 2

# --- Act 1: Policy + Stock PEP Node -----------------------------------------

caption "Act 1 (One Policy, Zero Sidecars): policy.json declares RFC 9421 signing (Web Bot Auth), templated DHT ingress documents, and stateless header/JSON transforms for flowers.ucpsandbox.com."
expect "$ADMIN" "jq '.egress[0] | {name, signing, ingress_documents: [.ingress_documents[].path], transforms: (.transforms|length)}' policy.json" 'ucp-profile\.json' 15
pause 2.2

expect "$ADMIN" "curl -fsS -X POST \$CP_URL/policies -H \"Authorization: Bearer \$ADMIN_TOKEN\" -H 'Content-Type: application/json' --data @policy.json | jq ." '"success": true' 20

caption "Start stock agentmesh-node with only commerce-operator.pem in --secrets-dir. It serves egress://flowers.ucpsandbox.com and signs its public documents into the Kademlia DHT."
type_in "$NODE" "agentmesh-node run --data-dir \$WORK_DIR/node --secrets-dir \$WORK_DIR/secrets --bind-addr 127.0.0.1:${NODE_PORT} --listen /ip4/127.0.0.1/tcp/0 --api-token-path \$WORK_DIR/api-token --discovery-interval 500ms --control-plane-sync-interval 2s --allow-loopback"
wait_for "$NODE" 'Serving egress://flowers\.ucpsandbox\.com' 30

# Wait quietly until the PEP's signed DHT bundle is live on public HTTPS before Act 2.
PEER_ID=""
for _ in $(seq 1 40); do
  if PEER_ID="$(local_curl -sf -H "Authorization: Bearer $API_TOKEN" "http://127.0.0.1:${NODE_PORT}/debug/mesh-info" 2>/dev/null | jq -r '.peer_id // .PeerID // empty')" && [[ -n "$PEER_ID" ]]; then
    if curl -fsS "$PUBLIC_URL/ingress/$PEER_ID/.well-known/http-message-signatures-directory" >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 0.5
done
pause 1.5

# --- Act 2: Signed DHT Ingress Documents over Public HTTPS ------------------

caption "Act 2 (Signed DHT Ingress Documents): External verifiers fetch public keys over HTTPS directly from the router's Kademlia directory — zero inbound stream opened to the PEP node."
expect "$ADMIN" "PEER_ID=\$(curl -fsS -H \"Authorization: Bearer \$API_TOKEN\" \$NODE_URL/debug/mesh-info | jq -r '.peer_id // .PeerID') && echo \"PEP=\$PEER_ID\"" 'PEP=12D3KooW' 20

expect "$ADMIN" "curl -fsS -D - \"\$PUBLIC_URL/ingress/\$PEER_ID/.well-known/http-message-signatures-directory\" | grep -iE '^(HTTP/|content-type:|x-content-type-options:|content-security-policy:|signature:|signature-input:|content-digest:|\\{\"keys\")'" 'http-message-signatures-directory\+json' 30
pause 2.2

expect "$ADMIN" "curl -fsS \"\$PUBLIC_URL/ingress/\$PEER_ID/.well-known/ucp-profile.json\" | jq '{ucp: .ucp.version, keys: (.keys|length), kid: .keys[0].kid}'" '"2026-08-25"' 20
pause 2.0

# --- Act 3: Live UCP MCP + UCP REST against flowers.ucpsandbox.com ----------

caption "Act 3 (Live UCP MCP): The agent holds zero signing keys or card secrets. Declarative transforms inject meta[\"ucp-agent\"].profile before Content-Digest & RFC 9421 signing."
expect "$CALLER" "curl -fsS -X POST \$NODE_URL/egress/flowers.ucpsandbox.com/mcp -H \"Authorization: Bearer \$API_TOKEN\" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search_catalog\",\"arguments\":{\"catalog\":{\"query\":\"roses\"}}}}' | jq '{count: (.result.structuredContent.products|length), top3: [.result.structuredContent.products[:3][] | {id, title}]}'" '"bouquet_roses"' 30
pause 2.2

caption "UCP MCP create_checkout returns a live continue_url for human payment completion — payment credentials never enter the agent."
expect "$CALLER" "curl -fsS -X POST \$NODE_URL/egress/flowers.ucpsandbox.com/mcp -H \"Authorization: Bearer \$API_TOKEN\" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"create_checkout\",\"arguments\":{\"checkout\":{\"line_items\":[{\"item\":{\"id\":\"bouquet_roses\"},\"quantity\":1}],\"currency\":\"USD\"}}}}' | jq '.result.structuredContent | {id, status, continue_url}'" 'continue_url' 30
pause 2.2

caption "Live UCP REST checkout (POST /ucp/checkout-sessions): signed with ES256 RFC 9421 + Content-Digest + Idempotency-Key + WBA Signature-Agent — HTTP 201 Created!"
expect "$CALLER" "curl -fsS -D \$WORK_DIR/rest.hdr -X POST \$NODE_URL/egress/flowers.ucpsandbox.com/ucp/checkout-sessions -H \"Authorization: Bearer \$API_TOKEN\" -H 'Content-Type: application/json' -d '{\"line_items\":[{\"item\":{\"id\":\"bouquet_roses\"},\"quantity\":1}],\"currency\":\"USD\"}' | jq '{id, status, continue_url}' && head -n 1 \$WORK_DIR/rest.hdr" '201 Created' 30
pause 2.5

caption "Zero sidecars, zero new dependencies, zero external secrets in the agent. google.github.io/agentmesh"
pause 2.5

END=$(date +%s.%N)
tmux kill-session -t "$SESSION"
for _ in $(seq 1 30); do tmux has-session -t "${SESSION}-rec" 2>/dev/null || break; sleep 0.5; done

# --- render -----------------------------------------------------------------

python3 - "$OUT/demo.cast" "$CAPTIONS" "$SRT" "$END" "$IDLE_MAX" "$SPEED" <<'EOF'
import bisect, json, sys
cast, captions, srt, end, idle_max, speed = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6])
lines = open(cast).read().splitlines()
header = json.loads(lines[0])
events = [json.loads(l) for l in lines[1:]]
caps = [(float(w), text) for w, text in (l.split("\t", 1) for l in open(captions).read().splitlines())]
first_typing = next((e[0] for prev, e in zip([[0.0]] + events, events) if e[0] - prev[0] > 0.8 and e[0] < 10), 1.0)
t0 = caps[0][0] - first_typing
events = [e for e in events if e[0] <= end - t0 - 0.2]

knots_old, knots_new = [], []
prev_old = prev_new = 0.0
for e in events:
    prev_new += min(e[0] - prev_old, idle_max)
    prev_old = e[0]
    knots_old.append(prev_old)
    knots_new.append(prev_new)
    e[0] = round(prev_new, 6)

def remap(t):
    i = bisect.bisect_right(knots_old, t) - 1
    if i < 0:
        return 0.0
    return knots_new[i] + min(t - knots_old[i], idle_max)

def stamp(t):
    t = max(t, 0) / speed
    h, m, s = int(t // 3600), int(t % 3600 // 60), t % 60
    return f"{h:02d}:{m:02d}:{int(s):02d},{int((s - int(s)) * 1000):03d}"

caps = [(w - t0, text) for w, text in caps]
last = (events[-1][0] if events else 0.0) + idle_max
with open(srt, "w") as out:
    for i, (t, text) in enumerate(caps):
        stop = remap(caps[i + 1][0]) if i + 1 < len(caps) else last
        out.write(f"{i + 1}\n{stamp(remap(t))} --> {stamp(stop)}\n{text}\n\n")
with open(cast, "w") as out:
    out.write(json.dumps(header) + "\n")
    for e in events:
        out.write(json.dumps(e) + "\n")
print(f"take {knots_old[-1]:.0f}s, cut to {last:.0f}s, plays in {last / speed:.0f}s")
EOF

agg --cols "$COLS" --rows "$ROWS" --font-size 16 --idle-time-limit 30 --speed "$SPEED" --last-frame-duration 3 "$OUT/demo.cast" "$OUT/demo.gif"
ffmpeg -y -loglevel error -i "$OUT/demo.gif" \
  -movflags faststart -pix_fmt yuv420p \
  -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" \
  "$OUT/demo.mp4"

cp "$OUT/demo.mp4" "$REPO_ROOT/site/static/demo-signed-egress.mp4"
echo "recorded and published: $REPO_ROOT/site/static/demo-signed-egress.mp4"
