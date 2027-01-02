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

# Builds the tmux session for the recording, starts the mesh in it, and
# attaches. demo.tape runs it, off camera, from the work directory that
# record.sh prepares.
#
#   +------------------------------+------------------------------------+
#   | admin (control plane)        | developer's laptop                 |
#   +------------------------------+ (agentmesh-node gateway, then      |
#   | company model server (audit) |  Antigravity through `wrap`)       |
#   +------------------------------+------------------------------------+
#   | caption (full width, typed at reading speed)                      |
#   +-------------------------------------------------------------------+
#
# Two windows are not recorded: the control plane (agentmesh-one) and the
# laptop's agentmesh-node gateway daemon. The model server is started in its
# pane with the full command, so the command stays visible. Pane ids are
# stored as @admin @ms @dev for ctl.sh.

set -o errexit
set -o nounset
set -o pipefail

KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK_DIR=$(dirname "$KIT")
H=$WORK_DIR/acme-app
SESSION=agentmesh-governance
URL=http://127.0.0.1:9000
COLS=$(tput cols)
ROWS=$(tput lines)
# shellcheck source=/dev/null
source "$KIT/paths.env"
export PATH="${AGY_DIR:+$AGY_DIR:}$AGENTMESH_BIN:$PATH"

fail() { echo "layout: $*" >&2; exit 1; }
sh_for() { echo "env DEMO_HOME=$H DEMO_HOST=$1 bash --rcfile $KIT/demo-bashrc"; }
# wait_for <seconds> <file> <extended regex>
wait_for() {
  local i
  for ((i = 0; i < $1 * 2; i++)); do
    grep -qE "$3" "$2" 2>/dev/null && return 0
    sleep 0.5
  done
  fail "timed out waiting for /$3/ in $2"
}

tmux kill-session -t "$SESSION" 2>/dev/null || true
tmux -f "$KIT/tmux.conf" new-session -d -s "$SESSION" -x "$COLS" -y "$ROWS" "$(sh_for admin)"
tmux set -g @ctl "$KIT/ctl.sh"
tmux set -g @captions "$KIT/captions.txt"
tmux set -g @caption_file "$WORK_DIR/caption.txt"
tmux set -g @out "$WORK_DIR/out"

ADMIN=$(tmux display -p -t "$SESSION:0.0" '#{pane_id}')
CAP=$(tmux split-window -d -P -F '#{pane_id}' -v -f -l 5 -t "$ADMIN" \
  "python3 $KIT/caption.py $WORK_DIR/caption.txt $COLS 38")
DEV=$(tmux split-window -d -P -F '#{pane_id}' -h -l 56% -t "$ADMIN" "$(sh_for laptop)")
MS=$(tmux split-window -d -P -F '#{pane_id}' -v -l 55% -t "$ADMIN" "$(sh_for model-server)")
tmux set -g @admin "$ADMIN"
tmux set -g @ms "$MS"
tmux set -g @dev "$DEV"

tmux select-pane -t "$ADMIN" -T "admin · control plane (agentmesh-one)"
tmux select-pane -t "$MS"    -T "company model server · publishes the company's own model"
tmux select-pane -t "$DEV"   -T "developer's laptop · agentmesh-node gateway, Antigravity CLI"
tmux select-pane -t "$CAP"   -T ""

# The control plane, in a window that is not recorded.
tmux new-window -d -t "$SESSION:1" -n control-plane -c "$H" \
  "agentmesh-one --data-dir $H/data/one --bind-address 127.0.0.1 --port 9000 --policy-file $H/policy.json \
   --admin-token-path $H/data/admin-token --no-join-token --enroll-qr=false --log-level warn \
   > $H/logs/control-plane.log 2>&1; sleep infinity"
for _ in $(seq 60); do curl -fsS "$URL/info" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$URL/info" >/dev/null || fail "the control plane did not start; see $H/logs/control-plane.log"

# One single-use enrollment token per node, written to files.
(
  umask 077
  for n in model-server laptop; do
    agentmesh-one token create --server "$URL" --admin-token-path "$H/data/admin-token" \
      --description "$n" | awk '/^Token:/ {print $2}' > "$H/data/$n.token"
    [[ -s "$H/data/$n.token" ]] || fail "could not mint the $n token"
  done
)

# The model server, in its pane.
tmux send-keys -t "$MS" "agentmesh-node run --control-plane \$URL --bootstrap-token-path data/model-server.token --config model-server.yaml --data-dir data/model-server --bind-addr= --allow-loopback --listen /ip4/127.0.0.1/tcp/0 2>&1 | AUDIT_RAW=logs/model-server.log python3 audit.py" Enter
wait_for 90 "$H/logs/model-server.log" '^PeerID:'

# The laptop's gateway daemon, in a window that is not recorded. It keeps its
# state in the default place, ~/.config, so the developer's commands need no flags.
laptop_cmd=$(printf 'env HOME=%q %q run --gateway --mode mesh --control-plane %q --bootstrap-token-path %q --bind-addr 127.0.0.1:18080 --allow-loopback --listen /ip4/127.0.0.1/tcp/0 --control-plane-sync-interval 5s > %q 2>&1; sleep infinity' \
  "$H" "$AGENTMESH_BIN/agentmesh-node" "$URL" "$H/data/laptop.token" "$H/logs/laptop.log")
tmux new-window -d -t "$SESSION:2" -n laptop-gateway -c "$H" "$laptop_cmd"
wait_for 90 "$H/logs/laptop.log" 'Gateway Mesh Attached'

# Wait until the laptop sees the company's model through the mesh.
for _ in $(seq 60); do
  HOME=$H agentmesh-node mode 2>/dev/null | grep -qE 'Mesh: +connected \([1-9]' && break
  sleep 1
done
HOME=$H agentmesh-node mode 2>/dev/null | grep -qE 'Mesh: +connected \([1-9]' \
  || fail "the laptop does not see the company's model; see $H/logs/laptop.log"

tmux send-keys -t "$DEV" "clear" Enter
tmux send-keys -t "$ADMIN" "clear" Enter
tmux select-pane -t "$ADMIN"
exec tmux attach -t "$SESSION:0"
