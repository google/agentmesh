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

# Records SCRIPT.md for the gateway-governance example with VHS and publishes
# it as site/static/demo-gateway-governance.mp4.
#
#   ./record.sh                  record and publish
#   PUBLISH=0 ./record.sh        record, but leave site/static untouched
#   MAX_TAKES=<n> ./record.sh    takes to try for a clean answer (default 4)
#
# The company's model is served by Ollama (OLLAMA_URL, 127.0.0.1:11434 by
# default). A small model sometimes prints its answer as a JSON tool call
# instead of a sentence; such a take is recorded again from scratch.

set -o errexit
set -o nounset
set -o pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$HERE/../../.." && pwd)
WORK_DIR=${WORK_DIR:-$HOME/agentmesh-gateway-governance}
KIT=$WORK_DIR/kit
DEMO_HOME=$WORK_DIR/acme-app
OUT=$WORK_DIR/out
AGENTMESH_BIN=${AGENTMESH_BIN:-$REPO_ROOT/bin}
AGY_DIR=${AGY_DIR:-}
OLLAMA_URL=${OLLAMA_URL:-http://127.0.0.1:11434}
MODEL=${MODEL:-llama3.2-3b-24k:latest}
PUBLISH=${PUBLISH:-1}
MAX_TAKES=${MAX_TAKES:-4}
SESSION=agentmesh-governance

fail() { echo "record: $*" >&2; exit 1; }

for t in vhs ttyd ffmpeg ffprobe tmux jq python3 curl ollama; do
  command -v "$t" >/dev/null || fail "$t is not installed"
done
if [[ "$AGENTMESH_BIN" == "$REPO_ROOT/bin" ]] &&
   [[ ! -x "$AGENTMESH_BIN/agentmesh-one" || ! -x "$AGENTMESH_BIN/agentmesh-node" ]]; then
  make -C "$REPO_ROOT" build
fi
[[ -x "$AGENTMESH_BIN/agentmesh-one" && -x "$AGENTMESH_BIN/agentmesh-node" ]] \
  || fail "agentmesh-one and agentmesh-node not found in $AGENTMESH_BIN"
export PATH="${AGY_DIR:+$AGY_DIR:}$AGENTMESH_BIN:$PATH"
command -v agy >/dev/null || fail "agy (Antigravity CLI) is not on PATH; set AGY_DIR (see SCRIPT.md)"

if pgrep -x agentmesh-one >/dev/null || pgrep -x agentmesh-node >/dev/null; then
  fail "an agentmesh process is already running; stop it before recording"
fi
for port in 9000 18080; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    fail "port $port is already in use"
  fi
done

# The company's model: create it from llama3.2:3b with a context large enough
# for Antigravity's prompt, and load it now so the answer on camera does not
# include loading it.
curl -fsS "$OLLAMA_URL/api/version" >/dev/null || fail "Ollama is not answering on $OLLAMA_URL"
if ! curl -fsS "$OLLAMA_URL/api/tags" | jq -e --arg m "$MODEL" 'any(.models[]; .name == $m)' >/dev/null; then
  OLLAMA_HOST=${OLLAMA_URL#http://} ollama create "${MODEL%:latest}" -f "$HERE/Modelfile" \
    || fail "could not create $MODEL; run: ollama pull llama3.2:3b"
fi
curl -fsS --max-time 120 "$OLLAMA_URL/api/generate" \
  -d "{\"model\":\"$MODEL\",\"prompt\":\"Reply with OK.\",\"stream\":false,\"keep_alive\":\"30m\"}" >/dev/null \
  || fail "$MODEL did not answer"

cleanup() {
  tmux kill-session -t "$SESSION" 2>/dev/null || true
  pkill -f "$DEMO_HOME/" 2>/dev/null || true
  sleep 1
}
trap cleanup EXIT

prepare() {
  rm -rf "$KIT" "$DEMO_HOME" "$OUT"
  mkdir -p "$KIT" "$DEMO_HOME/data" "$DEMO_HOME/logs" "$OUT"
  cp "$HERE"/{demo.tape,layout.sh,ctl.sh,tmux.conf,demo-bashrc,caption.py,captions.txt} "$KIT/"
  cp "$HERE"/{policy.json,policy-locked.json,audit.py} "$DEMO_HOME/"
  sed "s#http://127.0.0.1:11434#$OLLAMA_URL#" "$HERE/model-server.yaml" > "$DEMO_HOME/model-server.yaml"
  printf 'AGENTMESH_BIN=%q\nAGY_DIR=%q\n' "$AGENTMESH_BIN" "$AGY_DIR" > "$KIT/paths.env"
  # A fresh admin token for this take, read from a file so the banner and the
  # shell history never show it.
  (umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$DEMO_HOME/data/admin-token"; echo >> "$DEMO_HOME/data/admin-token")
  : > "$WORK_DIR/caption.txt"
}

# The answer between the wrap banner and the receipt.
answer() { awk '/ORG-LOCKED/ {f=1; next} /Agent Mesh Session Receipt/ {f=0} f' "$OUT/dev-pane.txt" 2>/dev/null; }

# A clean take: the receipt is there, and the answer is a short plain answer to
# the question. A small model sometimes prints a JSON tool call, or echoes the
# metadata block the agent adds to its prompt (with the local date and time).
clean_take() {
  local a
  [[ -s "$OUT/raw.mp4" && -s "$OUT/dev-pane.txt" ]] || return 1
  grep -q 'Public spend' "$OUT/dev-pane.txt" || return 1
  a=$(answer | sed '/^[[:space:]]*$/d')
  [[ -n "$a" ]] || return 1
  (( $(wc -l <<< "$a") <= 4 )) || return 1
  ! grep -qiE '[<>{}]|\[|metadata|local time|[0-9]{4}-[0-9]{2}-[0-9]{2}' <<< "$a" || return 1
  grep -qiE 'source code|compan' <<< "$a" || return 1
  ! grep -qE ':[[:space:]]*$' <<< "$a" || return 1
  tail -1 <<< "$a" | grep -qE '\.[[:space:]]*$'
}

take=0
while (( take < MAX_TAKES )); do
  take=$((take + 1))
  echo "record: take $take of $MAX_TAKES"
  prepare
  (cd "$WORK_DIR" && vhs "$KIT/demo.tape") || echo "record: vhs failed on take $take" >&2
  cleanup
  if clean_take; then
    echo "record: take $take is clean"
    break
  fi
  echo "record: take $take is not clean; the answer on screen was:" >&2
  answer | head -5 >&2 || true
  (( take < MAX_TAKES )) || fail "no clean take in $MAX_TAKES tries"
done

dur=$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$OUT/raw.mp4")
fade_out=$(awk -v d="$dur" 'BEGIN { printf "%.2f", d - 1.0 }')
# No fade-in: the first frame is the full layout with the hook caption, so a
# preview and the first second of playback are never black.
ffmpeg -v error -y -i "$OUT/raw.mp4" \
  -vf "fade=t=out:st=${fade_out}:d=1.0" \
  -c:v libx264 -crf 18 -preset slow -pix_fmt yuv420p -movflags +faststart \
  "$OUT/demo.mp4"

if [[ "$PUBLISH" == 1 ]]; then
  cp "$OUT/demo.mp4" "$REPO_ROOT/site/static/demo-gateway-governance.mp4"
  echo "recorded and published: $REPO_ROOT/site/static/demo-gateway-governance.mp4 (take $take)"
else
  echo "recorded: $OUT/demo.mp4 (take $take)"
fi

# Done: clean up now, so the exit status is this script's and not the trap's.
trap - EXIT
cleanup
exit 0
