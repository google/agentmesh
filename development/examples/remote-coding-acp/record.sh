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

# Records the live 1080p split-screen walkthrough (`site/static/demo-remote-acp.mp4`)
# running real `agentmesh-one`, `agentmesh-node`, `agy acp --process-per-session`,
# `ops_mcp_server.py`, and the real Browser ACP client (`@agentmesh-p2p/sdk`) in
# headless Chromium.

set -euo pipefail

EXAMPLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../../.." && pwd)"
export BIN_DIR="${BIN_DIR:-$REPO_ROOT/bin}"
export OUT_MP4="${OUT_MP4:-$REPO_ROOT/site/static/demo-remote-acp.mp4}"

if [[ ! -x "$BIN_DIR/agentmesh-one" || ! -x "$BIN_DIR/agentmesh-node" ]]; then
  echo "Building agentmesh-one and agentmesh-node in $BIN_DIR..."
  mkdir -p "$BIN_DIR"
  (cd "$REPO_ROOT" && go build -o "$BIN_DIR/agentmesh-one" ./cmd/agentmesh-one && go build -o "$BIN_DIR/agentmesh-node" ./cmd/agentmesh-node)
fi

if [[ ! -f "$REPO_ROOT/sdk/js/dist/index.js" ]]; then
  echo "Building @agentmesh-p2p/sdk..."
  (cd "$REPO_ROOT/sdk/js" && npm run build)
fi

node "$EXAMPLE_DIR/capture_demo.mjs"
ls -lh "$OUT_MP4"
