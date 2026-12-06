#!/usr/bin/env bats

# Black-box CLI options & local-gateway control-plane CUJ for agentmesh-node.
# Validates that documented CLI flags, config toggles (gateway.enabled), and
# mode/preference aliases work end-to-end against the real compiled binary.

setup() {
  export AGENTMESH_NODE_BINARY="${AGENTMESH_NODE_BINARY:-./bin/agentmesh-node}"
  export TEST_TMPDIR
  TEST_TMPDIR="$(mktemp -d)"
  export HOME="$TEST_TMPDIR/home"
  export XDG_CONFIG_HOME="$HOME/.config"
  mkdir -p "$XDG_CONFIG_HOME"
  export DATA_DIR="$TEST_TMPDIR/data"
  export OP_SOCK="$TEST_TMPDIR/operator.sock"
  mkdir -p "$DATA_DIR"
}

teardown() {
  if [[ -n "${NODE_PID:-}" ]]; then
    kill "$NODE_PID" 2>/dev/null || true
    wait "$NODE_PID" 2>/dev/null || true
  fi
  chmod -R +w "$TEST_TMPDIR" 2>/dev/null || true
  rm -rf "$TEST_TMPDIR"
}

wait_for_operator_sock() {
  local sock="$1"
  for _ in $(seq 1 100); do
    if [[ -n "${NODE_PID:-}" ]] && ! kill -0 "$NODE_PID" 2>/dev/null; then
      echo "agentmesh-node exited early:" >&2
      cat "$TEST_TMPDIR/node.log" >&2 || true
      return 1
    fi
    if "$AGENTMESH_NODE_BINARY" mode --operator-socket-path "$sock" --json >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "timed out waiting for operator socket $sock:" >&2
  cat "$TEST_TMPDIR/node.log" >&2 || true
  return 1
}

@test "CLI: gateway.enabled: true starts local gateway and mode --prefer aliases work" {
  cat > "$TEST_TMPDIR/node.yaml" <<'EOF'
gateway:
  enabled: true
EOF

  "$AGENTMESH_NODE_BINARY" run \
    --config "$TEST_TMPDIR/node.yaml" \
    --data-dir "$DATA_DIR" \
    --bind-addr 127.0.0.1:0 \
    --operator-socket-path "$OP_SOCK" \
    > "$TEST_TMPDIR/node.log" 2>&1 3>&- &
  NODE_PID=$!

  wait_for_operator_sock "$OP_SOCK"

  # Documented short aliases (--prefer mesh / --prefer public) and canonical forms.
  run "$AGENTMESH_NODE_BINARY" mode both --prefer mesh --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"GATEWAY_MODE_BOTH"* ]]
  [[ "$output" == *"ROUTE_PREFERENCE_MESH_FIRST"* ]]

  run "$AGENTMESH_NODE_BINARY" mode both --prefer public --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"GATEWAY_MODE_BOTH"* ]]
  [[ "$output" == *"ROUTE_PREFERENCE_PUBLIC_FIRST"* ]]

  run "$AGENTMESH_NODE_BINARY" mode both --prefer mesh-first --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"ROUTE_PREFERENCE_MESH_FIRST"* ]]

  run "$AGENTMESH_NODE_BINARY" mode both --prefer public-first --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"ROUTE_PREFERENCE_PUBLIC_FIRST"* ]]

  # Mode aliases (offline, public, mesh) and read-only status/usage/use CLI options.
  run "$AGENTMESH_NODE_BINARY" mode offline --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"GATEWAY_MODE_OFFLINE"* ]]

  run "$AGENTMESH_NODE_BINARY" mode public --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"GATEWAY_MODE_PUBLIC"* ]]

  run "$AGENTMESH_NODE_BINARY" use auto --operator-socket-path "$OP_SOCK"
  [[ "$status" -eq 0 ]]

  run "$AGENTMESH_NODE_BINARY" usage --operator-socket-path "$OP_SOCK" --json
  [[ "$status" -eq 0 ]]

  run "$AGENTMESH_NODE_BINARY" acp status --operator-socket-path "$OP_SOCK"
  [[ "$status" -eq 0 ]]

  # Invalid mode and preference flags must exit non-zero cleanly.
  run "$AGENTMESH_NODE_BINARY" mode bogus --operator-socket-path "$OP_SOCK"
  [[ "$status" -ne 0 ]]
  [[ "$output" == *"invalid gateway mode"* ]]

  run "$AGENTMESH_NODE_BINARY" mode both --prefer bogus --operator-socket-path "$OP_SOCK"
  [[ "$status" -ne 0 ]]
  [[ "$output" == *"invalid route preference"* ]]
}

@test "CLI: run and subcommand flag validation fails fast on invalid options" {
  run "$AGENTMESH_NODE_BINARY" run --mode bogus --data-dir "$DATA_DIR" --bind-addr 127.0.0.1:0
  [[ "$status" -ne 0 ]]
  [[ "$output" == *"Invalid --mode"* ]]

  run "$AGENTMESH_NODE_BINARY" run --router-selector "not-a-kv" --data-dir "$DATA_DIR" --bind-addr 127.0.0.1:0
  [[ "$status" -ne 0 ]]
  [[ "$output" == *"--router-selector"* ]]

  run "$AGENTMESH_NODE_BINARY" shell-init
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"agentmesh-node"* ]]

  run "$AGENTMESH_NODE_BINARY" --help
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"mode"* ]]
  [[ "$output" == *"acp"* ]]
}
