#!/usr/bin/env bats

# Black-box CUJ for Agent Mesh Connect on an emulator: a scanned mesh://enroll
# code opens the dialog to join, and after Join the router admits the Node ID
# the dashboard shows. agentmesh-one runs on the host; adb reverse makes it the
# emulator's 127.0.0.1, the one http address the page and the debug build allow.

setup() {
  AGENTMESH_ONE_BINARY="${AGENTMESH_ONE_BINARY:-./bin/agentmesh-one}"
  APK="${APK:-./bin/agentmesh-connect-debug.apk}"
  PACKAGE=dev.agentmesh.connect.debug

  # The test clears the debug app's data, which on a developer's phone is its enrollment.
  if [[ "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" != 1 ]]; then
    echo "needs one Android emulator on adb, or ANDROID_SERIAL naming it" >&2
    return 1
  fi

  TEST_TMPDIR="$(mktemp -d)"
  "$AGENTMESH_ONE_BINARY" --data-dir "$TEST_TMPDIR/mesh" --bind-address 127.0.0.1 --port 0 \
    --enroll-qr=false --no-join-token > "$TEST_TMPDIR/mesh.log" 2>&1 &
  MESH_PID=$!
  wait_for_log "$TEST_TMPDIR/mesh.log" "API URL:"
  SERVER="$(sed -n 's/^API URL: *//p' "$TEST_TMPDIR/mesh.log")"
  PORT="${SERVER##*:}"

  adb install -r "$APK"
  adb shell pm clear "$PACKAGE"
  adb reverse "tcp:$PORT" "tcp:$PORT"
}

teardown() {
  if [[ -n "${PORT:-}" ]]; then adb reverse --remove "tcp:$PORT" || true; fi
  if [[ -n "${MESH_PID:-}" ]]; then kill "$MESH_PID" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  if [[ -n "${TEST_TMPDIR:-}" ]]; then rm -rf "$TEST_TMPDIR"; fi
}

wait_for_log() {
  local file="$1" needle="$2"
  for _ in $(seq 1 150); do
    grep -qF "$needle" "$file" 2>/dev/null && return 0
    sleep 0.2
  done
  echo "timed out waiting for '$needle' in $file:" >&2
  cat "$file" >&2 || true
  return 1
}

# wait_for_screen waits until the screen shows the text $1, and leaves the
# screen in $TEST_TMPDIR/screen.xml. It fails with the screen's texts and the
# mesh's log.
wait_for_screen() {
  for _ in $(seq 1 60); do
    adb exec-out uiautomator dump /dev/tty > "$TEST_TMPDIR/screen.xml" 2> "$TEST_TMPDIR/uiautomator.err" || true
    grep -qF "text=\"$1\"" "$TEST_TMPDIR/screen.xml" && return 0
    sleep 1
  done
  echo "timed out waiting for '$1' on the screen, which shows:" >&2
  grep -o 'text="[^"]\+"' "$TEST_TMPDIR/screen.xml" >&2 || true
  cat "$TEST_TMPDIR/uiautomator.err" >&2
  echo "mesh log:" >&2
  cat "$TEST_TMPDIR/mesh.log" >&2
  return 1
}

# tap taps the centre of the element whose text is $1 on the last screen.
tap() {
  local x1 y1 x2 y2
  read -r x1 y1 x2 y2 < <(grep -o "text=\"$1\"[^>]*bounds=\"[^\"]*\"" "$TEST_TMPDIR/screen.xml" |
    sed 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]"/\1 \2 \3 \4/')
  adb shell input tap $(((x1 + x2) / 2)) $(((y1 + y2) / 2))
}

@test "a mesh://enroll code joins the emulator to the mesh" {
  local token node_id
  token="$("$AGENTMESH_ONE_BINARY" token create --data-dir "$TEST_TMPDIR/mesh" --server "$SERVER" | sed -n 's/^Token: *//p')"
  [[ -n "$token" ]]

  adb shell am start -a android.intent.action.VIEW -d "'mesh://enroll?server=$SERVER&token=$token'"
  wait_for_screen "Join this mesh?"
  grep -qF "text=\"$SERVER\"" "$TEST_TMPDIR/screen.xml"

  tap "Join"
  wait_for_screen "Node is Running"
  node_id="$(grep -o 'text="12D3KooW[^"]*"' "$TEST_TMPDIR/screen.xml" | cut -d'"' -f2)"
  [[ -n "$node_id" ]]
  wait_for_log "$TEST_TMPDIR/mesh.log" "[AuthN] Successfully authenticated peer $node_id"
}
