// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows

package node

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestIsDescendantInWindowsSnapshot(t *testing.T) {
	// explorer(100) -> parentExited(50), explorer(100) -> tray(200)
	// explorer(100) -> wrap(300) -> agent(400) -> tool(500)
	parentOf := map[uint32]uint32{
		100: 50,  // parent 50 exited (normal on Windows: userinit.exe -> explorer.exe)
		200: 100, // tray
		300: 100, // wrap
		400: 300, // wrapped agent
		500: 400, // descendant tool
	}
	blocked := map[int]bool{400: true}
	wrappers := map[int]bool{300: true}

	if !isDescendantInWindowsSnapshot(400, blocked, wrappers, parentOf) {
		t.Error("wrapped agent PID itself must be blocked")
	}
	if !isDescendantInWindowsSnapshot(500, blocked, wrappers, parentOf) {
		t.Error("descendant of wrapped agent must be blocked")
	}
	if isDescendantInWindowsSnapshot(200, blocked, wrappers, parentOf) {
		t.Error("unrelated tray process whose grandparent exited must NOT be blocked")
	}
	if isDescendantInWindowsSnapshot(300, blocked, wrappers, parentOf) {
		t.Error("wrapper parent process itself must NOT be blocked")
	}
	if !isDescendantInWindowsSnapshot(500, nil, wrappers, parentOf) {
		t.Error("strict descendant of active wrapper must be blocked even when blocked set is empty")
	}
	if !isDescendantInWindowsSnapshot(999, blocked, wrappers, parentOf) {
		t.Error("unknown caller PID missing from snapshot must fail closed")
	}
	// If wrapped PID exited while session is still active, its child's ppid still matches blocked.
	parentExitedBlocked := map[uint32]uint32{500: 400}
	if !isDescendantInWindowsSnapshot(500, blocked, nil, parentExitedBlocked) {
		t.Error("child of exited blocked PID must still be blocked")
	}
}

func TestWindowsOperatorSocketPeerCredsAndGuard(t *testing.T) {
	dir, err := os.MkdirTemp("", "amgw-win-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Direct low-level check of Windows AF_UNIX peer PID + SID extraction so any
	// Winsock/Win32 failure surfaces its exact diagnostic error in test output.
	diagSock := filepath.Join(dir, "diag.sock")
	diagLn, err := net.Listen("unix", diagSock)
	if err != nil {
		t.Fatalf("listen diag.sock: %v", err)
	}
	t.Cleanup(func() { _ = diagLn.Close() })
	acceptCh := make(chan net.Conn, 1)
	go func() {
		c, _ := diagLn.Accept()
		acceptCh <- c
	}()
	dialConn, err := net.DialTimeout("unix", diagSock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial diag.sock: %v", err)
	}
	t.Cleanup(func() { _ = dialConn.Close() })
	srvConn := <-acceptCh
	if srvConn == nil {
		t.Fatal("diagLn.Accept returned nil")
	}
	t.Cleanup(func() { _ = srvConn.Close() })
	gotPID, err := windowsPeerPIDFromConn(srvConn)
	if err != nil {
		t.Fatalf("windowsPeerPIDFromConn: %v", err)
	}
	if int(gotPID) != os.Getpid() {
		t.Fatalf("windowsPeerPIDFromConn = %d, want %d", gotPID, os.Getpid())
	}
	if err := verifySameWindowsUserAsCurrentProcess(gotPID); err != nil {
		t.Fatalf("verifySameWindowsUserAsCurrentProcess(%d): %v", gotPID, err)
	}

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{DataDir: dir, HomeDir: dir})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	agentSock := filepath.Join(dir, DefaultSocketName)
	opSock := filepath.Join(dir, DefaultOperatorSocketName)
	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", agentSock, opSock, "win-secret", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = agentSrv.Shutdown(ctx)
		if opSrv != nil {
			_ = opSrv.Shutdown(ctx)
		}
	})

	opClient := unixHTTPClient(opSock)

	// 1. Same-user operator request over Windows AF_UNIX operator.sock MUST succeed (200).
	var st api.GatewayStatusResponse
	code, body := doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, &st)
	if code != http.StatusOK {
		t.Fatalf("GET /gateway/status over Windows operator.sock = %d, want 200 (body=%s)", code, string(body))
	}

	// 2. Bind current PID as wrapped agent -> operator.sock MUST reject with 403.
	var sess api.CreateWrapSessionResponse
	code, body = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession = %d, want 200 (body=%s)", code, string(body))
	}
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions/"+sess.GetSessionId()+"/pid",
		&api.BindWrapSessionPIDRequest{Pid: int32(os.Getpid())}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("BindWrapSessionPID = %d, want 204", code)
	}

	opClient.CloseIdleConnections()
	code, _ = doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, &st)
	if code != http.StatusForbidden {
		t.Fatalf("wrapped PID GET /gateway/status on Windows operator.sock = %d, want 403", code)
	}

	// 3. Revoke session -> operator.sock works again (200).
	rt.RevokeWrapSession(sess.GetSessionId())
	opClient.CloseIdleConnections()
	code, _ = doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, &st)
	if code != http.StatusOK {
		t.Fatalf("GET /gateway/status after revoke = %d, want 200", code)
	}
}

func TestWindowsPeerCredsNonUnixConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("ln.Accept: %v", err)
	}
	t.Cleanup(func() { _ = srvConn.Close() })

	uid, pid, ok := peerCredsFromConn(srvConn)
	if ok || uid != 0 || pid != 0 {
		t.Fatalf("peerCredsFromConn(TCPConn) = (%d, %d, %v), want (0, 0, false)", uid, pid, ok)
	}
}
