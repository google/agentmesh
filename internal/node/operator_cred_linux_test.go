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

//go:build linux

package node

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestParseProcStatAncestry(t *testing.T) {
	tests := []struct {
		name                        string
		line                        string
		wantPPID, wantPGRP, wantSID int
		wantOK                      bool
	}{
		{
			name:     "standard comm",
			line:     "1234 (agentmesh-node) S 1000 1200 900 0 -1 4194304",
			wantPPID: 1000, wantPGRP: 1200, wantSID: 900, wantOK: true,
		},
		{
			name:     "comm containing spaces and closing parens",
			line:     "4242 (weird (proc) name) ) R 2001 2002 2003 0 -1",
			wantPPID: 2001, wantPGRP: 2002, wantSID: 2003, wantOK: true,
		},
		{
			name:   "truncated fields fails closed",
			line:   "1234 (node) S 1000 1200",
			wantOK: false,
		},
		{
			name:   "missing closing paren fails closed",
			line:   "1234 (node S 1000 1200 900",
			wantOK: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ppid, pgrp, sid, ok := parseProcStatAncestry([]byte(tc.line))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if ppid != tc.wantPPID || pgrp != tc.wantPGRP || sid != tc.wantSID {
				t.Fatalf("got (ppid=%d, pgrp=%d, sid=%d), want (%d, %d, %d)",
					ppid, pgrp, sid, tc.wantPPID, tc.wantPGRP, tc.wantSID)
			}
		})
	}
}

func TestOperatorSockBlocksUnboundChildAndDoubleForkUnderSubreaper(t *testing.T) {
	if os.Getenv("AGENTMESH_TEST_DOUBLE_FORK_CHILD") == "1" {
		// Child helper: probe operator.sock directly (before BindWrapSessionPID)
		// and from a double-forked detached grandchild via sh.
		opSock := os.Getenv("AGENTMESH_TEST_OP_SOCK")
		agentSock := os.Getenv("AGENTMESH_TEST_AGENT_SOCK")
		probe := func(sock, path string) int {
			c := &http.Client{
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sock)
					},
				},
				Timeout: 2 * time.Second,
			}
			resp, err := c.Get("http://localhost" + path)
			if err != nil {
				return -1
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if os.Getenv("AGENTMESH_TEST_GRANDCHILD") == "1" {
			outFile := os.Getenv("AGENTMESH_TEST_OUT_FILE")
			opCode := probe(opSock, "/gateway/status")
			agentCode := probe(agentSock, "/metrics")
			_ = os.WriteFile(outFile, []byte(strconv.Itoa(opCode)+","+strconv.Itoa(agentCode)), 0600)
			os.Exit(0)
		}
		// 1. Direct probe from unbound child (wrapperPID already blocks strict children).
		if code := probe(opSock, "/gateway/status"); code != http.StatusForbidden {
			os.Exit(10)
		}
		if code := probe(agentSock, "/metrics"); code != http.StatusForbidden {
			os.Exit(11)
		}
		// 2. Spawn detached grandchild that double-forks with setsid and exits intermediate parent.
		exe, err := os.Executable()
		if err != nil {
			os.Exit(12)
		}
		outFile := os.Getenv("AGENTMESH_TEST_OUT_FILE")
		cmd := exec.Command("sh", "-c", `setsid "$1" -test.run=^TestOperatorSockBlocksUnboundChildAndDoubleForkUnderSubreaper$ >/dev/null 2>&1 </dev/null &`, "_", exe)
		cmd.Env = append(os.Environ(),
			"AGENTMESH_TEST_DOUBLE_FORK_CHILD=1",
			"AGENTMESH_TEST_GRANDCHILD=1",
			"AGENTMESH_TEST_OP_SOCK="+opSock,
			"AGENTMESH_TEST_AGENT_SOCK="+agentSock,
			"AGENTMESH_TEST_OUT_FILE="+outFile,
		)
		if err := cmd.Run(); err != nil {
			os.Exit(13)
		}
		os.Exit(0)
	}

	if err := EnableChildSubreaper(); err != nil {
		t.Skipf("PR_SET_CHILD_SUBREAPER unavailable in this environment: %v", err)
	}

	dir, err := os.MkdirTemp("", "amgw-subreaper-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{DataDir: dir, HomeDir: dir})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	agentSock := filepath.Join(dir, DefaultSocketName)
	opSock := filepath.Join(dir, DefaultOperatorSocketName)
	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", agentSock, opSock, "static-secret", "", "", "")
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
	// Create wrap session over operator.sock (records our PID as wrapperPID BEFORE child spawns!).
	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	t.Cleanup(func() { rt.RevokeWrapSession(sess.GetSessionId()) })

	// The wrapper process itself (os.Getpid()) MUST remain authorized on operator.sock.
	var st api.GatewayStatusResponse
	if code, _ := doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, &st); code != http.StatusOK {
		t.Fatalf("wrapper process GET /gateway/status = %d, want 200", code)
	}

	// Launch child helper WITHOUT calling BindWrapSessionPID — both the immediate
	// child AND its setsid double-forked grandchild reparented to our subreaper
	// MUST receive 403 on operator.sock and agentmesh.sock.
	outFile := filepath.Join(dir, "grandchild.out")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestOperatorSockBlocksUnboundChildAndDoubleForkUnderSubreaper$")
	cmd.Env = append(os.Environ(),
		"AGENTMESH_TEST_DOUBLE_FORK_CHILD=1",
		"AGENTMESH_TEST_OP_SOCK="+opSock,
		"AGENTMESH_TEST_AGENT_SOCK="+agentSock,
		"AGENTMESH_TEST_OUT_FILE="+outFile,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child helper failed (unbound child was not blocked): %v\n%s", err, string(out))
	}

	deadline := time.Now().Add(5 * time.Second)
	var raw []byte
	for time.Now().Before(deadline) {
		raw, err = os.ReadFile(outFile)
		if err == nil && len(strings.TrimSpace(string(raw))) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if strings.TrimSpace(string(raw)) != "403,403" {
		t.Fatalf("double-forked setsid grandchild got (opSock,agentSock) = %q, want \"403,403\"", strings.TrimSpace(string(raw)))
	}
}
