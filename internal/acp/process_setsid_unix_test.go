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

//go:build unix

package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestSetsidGrandchildHelper(t *testing.T) {
	pidFile := os.Getenv("GO_ACP_SETSID_PIDFILE")
	if pidFile == "" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	enc := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var env map[string]any
			if json.Unmarshal(line, &env) == nil {
				method, _ := env["method"].(string)
				id := env["id"]
				switch method {
				case "initialize":
					enc(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"protocolVersion": 1}})
				case "session/new":
					gc := exec.Command("sleep", "30")
					if os.Getenv("GO_ACP_SETSID_KEEP_STDIN") == "1" {
						gc.Stdin = os.Stdin
					}
					gc.Stdout = os.Stdout
					gc.Stderr = os.Stderr
					if os.Getenv("GO_ACP_SETSID_SAME_PGID") != "1" {
						gc.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
					}
					if startErr := gc.Start(); startErr == nil {
						_ = os.WriteFile(pidFile, []byte(strconv.Itoa(gc.Process.Pid)), 0600)
					}
					enc(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"sessionId": "setsid_1"}})
				}
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func TestSupervisedSession_SetsidGrandchildDoesNotHangClose(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "setsidbox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Setsid Test Agent",
				Command: []string{exe, "-test.run=^TestSetsidGrandchildHelper$"},
				Env:     map[string]string{"GO_ACP_SETSID_PIDFILE": pidFile},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	created, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: dir})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- sup.CloseSession(created.Session.SessionID) }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("CloseSession: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("CloseSession hung waiting on setsid()-detached grandchild holding stdout/stderr")
	}
}

func TestSupervisedSession_SetsidGrandchildHoldingStdinUnblocksStdinWriter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "setsidbox-stdin",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Setsid Stdin Test Agent",
				Command: []string{exe, "-test.run=^TestSetsidGrandchildHelper$"},
				Env: map[string]string{
					"GO_ACP_SETSID_PIDFILE":    pidFile,
					"GO_ACP_SETSID_KEEP_STDIN": "1",
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	created, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: dir})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sess, err := sup.GetLiveSession(created.Session.SessionID)
	if err != nil {
		t.Fatalf("GetLiveSession: %v", err)
	}

	// Fill the OS stdin pipe buffer (64 KiB on Linux) with a 256 KiB payload while
	// the detached grandchild holds fd 0 open and does not read.
	bigText := strings.Repeat("x", 256*1024)
	promptPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "session/prompt",
		"params":  map[string]any{"prompt": []map[string]any{{"type": "text", "text": bigText}}},
	})
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer sendCancel()
	_, _ = sess.SendRPC(sendCtx, promptPayload)

	if err := sup.CloseSession(created.Session.SessionID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	select {
	case <-sess.stdinDone:
	case <-time.After(4 * time.Second):
		t.Fatal("stdinWriterLoop leaked when setsid()-detached grandchild held fd 0 open")
	}
}
