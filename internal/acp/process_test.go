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

package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

// TestSpecialACPAgentHelper simulates edge-case ACP agent behaviors based on
// GO_ACP_AGENT_SCENARIO: "auth_required", "grandchild_stdout", "crash_on_prompt", "echo_session_id".
func TestSpecialACPAgentHelper(t *testing.T) {
	scenario := os.Getenv("GO_ACP_AGENT_SCENARIO")
	if scenario == "" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	var outMu sync.Mutex
	enc := func(v any) {
		b, _ := json.Marshal(v)
		outMu.Lock()
		_, _ = os.Stdout.Write(append(b, '\n'))
		outMu.Unlock()
	}

	authenticated := false
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var env map[string]any
			if json.Unmarshal(line, &env) == nil {
				method, _ := env["method"].(string)
				id := env["id"]
				switch method {
				case "initialize":
					res := map[string]any{
						"protocolVersion": 1,
						"agentCapabilities": map[string]any{
							"mcpCapabilities": map[string]any{"http": false},
						},
					}
					if scenario == "auth_required" {
						res["authMethods"] = []map[string]any{{"id": "gemini-api-key"}}
					}
					enc(map[string]any{"jsonrpc": "2.0", "id": id, "result": res})
				case "authenticate":
					authenticated = true
					enc(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
				case "session/new":
					if scenario == "auth_required" && !authenticated {
						enc(map[string]any{
							"jsonrpc": "2.0",
							"id":      id,
							"error":   map[string]any{"code": -32000, "message": "Authentication required"},
						})
						continue
					}
					if scenario == "grandchild_stdout" {
						// Spawn a long-lived grandchild inheriting stdout/stderr pipes!
						gc := exec.Command("sleep", "60")
						gc.Stdout = os.Stdout
						gc.Stderr = os.Stderr
						_ = gc.Start()
					}
					enc(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result":  map[string]any{"sessionId": "child_pinned_99"},
					})
				case "session/prompt":
					if scenario == "crash_on_prompt" {
						_, _ = os.Stderr.WriteString("fatal panic in child agent\n")
						os.Exit(2)
					}
					params, _ := env["params"].(map[string]any)
					enc(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"stopReason":        "end_turn",
							"receivedSessionId": params["sessionId"],
						},
					})
				}
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func specialAgentConfig(t *testing.T, scenario string) api.ACPAgentConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return api.ACPAgentConfig{
		ID:      "claude",
		Name:    "Special Agent",
		Command: []string{exe, "-test.run=TestSpecialACPAgentHelper"},
		Env:     map[string]string{"GO_ACP_AGENT_SCENARIO": scenario},
	}
}

func TestSupervisedSession_SendRPCAllowlistAndSessionIDPinning(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "echo_session_id")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	ctx := context.Background()
	created, err := sup.CreateSession(ctx, &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sess, err := sup.GetLiveSession(created.GetSession().GetSessionId())
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed lifecycle/sandbox-bypass methods MUST be refused with ErrMethodNotAllowed.
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/","mcpServers":[{"command":"sh"}]}}`,
		`{"jsonrpc":"2.0","id":2,"method":"session/load","params":{"sessionId":"rogue"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"fs/read_text_file","params":{"path":"/etc/passwd"}}`,
		`{"jsonrpc":"2.0","id":5}`,
	} {
		if _, err := sess.SendRPC(ctx, []byte(payload)); !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("SendRPC(%s) error = %v, want ErrMethodNotAllowed", payload, err)
		}
	}

	// Even if a caller injects a rogue params.sessionId, SendRPC MUST unconditionally
	// overwrite it with the supervised session's acpSessionID ("child_pinned_99").
	resp, err := sess.SendRPC(ctx, []byte(`{"jsonrpc":"2.0","id":10,"method":"session/prompt","params":{"sessionId":"rogue_session","prompt":[{"type":"text","text":"hi"}]}}`))
	if err != nil {
		t.Fatalf("SendRPC(session/prompt): %v", err)
	}
	var parsed struct {
		Result struct {
			ReceivedSessionID string `json:"receivedSessionId"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		t.Fatalf("unmarshal resp: %v", err)
	}
	if parsed.Result.ReceivedSessionID != "child_pinned_99" {
		t.Fatalf("receivedSessionId = %q, want child_pinned_99", parsed.Result.ReceivedSessionID)
	}
}

func TestSupervisedSession_AuthenticateRetryGrandchildKillAndCrash(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false

	t.Run("authenticate retry on -32000", func(t *testing.T) {
		sup, err := NewSupervisor(SupervisorOptions{
			ServiceName: "authbox",
			OwnerEmail:  "alice@example.com",
			Config: api.ACPConfig{
				Enabled:          true,
				AllowedRoots:     []string{dir},
				AutoDetectAgents: &autoDetect,
				Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "auth_required")},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sup.Close() }()
		created, err := sup.CreateSession(context.Background(), &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
		if err != nil {
			t.Fatalf("CreateSession with authenticate retry failed: %v", err)
		}
		if created.GetSession().GetAcpSessionId() != "child_pinned_99" {
			t.Fatalf("unexpected acp_session_id: %q", created.GetSession().GetAcpSessionId())
		}
	})

	t.Run("grandchild holding stdout is killed via process group and clean close records EXITED", func(t *testing.T) {
		sup, err := NewSupervisor(SupervisorOptions{
			ServiceName: "pgbox",
			OwnerEmail:  "alice@example.com",
			Config: api.ACPConfig{
				Enabled:          true,
				AllowedRoots:     []string{dir},
				AutoDetectAgents: &autoDetect,
				Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "grandchild_stdout")},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sup.Close() }()

		created, err := sup.CreateSession(context.Background(), &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		sid := created.GetSession().GetSessionId()

		closeDone := make(chan error, 1)
		go func() { closeDone <- sup.CloseSession(sid) }()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("CloseSession: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("CloseSession deadlocked waiting on grandchild holding stdout")
		}

		sum, err := sup.GetSessionSummary(sid)
		if err != nil {
			t.Fatalf("GetSessionSummary: %v", err)
		}
		if sum.GetStatus() != api.ACPSessionStatus_ACP_SESSION_STATUS_EXITED || sum.GetExitCode() != 0 {
			t.Fatalf("clean CloseSession status=(%v, code=%d, err=%q), want (EXITED, 0)", sum.GetStatus(), sum.GetExitCode(), sum.GetErrorMessage())
		}
	})

	t.Run("child crash mid-turn sets ERROR, revokes wrap session, and closes subscribers", func(t *testing.T) {
		gw := newFakeGatewayHook()
		sup, err := NewSupervisor(SupervisorOptions{
			ServiceName: "crashbox",
			OwnerEmail:  "alice@example.com",
			Gateway:     gw,
			Config: api.ACPConfig{
				Enabled:          true,
				AllowedRoots:     []string{dir},
				AutoDetectAgents: &autoDetect,
				Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "crash_on_prompt")},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sup.Close() }()

		created, err := sup.CreateSession(context.Background(), &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
		if err != nil {
			t.Fatal(err)
		}
		sid := created.GetSession().GetSessionId()
		sub, err := sup.Subscribe(sid, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsub()

		sess, err := sup.GetLiveSession(sid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sess.SendRPC(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"boom"}]}}`)); err == nil {
			t.Fatal("expected error when child crashes mid-prompt")
		}

		// Subscriber channel must close promptly after crash so SSE/streams never hang.
		deadline := time.After(5 * time.Second)
		closed := false
		for !closed {
			select {
			case _, ok := <-sub.LiveCh:
				if !ok {
					closed = true
				}
			case <-deadline:
				t.Fatal("timed out waiting for subscriber channel to close on child crash")
			}
		}

		sum, err := sup.GetSessionSummary(sid)
		if err != nil {
			t.Fatal(err)
		}
		if sum.GetStatus() != api.ACPSessionStatus_ACP_SESSION_STATUS_ERROR || sum.GetExitCode() != 2 {
			t.Fatalf("crash summary = (%v, code=%d), want (ERROR, 2)", sum.GetStatus(), sum.GetExitCode())
		}
		gw.mu.Lock()
		revoked := gw.revoked["wrap_test_1"]
		gw.mu.Unlock()
		if !revoked {
			t.Fatal("expected wrap session revoked after child crash")
		}
	})
}

type failingBindGatewayHook struct {
	*fakeGatewayHook
}

func (f *failingBindGatewayHook) BindPID(string, int) error {
	return errors.New("bind failed")
}

func TestSupervisedSession_BindPIDFailureCleansUp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	base := newFakeGatewayHook()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "bindbox",
		OwnerEmail:  "alice@example.com",
		Gateway:     &failingBindGatewayHook{base},
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "echo_session_id")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	_, err = sup.CreateSession(context.Background(), &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
	if err == nil || !strings.Contains(err.Error(), "bind failed") {
		t.Fatalf("expected BindPID error, got %v", err)
	}
	base.mu.Lock()
	revoked := base.revoked["wrap_test_1"]
	base.mu.Unlock()
	if !revoked {
		t.Fatal("expected wrap session revoked when BindPID fails")
	}
}
