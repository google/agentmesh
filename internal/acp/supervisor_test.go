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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

// TestFakeACPAgentHelper acts as a deterministic ACP v1 stdio coding-agent
// subprocess when GO_WANT_FAKE_ACP_AGENT=1 is set in the environment.
func TestFakeACPAgentHelper(t *testing.T) {
	if os.Getenv("GO_WANT_FAKE_ACP_AGENT") != "1" {
		return
	}
	runFakeACPAgent(os.Stdin, os.Stdout, os.Stderr)
	os.Exit(0)
}

func runFakeACPAgent(in io.Reader, out, errOut io.Writer) {
	var outMu sync.Mutex
	enc := func(v any) {
		b, _ := json.Marshal(v)
		outMu.Lock()
		_, _ = out.Write(append(b, '\n'))
		outMu.Unlock()
	}
	br := bufio.NewReader(in)
	var (
		mu              sync.Mutex
		permWaiters     = map[string]chan map[string]any{}
		seenInitCaps    map[string]any
		seenMCPServers  any
		nextAgentCallID int
	)

	handleLine := func(line []byte) {
		var env map[string]any
		if err := json.Unmarshal(line, &env); err != nil {
			return
		}
		method, _ := env["method"].(string)
		id, hasID := env["id"]

		// Response to an agent->client request (e.g., permission or fs check).
		if method == "" && hasID {
			idStr := fmt.Sprintf("%v", id)
			mu.Lock()
			ch := permWaiters[idStr]
			delete(permWaiters, idStr)
			mu.Unlock()
			if ch != nil {
				ch <- env
			}
			return
		}

		params, _ := env["params"].(map[string]any)
		switch method {
		case "initialize":
			seenInitCaps, _ = params["clientCapabilities"].(map[string]any)
			enc(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocolVersion": 1,
					"agentInfo":       map[string]any{"name": "fake-acp", "version": "1.0.0"},
					"agentCapabilities": map[string]any{
						"mcpCapabilities": map[string]any{"http": true},
					},
					"echoClientCapabilities": seenInitCaps,
				},
			})

		case "session/new":
			seenMCPServers = params["mcpServers"]
			_, _ = fmt.Fprintln(errOut, "fake-acp: session started")
			enc(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"sessionId":         "agent-sess-1",
					"echoCwd":           params["cwd"],
					"echoMcpServers":    seenMCPServers,
					"echoGatewayUrl":    os.Getenv("AGENTMESH_GATEWAY_URL"),
					"echoSessionToken":  os.Getenv("AGENTMESH_SESSION_TOKEN"),
					"echoAnthropicBase": os.Getenv("ANTHROPIC_BASE_URL"),
				},
			})

		case "session/prompt":
			go func(reqID any, p map[string]any) {
				// 1. Emit initial agent chunk update.
				enc(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "agent-sess-1",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "Working on secret-repo-fix"},
						},
					},
				})

				// 2. Verify unsupported fs/read_text_file receives -32601 cleanly.
				mu.Lock()
				nextAgentCallID++
				fsID := fmt.Sprintf("agent-fs-%d", nextAgentCallID)
				fsCh := make(chan map[string]any, 1)
				permWaiters[fsID] = fsCh
				mu.Unlock()
				enc(map[string]any{
					"jsonrpc": "2.0",
					"id":      fsID,
					"method":  "fs/read_text_file",
					"params":  map[string]any{"path": "/etc/passwd"},
				})
				fsResp := <-fsCh
				fsErrCode := 0.0
				if errObj, ok := fsResp["error"].(map[string]any); ok {
					fsErrCode, _ = errObj["code"].(float64)
				}

				// 3. Request permission from remote human (holds until approved/denied).
				mu.Lock()
				nextAgentCallID++
				permID := fmt.Sprintf("agent-perm-%d", nextAgentCallID)
				permCh := make(chan map[string]any, 1)
				permWaiters[permID] = permCh
				mu.Unlock()
				enc(map[string]any{
					"jsonrpc": "2.0",
					"id":      permID,
					"method":  "session/request_permission",
					"params": map[string]any{
						"sessionId": "agent-sess-1",
						"title":     "Run go test in SUPER_SECRET_REPO_NAME",
						"toolCall": map[string]any{
							"toolCallId": "tc-1",
							"title":      "Bash: go test ./secret/path",
							"kind":       "execute",
							"rawInput":   map[string]any{"command": "go test ./secret/path --token=TOP_SECRET_VALUE"},
						},
						"options": []map[string]any{
							{"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
							{"optionId": "reject_once", "kind": "reject_once", "name": "Deny"},
						},
					},
				})
				permResp := <-permCh

				// 4. Emit completion chunk and return prompt result.
				outcomeJSON, _ := json.Marshal(permResp["result"])
				enc(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "agent-sess-1",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "Done: " + string(outcomeJSON)},
						},
					},
				})
				enc(map[string]any{
					"jsonrpc": "2.0",
					"id":      reqID,
					"result": map[string]any{
						"stopReason": "end_turn",
						"fsErrCode":  fsErrCode,
					},
				})
			}(id, params)

		case "session/cancel":
			enc(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "agent-sess-1",
					"update": map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"type": "text", "text": "cancelled"},
					},
				},
			})
		}
	}

	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			handleLine(line)
		}
		if err != nil {
			return
		}
	}
}

type fakeGatewayHook struct {
	mu           sync.Mutex
	gatewayURL   string
	boundPIDs    map[string]int
	revoked      map[string]bool
	routeUpdates int
	mode         api.GatewayMode
	provider     string
	model        string
}

func newFakeGatewayHook() *fakeGatewayHook {
	return &fakeGatewayHook{
		gatewayURL: "http://127.0.0.1:18080",
		boundPIDs:  make(map[string]int),
		revoked:    make(map[string]bool),
		mode:       api.GatewayMode_GATEWAY_MODE_MESH,
	}
}

func (f *fakeGatewayHook) CreateSession(_ context.Context, client, cwd string, mode api.GatewayMode, pinnedProvider, pinnedModel string, _ bool) (*GatewaySession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if mode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		mode = f.mode
	}
	return &GatewaySession{
		WrapSessionID: "wrap_test_1",
		LLMToken:      "amw_llm_testtoken123",
		GatewayURL:    f.gatewayURL,
		EffectiveMode: mode,
	}, nil
}

func (f *fakeGatewayHook) BeginSpawn() func() { return func() {} }

func (f *fakeGatewayHook) GatewayUsage(_ context.Context, _ string) (*api.GatewayStatsResponse, error) {
	return &api.GatewayStatsResponse{
		Totals: &api.GatewayUsageBucket{
			Requests:         3,
			InputTokens:      1200,
			OutputTokens:     450,
			EstimatedCostUsd: 0.012,
		},
	}, nil
}

func (f *fakeGatewayHook) BindPID(wrapSessionID string, pid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.boundPIDs[wrapSessionID] = pid
	return nil
}

func (f *fakeGatewayHook) UpdateRoute(wrapSessionID string, mode api.GatewayMode, provider, model string, clearOverride bool) (api.GatewayMode, string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routeUpdates++
	if mode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		f.mode = mode
	}
	if clearOverride {
		f.provider = ""
		f.model = ""
	} else {
		if provider != "" {
			f.provider = provider
		}
		if model != "" {
			f.model = model
		}
	}
	return f.mode, f.provider, f.model, nil
}

func (f *fakeGatewayHook) RevokeSession(wrapSessionID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked[wrapSessionID] = true
}

func (f *fakeGatewayHook) GatewayInfo(_ context.Context) (api.GatewayMode, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mode, []string{"anthropic", "gemini"}, []string{"mesh-llama"}
}

func (f *fakeGatewayHook) BuildEnv(baseEnv []string, client, gwURL, wrapSessionID, llmToken, _ string) []string {
	out := append([]string(nil), baseEnv...)
	out = append(out,
		"AGENTMESH_GATEWAY_URL="+gwURL,
		"AGENTMESH_SESSION_ID="+wrapSessionID,
		"AGENTMESH_SESSION_TOKEN="+llmToken,
		"ANTHROPIC_BASE_URL="+gwURL,
	)
	return out
}

func fakeAgentConfig(t *testing.T) api.ACPAgentConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return api.ACPAgentConfig{
		ID:      "claude",
		Name:    "Fake Claude ACP",
		Command: []string{exe, "-test.run=TestFakeACPAgentHelper"},
		Env:     map[string]string{"GO_WANT_FAKE_ACP_AGENT": "1"},
	}
}

func TestValidateWorkspaceCWD_JailAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	allowedRoot := filepath.Join(base, "allowed")
	repoDir := filepath.Join(allowedRoot, "myrepo")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0755); err != nil {
		t.Fatal(err)
	}
	symlinkEscape := filepath.Join(allowedRoot, "escape-link")
	if err := os.Symlink(outsideDir, symlinkEscape); err != nil {
		t.Fatal(err)
	}
	fileInRoot := filepath.Join(repoDir, "README.md")
	if err := os.WriteFile(fileInRoot, []byte("hi"), 0600); err != nil {
		t.Fatal(err)
	}

	// Empty allowed_roots denies everything (deny by default).
	if _, err := ValidateWorkspaceCWD(repoDir, base, nil); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("empty allowed_roots: got %v, want ErrWorkspaceDenied", err)
	}

	// Valid repo inside allowed root passes.
	got, err := ValidateWorkspaceCWD(repoDir, base, []string{allowedRoot})
	if err != nil {
		t.Fatalf("valid repoDir failed: %v", err)
	}
	realRepo, _ := filepath.EvalSymlinks(repoDir)
	if got != realRepo {
		t.Fatalf("ValidateWorkspaceCWD = %q, want %q", got, realRepo)
	}

	// Exact allowed root itself passes.
	if _, err := ValidateWorkspaceCWD(allowedRoot, base, []string{allowedRoot}); err != nil {
		t.Fatalf("exact allowedRoot failed: %v", err)
	}

	// Sibling outside root rejected.
	if _, err := ValidateWorkspaceCWD(outsideDir, base, []string{allowedRoot}); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("outsideDir: got %v, want ErrWorkspaceDenied", err)
	}

	// Relative parent traversal rejected.
	if _, err := ValidateWorkspaceCWD(filepath.Join(allowedRoot, "..", "outside"), base, []string{allowedRoot}); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("parent traversal: got %v, want ErrWorkspaceDenied", err)
	}

	// Symlink escape pointing outside allowed root MUST be rejected.
	if _, err := ValidateWorkspaceCWD(symlinkEscape, base, []string{allowedRoot}); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("symlink escape: got %v, want ErrWorkspaceDenied", err)
	}

	// Regular file (not directory) rejected.
	if _, err := ValidateWorkspaceCWD(fileInRoot, base, []string{allowedRoot}); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("file path: got %v, want ErrWorkspaceDenied", err)
	}
}

func TestSupervisorEndToEnd_DecoupledPromptPermissionPushReplay(t *testing.T) {
	dataDir := t.TempDir()
	workspaceDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Capture wake-up push notifications and verify they are strictly content-free.
	var (
		ntfyMu      sync.Mutex
		ntfyBody    string
		ntfyHeaders http.Header
		ntfyCh      = make(chan struct{}, 2)
	)
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ntfyMu.Lock()
		ntfyBody = string(b)
		ntfyHeaders = r.Header.Clone()
		ntfyMu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case ntfyCh <- struct{}{}:
		default:
		}
	}))
	defer ntfySrv.Close()

	ntfyTokenPath := filepath.Join(dataDir, "ntfy.tok")
	if err := os.WriteFile(ntfyTokenPath, []byte("ntfy-secret-token\n"), 0600); err != nil {
		t.Fatal(err)
	}

	gwHook := newFakeGatewayHook()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWTestDevbox",
		DataDir:     dataDir,
		OwnerEmail:  "alice@example.com",
		Gateway:     gwHook,
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{workspaceDir},
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{fakeAgentConfig(t)},
			Notifications: api.ACPNotificationsConfig{
				NtfyURL:       ntfySrv.URL,
				NtfyTokenPath: ntfyTokenPath,
				MinInterval:   "1s",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	// Verify acp.db created with strict 0600 permissions.
	dbInfo, err := os.Stat(filepath.Join(dataDir, StoreFile))
	if err != nil {
		t.Fatalf("stat acp.db: %v", err)
	}
	if perm := dbInfo.Mode().Perm(); perm != 0600 {
		t.Fatalf("acp.db permissions = %o, want 0600", perm)
	}

	ctx := context.Background()
	created, err := sup.CreateSession(ctx, CreateSessionParams{
		AgentID: "claude",
		CWD:     workspaceDir,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sessID := created.Session.SessionID
	if sessID == "" {
		t.Fatalf("expected non-empty session_id")
	}

	// Verify initialize advertised fs=false and terminal=false.
	var initRes map[string]any
	if err := json.Unmarshal([]byte(created.InitializeResultJSON), &initRes); err != nil {
		t.Fatalf("parse initialize result: %v", err)
	}
	caps, _ := initRes["echoClientCapabilities"].(map[string]any)
	fsCaps, _ := caps["fs"].(map[string]any)
	if fsCaps["readTextFile"] != false || fsCaps["writeTextFile"] != false || caps["terminal"] != false {
		t.Fatalf("expected fs=false & terminal=false in initialize clientCapabilities, got %#v", caps)
	}

	// Verify session/new injected the local Agent Mesh HTTP MCP server and gateway env.
	var newRes map[string]any
	if err := json.Unmarshal([]byte(created.SessionNewResultJSON), &newRes); err != nil {
		t.Fatalf("parse session/new result: %v", err)
	}
	if newRes["echoGatewayUrl"] != gwHook.gatewayURL {
		t.Fatalf("expected gateway url %q, got %v", gwHook.gatewayURL, newRes["echoGatewayUrl"])
	}
	if newRes["echoSessionToken"] != "amw_llm_testtoken123" {
		t.Fatalf("expected ephemeral wrap llm token injected, got %v", newRes["echoSessionToken"])
	}
	mcpServers, _ := newRes["echoMcpServers"].([]any)
	if len(mcpServers) != 1 {
		t.Fatalf("expected 1 injected HTTP MCP server, got %#v", mcpServers)
	}
	mcp0, _ := mcpServers[0].(map[string]any)
	if mcp0["type"] != "http" || mcp0["name"] != "agentmesh" || mcp0["url"] != gwHook.gatewayURL+"/mcp" {
		t.Fatalf("unexpected injected mcpServer: %#v", mcp0)
	}

	// Verify child PID was bound to the operator.sock guard.
	gwHook.mu.Lock()
	boundPID := gwHook.boundPIDs["wrap_test_1"]
	gwHook.mu.Unlock()
	if boundPID <= 0 {
		t.Fatalf("expected child PID bound to gateway operator guard, got %d", boundPID)
	}

	// Send session/prompt in the background and cancel the caller's context once
	// the agent is blocked on permission (ntfy wake-up received) to simulate the
	// phone locking / closing its tab mid-turn deterministically without racing
	// wall-clock timers against SQLite WAL writes.
	sess, err := sup.GetLiveSession(sessID)
	if err != nil {
		t.Fatalf("GetLiveSession: %v", err)
	}
	phoneCtx, phoneCancel := context.WithCancel(ctx)
	promptPayload := []byte(`{"jsonrpc":"2.0","id":42,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"Run tests in secret repo"}]}}`)
	promptErrCh := make(chan error, 1)
	go func() {
		_, err := sess.SendRPC(phoneCtx, promptPayload)
		promptErrCh <- err
	}()

	// Wait for the content-free wake-up push to arrive, proving the prompt is
	// active and waiting on human permission.
	select {
	case <-ntfyCh:
	case <-time.After(5 * time.Second):
		phoneCancel()
		t.Fatal("timed out waiting for ntfy wake-up notification")
	}

	// Disconnect the phone mid-turn and verify SendRPC unblocks with context.Canceled
	// while the child keeps running and holds the permission prompt.
	phoneCancel()
	select {
	case promptErr := <-promptErrCh:
		if promptErr == nil {
			t.Fatalf("expected SendRPC to return context cancellation while agent waits on permission")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled SendRPC to return")
	}

	ntfyMu.Lock()
	bodySnap := ntfyBody
	hdrSnap := ntfyHeaders
	ntfyMu.Unlock()

	if hdrSnap.Get("Authorization") != "Bearer ntfy-secret-token" {
		t.Fatalf("expected ntfy Bearer token from file, got %q", hdrSnap.Get("Authorization"))
	}
	// CRITICAL privacy check: prompt, repo name, command, and secret token must NEVER leak into wake-up push!
	for _, forbidden := range []string{"SUPER_SECRET_REPO_NAME", "TOP_SECRET_VALUE", "secret-repo-fix", "/secret/path", "go test"} {
		if strings.Contains(bodySnap, forbidden) {
			t.Fatalf("wake-up push body leaked secret content %q: %q", forbidden, bodySnap)
		}
		for k, vals := range hdrSnap {
			for _, v := range vals {
				if strings.Contains(v, forbidden) {
					t.Fatalf("wake-up push header %s leaked secret content %q: %q", k, forbidden, v)
				}
			}
		}
	}

	// Phone reconnects later with after_seq=0 -> replays buffered events and sees held permission!
	sub, err := sup.Subscribe(sessID, 0)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Unsub()
	sum, replayed, liveCh := sub.Summary, sub.Replayed, sub.LiveCh
	if sum.Status != SessionStatusWaitingPermission {
		t.Fatalf("session status = %v, want WAITING_PERMISSION", sum.Status)
	}
	if len(sum.PendingPermissions) != 1 {
		t.Fatalf("expected 1 pending permission, got %d", len(sum.PendingPermissions))
	}
	perm := sum.PendingPermissions[0]
	if len(replayed) < 3 {
		t.Fatalf("expected >= 3 replayed events (prompt, chunk, permission), got %d", len(replayed))
	}

	// Approve the held permission; a concurrent/second resolve must fail safely.
	if err := sess.ResolvePermission(perm.PermissionID, "allow_once", false); err != nil {
		t.Fatalf("ResolvePermission: %v", err)
	}
	if err := sess.ResolvePermission(perm.PermissionID, "allow_once", false); err == nil {
		t.Fatalf("expected second ResolvePermission to fail, got nil")
	}

	// Wait for the agent's PROMPT_RESULT event on liveCh!
	deadline := time.After(5 * time.Second)
	var sawPromptResult bool
	var promptResultRaw []byte
	for !sawPromptResult {
		select {
		case ev := <-liveCh:
			if ev.Kind == EventKindPromptResult {
				sawPromptResult = true
				promptResultRaw = ev.JSONRPCPayload
			}
		case <-deadline:
			t.Fatal("timed out waiting for PROMPT_RESULT after approving permission")
		}
	}
	var resEnv struct {
		Result struct {
			StopReason string  `json:"stopReason"`
			FSErrCode  float64 `json:"fsErrCode"`
		} `json:"result"`
	}
	if err := json.Unmarshal(promptResultRaw, &resEnv); err != nil {
		t.Fatalf("unmarshal prompt result: %v", err)
	}
	if resEnv.Result.StopReason != "end_turn" {
		t.Fatalf("stopReason = %q, want end_turn", resEnv.Result.StopReason)
	}
	if resEnv.Result.FSErrCode != -32601 {
		t.Fatalf("fs/read_text_file error code = %v, want -32601", resEnv.Result.FSErrCode)
	}

	// Verify route switching propagates through GatewayHook.
	updated, err := sess.UpdateRoute(api.GatewayMode_GATEWAY_MODE_BOTH, "gemini", "gemini-2.5-pro", false)
	if err != nil {
		t.Fatalf("UpdateRoute: %v", err)
	}
	if updated.GatewayMode != api.GatewayMode_GATEWAY_MODE_BOTH || updated.ActiveProvider != "gemini" {
		t.Fatalf("unexpected updated route summary: %+v", updated)
	}

	// Verify CloseSession terminates process and revokes wrap session.
	if err := sup.CloseSession(sessID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	gwHook.mu.Lock()
	revoked := gwHook.revoked["wrap_test_1"]
	gwHook.mu.Unlock()
	if !revoked {
		t.Fatalf("expected wrap session wrap_test_1 to be revoked on CloseSession")
	}
}

func TestSupervisorAuthorization_OwnerBindingAndPairCode(t *testing.T) {
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			RequirePairCode: true,
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	// Different user MUST be denied even with valid pair code.
	code, _, err := sup.MintPairCode("", time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode: %v", err)
	}
	if err := sup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWBob", Email: "bob@example.com"}, code, "", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("foreign owner: got %v, want ErrUnauthorized", err)
	}

	// Same owner without pair code denied.
	if err := sup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWAlicePhone", Email: "alice@example.com"}, "", "", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing pair code: got %v, want ErrUnauthorized", err)
	}

	// Same owner WITH valid pair code allowed; peer grant persists across reconnects while a second peer cannot replay the spent code!
	if err := sup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWAlicePhone", Email: "alice@example.com"}, code, "", true); err != nil {
		t.Fatalf("valid owner + pair code failed: %v", err)
	}
	if err := sup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWAlicePhone", Email: "alice@example.com"}, "", "", true); err != nil {
		t.Fatalf("paired peer reconnect should remain authorized without re-entering code: %v", err)
	}
	if err := sup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWAliceSecondDevice", Email: "alice@example.com"}, code, "", true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("replayed pair code on another device: got %v, want ErrUnauthorized", err)
	}

	// Session-scoped pair code grants access ONLY to that session (never CreateSession or other sessions).
	scopedCode, _, err := sup.MintPairCode("acp_only_this", time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode(scoped): %v", err)
	}
	tablet := CallerIdentity{PeerID: "12D3KooWAliceTablet", Email: "alice@example.com"}
	if err := sup.AuthorizeCaller(tablet, scopedCode, "", true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("session-scoped code on CreateSession: got %v, want ErrUnauthorized", err)
	}
	if err := sup.AuthorizeCaller(tablet, scopedCode, "acp_other", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("session-scoped code on wrong session: got %v, want ErrUnauthorized", err)
	}
	if err := sup.AuthorizeCaller(tablet, scopedCode, "acp_only_this", false); err != nil {
		t.Fatalf("session-scoped code on target session failed: %v", err)
	}
	if err := sup.AuthorizeCaller(tablet, "", "acp_only_this", false); err != nil {
		t.Fatalf("paired tablet reconnect to target session failed: %v", err)
	}
	if err := sup.AuthorizeCaller(tablet, "", "acp_other", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("paired tablet on different session: got %v, want ErrUnauthorized", err)
	}
	if err := sup.AuthorizeCaller(tablet, "", "", true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("paired tablet CreateSession: got %v, want ErrUnauthorized", err)
	}

	// Fail closed on bootstrap-enrolled / node-only hosts with no owner identity and empty allowed_principals.
	headlessSup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "headless",
		OwnerPeerID: "12D3KooWHeadlessBox",
	})
	if err != nil {
		t.Fatalf("NewSupervisor(headless): %v", err)
	}
	defer func() { _ = headlessSup.Close() }()
	if err := headlessSup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWOtherNode", NodePeerID: "12D3KooWOtherNode"}, "", "", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("node-only host must fail closed for foreign peer: got %v, want ErrUnauthorized", err)
	}
	if err := headlessSup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWHeadlessBox", NodePeerID: "12D3KooWHeadlessBox"}, "", "", false); err != nil {
		t.Fatalf("node-only host should admit self when NodePeerID matches: %v", err)
	}
	// A delegated user riding the host/proxy transport peer (NodePeerID == "") must NOT satisfy isSelf!
	if err := headlessSup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWHeadlessBox", Email: "mallory@example.com"}, "", "", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("delegated caller without NodePeerID must NOT satisfy isSelf: got %v, want ErrUnauthorized", err)
	}

	// Node-allowlist must match only attested NodePeerID, never transport PeerID, and
	// pairing grants must be isolated per principal on a shared proxy peer.
	sharedSup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "shared-box",
		OwnerPeerID: "12D3KooWBox",
		Config: api.ACPConfig{
			AllowedPrincipals: []string{
				"node:12D3KooWProxyPeer",
				"email:alice@example.com",
				"email:bob@example.com",
			},
			RequirePairCode: true,
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor(shared): %v", err)
	}
	defer func() { _ = sharedSup.Close() }()

	// Mallory riding the allowlisted proxy peer without NodePeerID must be denied.
	if err := sharedSup.AuthorizeCaller(CallerIdentity{PeerID: "12D3KooWProxyPeer", Email: "mallory@example.com"}, "", "", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("delegated caller riding allowlisted node peer must be denied: got %v, want ErrUnauthorized", err)
	}

	// Alice pairs from the shared proxy peer; Bob on the exact same proxy peer must NOT inherit Alice's pairing grant.
	sharedCode, _, err := sharedSup.MintPairCode("", time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode(shared): %v", err)
	}
	aliceOnProxy := CallerIdentity{PeerID: "12D3KooWSharedGateway", Email: "alice@example.com"}
	bobOnProxy := CallerIdentity{PeerID: "12D3KooWSharedGateway", Email: "bob@example.com"}
	if err := sharedSup.AuthorizeCaller(aliceOnProxy, sharedCode, "", true); err != nil {
		t.Fatalf("alice pairing on shared proxy failed: %v", err)
	}
	if err := sharedSup.AuthorizeCaller(aliceOnProxy, "", "", true); err != nil {
		t.Fatalf("alice reconnect on shared proxy failed: %v", err)
	}
	if err := sharedSup.AuthorizeCaller(bobOnProxy, "", "", true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("bob on shared proxy inherited alice's pairing grant: got %v, want ErrUnauthorized", err)
	}
}

func TestSupervisorOperatorInfoAndPairDeepLink(t *testing.T) {
	workspaceDir := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Gateway:     newFakeGatewayHook(),
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{workspaceDir},
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{fakeAgentConfig(t)},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	created, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: workspaceDir})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	opInfo := sup.OperatorServiceInfo()
	if opInfo.GetServiceName() != "devbox" || len(opInfo.GetSessions()) != 1 || opInfo.GetSessions()[0].GetSessionId() != created.Session.SessionID {
		t.Fatalf("unexpected OperatorServiceInfo: %+v", opInfo)
	}
	if len(opInfo.GetDetectedAgents()) != 1 || opInfo.GetDetectedAgents()[0] != "claude" {
		t.Fatalf("unexpected detected agents: %v", opInfo.GetDetectedAgents())
	}
}

func TestSupervisorAuthorization_SessionScopedPairCodeFallbackAndMultiSession(t *testing.T) {
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			RequirePairCode: true,
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	caller := CallerIdentity{PeerID: "12D3KooWAliceAttach", Email: "alice@example.com"}

	// 1. Redeem session-scoped code1 for session c1.
	code1, _, err := sup.MintPairCode("acp_c1", time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode(c1): %v", err)
	}
	if err := sup.AuthorizeCaller(caller, code1, "acp_c1", false); err != nil {
		t.Fatalf("AuthorizeCaller(c1, code1): %v", err)
	}

	// 2. Repeated service-level calls (e.g. acp attach sending used code1 on session/list)
	// must succeed and must NOT trigger rate-limit lockout after >10 calls (R3-S14-04).
	for i := 0; i < 15; i++ {
		if err := sup.AuthorizeCaller(caller, code1, "", false); err != nil {
			t.Fatalf("service-level call %d with used code1 failed: %v", i, err)
		}
	}

	// 3. Multi-session QR pairing (R3-C03-05): mint code2 for c2, send initialize (targetSessionID=="")
	// with code2, then call session/load(c2) with no pairCode. code2 must have been redeemed!
	code2, _, err := sup.MintPairCode("acp_c2", time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode(c2): %v", err)
	}
	if err := sup.AuthorizeCaller(caller, code2, "", false); err != nil {
		t.Fatalf("initialize with code2 failed: %v", err)
	}
	if err := sup.AuthorizeCaller(caller, "", "acp_c2", false); err != nil {
		t.Fatalf("session/load(acp_c2) without pairCode failed (code2 was not redeemed): %v", err)
	}
}

func TestSupervisorAuthorization_RateLimitIsolatedByPrincipal(t *testing.T) {
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "shared-proxy-box",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			AllowedPrincipals: []string{"email:alice@example.com"},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	sharedPeer := "12D3KooWSharedGateway"
	mallory := CallerIdentity{PeerID: sharedPeer, Email: "mallory@example.com"}
	alice := CallerIdentity{PeerID: sharedPeer, Email: "alice@example.com"}

	for i := 0; i < maxAuthFailsPerMin+2; i++ {
		if err := sup.AuthorizeCaller(mallory, "", "", false); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("mallory attempt %d: got %v, want ErrUnauthorized", i, err)
		}
	}

	if err := sup.AuthorizeCaller(alice, "", "", false); err != nil {
		t.Fatalf("alice on shared proxy peer was locked out by mallory: %v", err)
	}
}

func TestSupervisor_FastExitDoesNotWedgeMaxSessions(t *testing.T) {
	workspaceDir := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(t.TempDir(), "fast-exit-agent.sh")
	script := `#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"fast_1"}}\n' "$id"
      exit 0
      ;;
  esac
done
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "fastexit",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			MaxSessions:      1,
			AllowedRoots:     []string{workspaceDir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Fast Exit Agent",
				Command: []string{"/bin/sh", scriptPath},
			}},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	for i := 0; i < 4; i++ {
		created, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: workspaceDir})
		if err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
		// Wait for reapProcess to finish.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sum, gErr := sup.GetSessionSummary(created.Session.SessionID)
			if gErr == nil && (sum.Status == SessionStatusExited || sum.Status == SessionStatusError) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		sum, err := sup.GetSessionSummary(created.Session.SessionID)
		if err != nil {
			t.Fatalf("GetSessionSummary %d: %v", i, err)
		}
		if sum.Status != SessionStatusExited && sum.Status != SessionStatusError {
			t.Fatalf("session %d status = %v, want exited/error", i, sum.Status)
		}
	}
}

func TestSupervisor_CloseWaitsForInFlightCreateSession(t *testing.T) {
	workspaceDir := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		t.Fatal(err)
	}
	startedFile := filepath.Join(t.TempDir(), "started")
	scriptPath := filepath.Join(t.TempDir(), "slow-init-agent.sh")
	script := `#!/bin/sh
touch "` + startedFile + `"
sleep 30
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "closewait",
		DataDir:     t.TempDir(),
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{workspaceDir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Slow Init Agent",
				Command: []string{"/bin/sh", scriptPath},
			}},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	createDone := make(chan error, 1)
	go func() {
		_, cErr := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: workspaceDir})
		createDone <- cErr
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedFile); statErr == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := sup.Close(); err != nil {
		t.Fatalf("Supervisor.Close: %v", err)
	}
	select {
	case cErr := <-createDone:
		if cErr == nil {
			t.Fatal("CreateSession succeeded after Supervisor.Close, want error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CreateSession did not exit before/with Supervisor.Close")
	}
}
