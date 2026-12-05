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

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestParseACPAttachTarget(t *testing.T) {
	const validPeer = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
	tests := []struct {
		raw      string
		svcFlag  string
		wantPeer string
		wantSvc  string
		wantErr  bool
	}{
		{raw: validPeer + "/devbox", wantPeer: validPeer, wantSvc: "devbox"},
		{raw: validPeer, svcFlag: "devbox", wantPeer: validPeer, wantSvc: "devbox"},
		{raw: validPeer, wantErr: true},
		{raw: "acp://devbox", wantPeer: "", wantSvc: "devbox"},
		{raw: "devbox", wantPeer: "", wantSvc: "devbox"},
		{raw: "notapeer/devbox", wantErr: true},
		{raw: "", wantErr: true},
	}
	for _, tt := range tests {
		p, s, err := parseACPAttachTarget(tt.raw, tt.svcFlag)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseACPAttachTarget(%q, %q) err=%v, wantErr=%v", tt.raw, tt.svcFlag, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && (p != tt.wantPeer || s != tt.wantSvc) {
			t.Errorf("parseACPAttachTarget(%q, %q) = (%q, %q), want (%q, %q)", tt.raw, tt.svcFlag, p, s, tt.wantPeer, tt.wantSvc)
		}
	}
}

func TestRenderACPPairOutput(t *testing.T) {
	var buf bytes.Buffer
	resp := &api.ACPPairResponse{
		ServiceName: "devbox",
		PeerId:      "12D3KooWBox",
		SessionId:   "acp_1234",
		PairCode:    "ABCDEF123456",
		DeepLinkUrl: "https://connect.sam-mesh.dev/#server=https%3A//hub.sam-mesh.dev&acp=12D3KooWBox/devbox&session=acp_1234&pair_code=ABCDEF123456",
		ExpireTime:  timestamppb.New(time.Now().Add(10 * time.Minute)),
	}
	if err := renderACPPairOutput(&buf, resp, false); err != nil {
		t.Fatalf("renderACPPairOutput: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"Deep link:", "acp://devbox", "agentmesh-node acp attach 12D3KooWBox/devbox --session acp_1234", "ABCDEF123456"} {
		if !strings.Contains(out, want) {
			t.Fatalf("renderACPPairOutput missing %q in:\n%s", want, out)
		}
	}
}

// TestFakeCLIACPAgentHelper runs a tiny fake ACP child process for CLI bridge tests.
func TestFakeCLIACPAgentHelper(t *testing.T) {
	if os.Getenv("GO_WANT_FAKE_CLI_ACP") != "1" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	var writeMu sync.Mutex
	write := func(v any) {
		b, _ := json.Marshal(v)
		writeMu.Lock()
		_, _ = os.Stdout.Write(append(b, '\n'))
		writeMu.Unlock()
	}
	permRespCh := make(chan map[string]any, 4)
	cancelCh := make(chan struct{}, 4)
	permSeq := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var env map[string]any
			if json.Unmarshal(line, &env) == nil {
				method, _ := env["method"].(string)
				id := env["id"]
				if method == "" && id != nil {
					select {
					case permRespCh <- env:
					default:
					}
					continue
				}
				switch method {
				case "initialize":
					write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"protocolVersion": 1}})
				case "session/new":
					write(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"sessionId": "child-1",
							"modes":     map[string]any{"currentModeId": "code"},
							"models":    map[string]any{"currentModelId": "claude-sonnet"},
						},
					})
				case "session/cancel":
					select {
					case cancelCh <- struct{}{}:
					default:
					}
				case "session/prompt":
					rawParams, _ := json.Marshal(env["params"])
					promptStr := string(rawParams)
					go func(reqID any, ps string) {
						if strings.Contains(ps, "need_perm") {
							permSeq++
							write(map[string]any{
								"jsonrpc": "2.0",
								"id":      permSeq + 100,
								"method":  "session/request_permission",
								"params": map[string]any{
									"sessionId": "child-1",
									"toolCall":  map[string]any{"toolCallId": "tc_cli", "title": "Run tests", "kind": "execute"},
									"options":   []map[string]any{{"optionId": "allow", "kind": "allow_once", "name": "Allow"}},
								},
							})
							resp := <-permRespCh
							stopReason := "end_turn"
							if res, _ := resp["result"].(map[string]any); res != nil {
								if out, _ := res["outcome"].(map[string]any); out != nil && out["outcome"] == "cancelled" {
									stopReason = "cancelled"
								}
							}
							write(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"stopReason": stopReason}})
							return
						}
						if strings.Contains(ps, "hang_cancel") {
							<-cancelCh
							write(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"stopReason": "cancelled"}})
							return
						}
						write(map[string]any{
							"jsonrpc": "2.0",
							"method":  "session/update",
							"params": map[string]any{
								"sessionId": "child-1",
								"update": map[string]any{
									"sessionUpdate": "agent_message_chunk",
									"content":       map[string]any{"type": "text", "text": "hello from remote box"},
								},
							},
						})
						write(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"stopReason": "end_turn"}})
					}(id, promptStr)
				}
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func TestACPStdioAttachBridge_RoundTrip(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{repoDir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestFakeCLIACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_FAKE_CLI_ACP": "1"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := acp.WithCallerIdentity(r.Context(), acp.CallerIdentity{
			PeerID: "12D3KooWIDE",
			Email:  "alice@example.com",
		})
		sup.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	defer srv.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer func() { _ = outR.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	bridge := &acpStdioAttachBridge{
		client:     srv.Client(),
		remoteBase: srv.URL,
		agentID:    "claude",
		defaultCWD: repoDir,
		in:         inR,
		out:        outW,
	}
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()

	outScanner := bufio.NewScanner(outR)
	readLine := func() map[string]any {
		t.Helper()
		if !outScanner.Scan() {
			t.Fatalf("bridge stdout closed early: %v", outScanner.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(outScanner.Bytes(), &m); err != nil {
			t.Fatalf("invalid json from bridge: %v (%s)", err, outScanner.Text())
		}
		return m
	}

	// 1. IDE sends initialize
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}`+"\n")
	initResp := readLine()
	if initResp["id"] != float64(1) {
		t.Fatalf("expected initialize id=1, got %#v", initResp)
	}

	// 2. IDE sends session/new
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"`+repoDir+`","mcpServers":[]}}`+"\n")
	newResp := readLine()
	resMap, _ := newResp["result"].(map[string]any)
	sessID, _ := resMap["sessionId"].(string)
	if sessID == "" {
		t.Fatalf("expected non-empty sessionId, got %#v", newResp)
	}

	// 3. IDE sends session/prompt -> receives streamed update + end_turn response
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"`+sessID+`","prompt":[{"type":"text","text":"hi"}]}}`+"\n")

	var sawUpdate, sawPromptResp bool
	for !sawUpdate || !sawPromptResp {
		msg := readLine()
		if msg["method"] == "session/update" {
			sawUpdate = true
		}
		if msg["id"] == float64(3) {
			sawPromptResp = true
		}
	}

	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("bridge.Run returned error: %v", err)
	}
}

func TestACPStdioAttachBridge_PermissionsCancelSessionListAndHistoricalSuppression(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{repoDir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestFakeCLIACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_FAKE_CLI_ACP": "1"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer func() { _ = sup.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := acp.WithCallerIdentity(r.Context(), acp.CallerIdentity{
			PeerID: "12D3KooWIDE",
			Email:  "alice@example.com",
		})
		sup.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	defer srv.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer func() { _ = outR.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Leave defaultCWD empty to verify chooseRemoteCWD auto-defaults to remote allowed_roots[0].
	bridge := &acpStdioAttachBridge{
		client:     srv.Client(),
		remoteBase: srv.URL,
		agentID:    "claude",
		in:         inR,
		out:        outW,
	}
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()

	outScanner := bufio.NewScanner(outR)
	readLine := func() map[string]any {
		t.Helper()
		if !outScanner.Scan() {
			t.Fatalf("bridge stdout closed early: %v", outScanner.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(outScanner.Bytes(), &m); err != nil {
			t.Fatalf("invalid json from bridge: %v (%s)", err, outScanner.Text())
		}
		return m
	}

	// 1. initialize probes /acp/v1/info and loads allowed_roots.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}`+"\n")
	initResp := readLine()
	if initResp["id"] != float64(1) {
		t.Fatalf("expected initialize id=1, got %#v", initResp)
	}

	// 2. session/new with unrelated local laptop path auto-defaults to remote allowed_roots[0]
	// and preserves child's modes/models while rewriting sessionId.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/unrelated/laptop/dir"}}`+"\n")
	newResp := readLine()
	resMap, _ := newResp["result"].(map[string]any)
	sessID, _ := resMap["sessionId"].(string)
	if sessID == "" {
		t.Fatalf("expected sessionId, got %#v", newResp)
	}
	if modes, _ := resMap["modes"].(map[string]any); modes == nil || modes["currentModeId"] != "code" {
		t.Fatalf("session/new did not forward child modes: %#v", resMap)
	}

	// 3. Permission approval round-trip from IDE.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"`+sessID+`","prompt":[{"type":"text","text":"need_perm 1"}]}}`+"\n")
	var permReqID string
	for {
		msg := readLine()
		if msg["method"] == "session/request_permission" {
			permReqID, _ = msg["id"].(string)
			params, _ := msg["params"].(map[string]any)
			if params["sessionId"] != sessID {
				t.Fatalf("permission sessionId = %v, want %q", params["sessionId"], sessID)
			}
			break
		}
	}
	if !strings.HasPrefix(permReqID, acpPermBridgeIDPrefix) {
		t.Fatalf("unexpected permission request id %q", permReqID)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":"`+permReqID+`","result":{"outcome":{"outcome":"selected","optionId":"allow"}}}`+"\n")
	for {
		msg := readLine()
		if msg["id"] == float64(3) {
			res, _ := msg["result"].(map[string]any)
			if res["stopReason"] != "end_turn" {
				t.Fatalf("expected end_turn after allow, got %#v", msg)
			}
			break
		}
	}

	// 4. Remote permission resolution (e.g. phone) dismisses open IDE prompt via $/cancel_request.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"`+sessID+`","prompt":[{"type":"text","text":"need_perm 2"}]}}`+"\n")
	var permReqID2 string
	for {
		msg := readLine()
		if msg["method"] == "session/request_permission" {
			permReqID2, _ = msg["id"].(string)
			break
		}
	}
	permID2 := strings.TrimPrefix(permReqID2, acpPermBridgeIDPrefix)
	resolveBody, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPResolvePermissionRequest{
		SessionId:    sessID,
		PermissionId: permID2,
		OptionId:     "allow",
	})
	resolveResp, err := srv.Client().Post(srv.URL+"/acp/v1/sessions/"+sessID+"/permissions/"+permID2, "application/json", bytes.NewReader(resolveBody))
	if err != nil {
		t.Fatalf("remote ResolvePermission HTTP: %v", err)
	}
	_ = resolveResp.Body.Close()
	if resolveResp.StatusCode != http.StatusOK {
		t.Fatalf("remote ResolvePermission HTTP status = %d, want 200", resolveResp.StatusCode)
	}
	var sawCancelReq, sawTurn4 bool
	for !sawCancelReq || !sawTurn4 {
		msg := readLine()
		if msg["method"] == "$/cancel_request" {
			p, _ := msg["params"].(map[string]any)
			if p["id"] == permReqID2 {
				sawCancelReq = true
			}
		}
		if msg["id"] == float64(4) {
			sawTurn4 = true
		}
	}

	// 5. session/cancel forwards to POST .../cancel and unblocks turn.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":5,"method":"session/prompt","params":{"sessionId":"`+sessID+`","prompt":[{"type":"text","text":"hang_cancel"}]}}`+"\n")
	// Give prompt a moment to reach the fake agent before cancelling.
	time.Sleep(100 * time.Millisecond)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"`+sessID+`"}}`+"\n")
	for {
		msg := readLine()
		if msg["id"] == float64(5) {
			res, _ := msg["result"].(map[string]any)
			if res["stopReason"] != "cancelled" {
				t.Fatalf("expected stopReason=cancelled, got %#v", msg)
			}
			break
		}
	}

	// 6. session/list returns the running session.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":6,"method":"session/list","params":{}}`+"\n")
	for {
		msg := readLine()
		if msg["id"] == float64(6) {
			res, _ := msg["result"].(map[string]any)
			sessions, _ := res["sessions"].([]any)
			if len(sessions) != 1 {
				t.Fatalf("session/list count = %d, want 1 (%#v)", len(sessions), msg)
			}
			break
		}
	}

	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("bridge 1 exited with error: %v", err)
	}

	// 7. A second bridge attaching via session/load replays user_message_chunk and
	// MUST NOT re-emit historical already-resolved session/request_permission prompts.
	inR2, inW2 := io.Pipe()
	outR2, outW2 := io.Pipe()
	defer func() { _ = outR2.Close() }()
	bridge2 := &acpStdioAttachBridge{
		client:     srv.Client(),
		remoteBase: srv.URL,
		in:         inR2,
		out:        outW2,
	}
	done2 := make(chan error, 1)
	go func() { done2 <- bridge2.Run(ctx) }()

	sc2 := bufio.NewScanner(outR2)
	_, _ = io.WriteString(inW2, `{"jsonrpc":"2.0","id":10,"method":"session/load","params":{"sessionId":"`+sessID+`"}}`+"\n")
	sawLoadResp := false
	sawUserChunk := false
	for !sawLoadResp || !sawUserChunk {
		if !sc2.Scan() {
			t.Fatalf("bridge 2 closed early: %v", sc2.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(sc2.Bytes(), &m); err != nil {
			t.Fatalf("bridge 2 bad json: %v", err)
		}
		if m["method"] == "session/request_permission" {
			t.Fatalf("bridge 2 re-emitted historical resolved permission: %#v", m)
		}
		if m["id"] == float64(10) {
			sawLoadResp = true
		}
		if m["method"] == "session/update" {
			p, _ := m["params"].(map[string]any)
			u, _ := p["update"].(map[string]any)
			if u != nil && u["sessionUpdate"] == "user_message_chunk" {
				sawUserChunk = true
			}
		}
	}
	_ = inW2.Close()
	if err := <-done2; err != nil {
		t.Fatalf("bridge 2 exited with error: %v", err)
	}
}

func TestResolvePairCode_DiscoverPeerAndStatusCmd(t *testing.T) {
	// 1. resolvePairCode from file and env.
	t.Setenv("AGENTMESH_ACP_PAIR_CODE", "ENV_CODE_99")
	if got, err := resolvePairCode(""); err != nil || got != "ENV_CODE_99" {
		t.Fatalf("resolvePairCode(env) = (%q, %v), want (ENV_CODE_99, nil)", got, err)
	}
	codeFile := filepath.Join(t.TempDir(), "pair.code")
	if err := os.WriteFile(codeFile, []byte("  FILE_CODE_42 \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolvePairCode(codeFile); err != nil || got != "FILE_CODE_42" {
		t.Fatalf("resolvePairCode(file) = (%q, %v), want (FILE_CODE_42, nil)", got, err)
	}
	if _, err := resolvePairCode(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing pair-code file")
	}

	// 2. discoverACPPeer decodes DiscoveredProvider and validates peer ID.
	const validPeer = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
	discSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "devbox":
			_, _ = w.Write([]byte(`[{"peer_id":"` + validPeer + `"}]`))
		case "empty":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer discSrv.Close()

	gotPeer, err := discoverACPPeer(context.Background(), discSrv.Client(), discSrv.URL, "tok", "devbox")
	if err != nil || gotPeer != validPeer {
		t.Fatalf("discoverACPPeer(devbox) = (%q, %v), want (%q, nil)", gotPeer, err, validPeer)
	}
	if _, err := discoverACPPeer(context.Background(), discSrv.Client(), discSrv.URL, "tok", "empty"); err == nil {
		t.Fatal("expected error for empty discovery list")
	}
	if _, err := discoverACPPeer(context.Background(), discSrv.Client(), discSrv.URL, "tok", "err"); err == nil {
		t.Fatal("expected error for 500 discovery status")
	}

	// 3. newACPStatusCmd against a mock Unix operator.sock.
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "operator.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	opSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/acp/status" {
				http.NotFound(w, r)
				return
			}
			b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPStatusResponse{
				Enabled: true,
				Services: []*api.ACPServiceInfoResponse{{
					ServiceName:  "devbox",
					PeerId:       validPeer,
					AllowedRoots: []string{"/src/app"},
					Agents:       []*api.ACPAgentInfo{{Id: "claude", Detected: true}, {Id: "codex", Detected: false}},
					Sessions: []*api.ACPSessionSummary{{
						SessionId: "acp_s1",
						AgentId:   "claude",
						Status:    api.ACPSessionStatus_ACP_SESSION_STATUS_RUNNING,
						Cwd:       "/src/app",
						LastSeq:   7,
					}},
				}},
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		}),
	}
	go func() { _ = opSrv.Serve(ln) }()
	defer func() { _ = opSrv.Close() }()

	prevOpSock := operatorSocketPathFlag
	operatorSocketPathFlag = sockPath
	t.Cleanup(func() { operatorSocketPathFlag = prevOpSock })
	cmd := newACPStatusCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("newACPStatusCmd Execute: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{"acp://devbox", "claude(ready)", "codex(missing)", "acp_s1", "RUNNING"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("acp status output missing %q:\n%s", want, rendered)
		}
	}
}
