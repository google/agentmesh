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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/node"
)

// TestCLIFakeACPAgentHelper acts as a deterministic stdio ACP v1 coding agent
// when GO_CLI_FAKE_ACP=1 is set in the environment.
func TestCLIFakeACPAgentHelper(t *testing.T) {
	if os.Getenv("GO_CLI_FAKE_ACP") != "1" {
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
	var (
		mu          sync.Mutex
		permWaiters = map[string]chan map[string]any{}
		nextPerm    int
	)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var env map[string]any
			if json.Unmarshal(line, &env) == nil {
				method, _ := env["method"].(string)
				id, hasID := env["id"]
				if method == "" && hasID {
					idStr := fmt.Sprintf("%v", id)
					mu.Lock()
					ch := permWaiters[idStr]
					delete(permWaiters, idStr)
					mu.Unlock()
					if ch != nil {
						ch <- env
					}
					continue
				}
				switch method {
				case "initialize":
					enc(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"protocolVersion": 1,
							"agentInfo":       map[string]any{"name": "cli-fake-acp", "version": "1.0.0"},
						},
					})
				case "session/new":
					enc(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result":  map[string]any{"sessionId": "cli-child-1"},
					})
				case "session/prompt":
					go func(reqID any) {
						enc(map[string]any{
							"jsonrpc": "2.0",
							"method":  "session/update",
							"params": map[string]any{
								"sessionId": "cli-child-1",
								"update": map[string]any{
									"sessionUpdate": "agent_message_chunk",
									"content":       map[string]any{"type": "text", "text": "checking repo"},
								},
							},
						})
						mu.Lock()
						nextPerm++
						pID := fmt.Sprintf("p-%d", nextPerm)
						ch := make(chan map[string]any, 1)
						permWaiters[pID] = ch
						mu.Unlock()
						enc(map[string]any{
							"jsonrpc": "2.0",
							"id":      pID,
							"method":  "session/request_permission",
							"params": map[string]any{
								"sessionId": "cli-child-1",
								"title":     "Run tests",
								"options": []map[string]any{
									{"optionId": "allow_once", "kind": "allow_once", "name": "Allow"},
								},
							},
						})
						<-ch
						enc(map[string]any{
							"jsonrpc": "2.0",
							"id":      reqID,
							"result":  map[string]any{"stopReason": "end_turn"},
						})
					}(id)
				case "session/cancel":
					mu.Lock()
					for k, ch := range permWaiters {
						delete(permWaiters, k)
						ch <- map[string]any{"result": map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}}
					}
					mu.Unlock()
				}
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func cliFakeAgentConfig(t *testing.T) api.ACPAgentConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return api.ACPAgentConfig{
		ID:      "claude",
		Name:    "Fake Claude",
		Command: []string{exe, "-test.run=TestCLIFakeACPAgentHelper"},
		Env:     map[string]string{"GO_CLI_FAKE_ACP": "1"},
	}
}

func TestACPController_OperatorSocketCeilingHoldAndGatewayHook(t *testing.T) {
	dir, err := os.MkdirTemp("", "amacp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	repoDir := filepath.Join(dir, "myrepo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}

	autoDetect := false
	rt, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{
		DataDir: dir,
		HomeDir: dir,
		NodeConfig: &node.NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "mesh",
				Providers: []api.GatewayProviderConfig{
					{Name: "custom", Protocol: api.GatewayProtocolOpenAIChat, TrustZone: api.TrustZonePublic, BaseURL: "http://127.0.0.1:9/v1", APIKeyEnv: "CUSTOM_SECRET_KEY"},
				},
			},
			ACP: api.ACPConfig{
				AutoDetectAgents: &autoDetect,
				Agents:           []api.ACPAgentConfig{cliFakeAgentConfig(t)},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	ctrl, err := newACPController(rt)
	if err != nil {
		t.Fatalf("newACPController: %v", err)
	}
	rt.SetACPController(ctrl)

	opSock := filepath.Join(dir, node.DefaultOperatorSocketName)
	agentSrv, opSrv, err := node.StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, "test-tok", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	t.Cleanup(func() {
		_ = agentSrv.Shutdown(context.Background())
		if opSrv != nil {
			_ = opSrv.Shutdown(context.Background())
		}
	})

	// 1. Daemon mode is mesh -> attempting ad-hoc serve with --mode public MUST fail!
	var serveResp api.ACPServeResponse
	if err := operatorProtoJSON(t.Context(), opSock, http.MethodPost, "/acp/serve", &api.ACPServeRequest{
		ServiceName: "myrepo",
		Dir:         repoDir,
		GatewayMode: api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}, &serveResp, 5*time.Second); err == nil {
		t.Fatal("expected /acp/serve with mode=public to be denied under daemon mode=mesh")
	}

	// 2. Serving without loosening mode succeeds and is visible via /acp/status!
	if err := operatorProtoJSON(t.Context(), opSock, http.MethodPost, "/acp/serve", &api.ACPServeRequest{
		ServiceName: "myrepo",
		Dir:         repoDir,
	}, &serveResp, 5*time.Second); err != nil {
		t.Fatalf("POST /acp/serve: %v", err)
	}
	if serveResp.GetServiceName() != "myrepo" || len(serveResp.GetInfo().GetDetectedAgents()) != 1 {
		t.Fatalf("unexpected serve response: %+v", &serveResp)
	}

	// Verify status CLI command renders the active service cleanly.
	var statusBuf bytes.Buffer
	statusCmd := newACPStatusCmd()
	statusCmd.SetContext(t.Context())
	statusCmd.SetOut(&statusBuf)
	oldOpSock := operatorSocketPathFlag
	operatorSocketPathFlag = opSock
	t.Cleanup(func() { operatorSocketPathFlag = oldOpSock })
	if err := statusCmd.RunE(statusCmd, nil); err != nil {
		t.Fatalf("acp status: %v", err)
	}
	if !strings.Contains(statusBuf.String(), "acp://myrepo") || !strings.Contains(statusBuf.String(), "claude") {
		t.Fatalf("unexpected acp status output: %q", statusBuf.String())
	}

	// 3. Verify runtimeGatewayHook scrubs custom provider api_key_env!
	hook := newRuntimeGatewayHook(rt)
	scrubbed := hook.BuildEnv([]string{"PATH=/usr/bin", "CUSTOM_SECRET_KEY=topsecret", "AGENTMESH_API_TOKEN=tok"}, "claude", rt.GatewayBaseURL(), "ws_1", "amw_llm_1", "")
	for _, kv := range scrubbed {
		if strings.HasPrefix(kv, "CUSTOM_SECRET_KEY=") || strings.HasPrefix(kv, "AGENTMESH_API_TOKEN=") {
			t.Fatalf("runtimeGatewayHook.BuildEnv failed to scrub secret %q", kv)
		}
	}

	// 4. Verify crash-proof /acp/serve/{name}/hold stream automatically unregisters
	// when the holding client disconnects!
	holdCtx, holdCancel := context.WithCancel(t.Context())
	ready := make(chan error, 1)
	go holdACPServe(holdCtx, opSock, "myrepo", ready)
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("holdACPServe: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for holdACPServe ready")
	}

	holdCancel()
	deadline := time.Now().Add(3 * time.Second)
	for ctrl.HasService("myrepo") && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if ctrl.HasService("myrepo") {
		t.Fatal("expected /acp/serve/myrepo/hold disconnect to unregister service")
	}

	// 5. Verify ad-hoc Serve inherits baseCfg.RequirePairCode = true even when request omits it.
	rtPair, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{
		HomeDir: t.TempDir(),
		DataDir: t.TempDir(),
		NodeConfig: &node.NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "mesh"},
			ACP: api.ACPConfig{
				RequirePairCode:  true,
				AutoDetectAgents: &autoDetect,
				Agents:           []api.ACPAgentConfig{cliFakeAgentConfig(t)},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime(pair): %v", err)
	}
	t.Cleanup(func() { _ = rtPair.Close(context.Background()) })
	ctrlPair, err := newACPController(rtPair)
	if err != nil {
		t.Fatalf("newACPController(pair): %v", err)
	}
	t.Cleanup(func() { _ = ctrlPair.Close() })
	if _, err := ctrlPair.Serve(t.Context(), &api.ACPServeRequest{
		ServiceName:     "paired-repo",
		Dir:             repoDir,
		RequirePairCode: false,
	}); err != nil {
		t.Fatalf("ctrlPair.Serve: %v", err)
	}
	pairResp, err := ctrlPair.Pair(t.Context(), &api.ACPPairRequest{
		ServiceName:     "paired-repo",
		RequirePairCode: true,
	})
	if err != nil || pairResp.GetPairCode() == "" {
		t.Fatalf("ad-hoc Serve did not inherit baseCfg.RequirePairCode=true: resp=%+v err=%v", pairResp, err)
	}
}

func TestACPStdioAttachBridge_StandardHTTPAndSSEFlow(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{cliFakeAgentConfig(t)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := acp.WithCallerIdentity(r.Context(), acp.CallerIdentity{PeerID: "12D3KooWLaptop", Email: "alice@example.com"})
		sup.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	defer srv.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer

	bridge := &acpStdioAttachBridge{
		client:         srv.Client(),
		remoteEndpoint: srv.URL + "/acp",
		agentID:        "claude",
		defaultCWD:     dir,
		in:             inR,
		out:            outW,
		errOut:         &errBuf,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()

	outLines := make(chan map[string]any, 64)
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				outLines <- m
			}
		}
		close(outLines)
	}()

	send := func(v any) {
		b, _ := json.Marshal(v)
		if _, err := inW.Write(append(b, '\n')); err != nil {
			t.Fatalf("stdin write: %v", err)
		}
	}
	readUntil := func(pred func(map[string]any) bool) map[string]any {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case msg, ok := <-outLines:
				if !ok {
					t.Fatalf("bridge stdout closed unexpectedly (stderr=%s)", errBuf.String())
				}
				if pred(msg) {
					return msg
				}
			case <-deadline:
				t.Fatalf("timed out waiting for expected ACP message (stderr=%s)", errBuf.String())
			}
		}
	}

	// 1. initialize
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": 1}})
	initMsg := readUntil(func(m map[string]any) bool { return m["id"] == float64(1) })
	if initMsg["error"] != nil {
		t.Fatalf("initialize error: %#v", initMsg)
	}

	// 2. session/new (auto-injects --agent and --cwd and starts SSE)
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": map[string]any{}})
	newMsg := readUntil(func(m map[string]any) bool { return m["id"] == float64(2) })
	newRes, _ := newMsg["result"].(map[string]any)
	sid, _ := newRes["sessionId"].(string)
	if sid == "" {
		t.Fatalf("session/new missing sessionId: %#v", newMsg)
	}

	// 3. session/prompt -> receive session/request_permission over SSE -> approve -> prompt completes!
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
		"params": map[string]any{"sessionId": sid, "prompt": []map[string]any{{"type": "text", "text": "hello"}}},
	})
	permMsg := readUntil(func(m map[string]any) bool { return m["method"] == "session/request_permission" })
	permID, _ := permMsg["id"].(string)
	if !strings.HasPrefix(permID, acp.PermissionRPCIDPrefix) {
		t.Fatalf("unexpected permission rpc id: %q", permID)
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": permID,
		"result": map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": "allow_once"}},
	})
	promptMsg := readUntil(func(m map[string]any) bool { return m["id"] == float64(3) })
	pRes, _ := promptMsg["result"].(map[string]any)
	if pRes["stopReason"] != "end_turn" {
		t.Fatalf("prompt result = %#v, want stopReason=end_turn", promptMsg)
	}

	_ = inW.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("bridge.Run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge did not exit on stdin EOF")
	}
	_ = outW.Close()
}

func TestACPCLIHelpers_ParseTargetPairCodeAndDiscover(t *testing.T) {
	p, s, err := parseACPAttachTarget("acp://devbox", "")
	if err != nil || p != "" || s != "devbox" {
		t.Fatalf("parseACPAttachTarget(acp://devbox) = (%q, %q, %v)", p, s, err)
	}
	if _, _, err := parseACPAttachTarget("", ""); err == nil {
		t.Fatal("expected error for empty target")
	}

	// Pair code from file vs env.
	tokFile := filepath.Join(t.TempDir(), "pair.code")
	if err := os.WriteFile(tokFile, []byte("ABCD1234\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := resolvePairCode(tokFile)
	if err != nil || got != "ABCD1234" {
		t.Fatalf("resolvePairCode(file) = (%q, %v)", got, err)
	}
	t.Setenv("AGENTMESH_ACP_PAIR_CODE", "ENV5678")
	gotEnv, err := resolvePairCode("")
	if err != nil || gotEnv != "ENV5678" {
		t.Fatalf("resolvePairCode(env) = (%q, %v)", gotEnv, err)
	}

	// Discover ACP peer over mock local sidecar.
	discSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mesh/service/discover" || r.URL.Query().Get("type") != "acp" || r.URL.Query().Get("name") != "devbox" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `[{"peer_id":"12D3KooWFound"}]`)
	}))
	defer discSrv.Close()
	foundPeer, err := discoverACPPeer(t.Context(), discSrv.Client(), discSrv.URL, "", "devbox")
	if err != nil || foundPeer != "12D3KooWFound" {
		t.Fatalf("discoverACPPeer = (%q, %v)", foundPeer, err)
	}

	// Pair rendering without QR includes deep link, service URI, and IDE attach command.
	var pairOut bytes.Buffer
	if err := renderACPPairOutput(&pairOut, &api.ACPPairResponse{
		ServiceName: "devbox",
		PeerId:      "12D3KooWFound",
		SessionId:   "acp_99",
		DeepLinkUrl: "https://hub.sam-mesh.dev/node/#acp=12D3KooWFound/devbox",
	}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pairOut.String(), "agentmesh-node acp attach 12D3KooWFound/devbox --session acp_99") {
		t.Fatalf("unexpected renderACPPairOutput: %q", pairOut.String())
	}
}

func TestACPStdioAttachBridge_CWDOverrideAndSingleRootRemap(t *testing.T) {
	tests := []struct {
		name           string
		flagCWD        string
		flagAgent      string
		remoteRoots    []string
		ideCWD         string
		wantCWD        string
		wantAgent      string
		wantRemapInErr bool
	}{
		{
			name:        "explicit --cwd and --agent override IDE local params",
			flagCWD:     "/remote/src/target",
			flagAgent:   "claude",
			remoteRoots: []string{"/remote/src"},
			ideCWD:      "/Users/laptop/other",
			wantCWD:     "/remote/src/target",
			wantAgent:   "claude",
		},
		{
			name:           "single remote root remaps mismatched IDE laptop path",
			remoteRoots:    []string{"/remote/repo"},
			ideCWD:         "/Users/laptop/local-folder",
			wantCWD:        "/remote/repo",
			wantRemapInErr: true,
		},
		{
			name:        "single remote root preserves matching subdirectory",
			remoteRoots: []string{"/remote/repo"},
			ideCWD:      "/remote/repo/pkg/sub",
			wantCWD:     "/remote/repo/pkg/sub",
		},
		{
			name:        "multi-root remote preserves IDE cwd when --cwd is omitted",
			remoteRoots: []string{"/remote/a", "/remote/b"},
			ideCWD:      "/remote/b",
			wantCWD:     "/remote/b",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu           sync.Mutex
				gotCWD       string
				gotAgentMeta string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					return
				}
				var req struct {
					ID     any            `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch req.Method {
				case "initialize":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": map[string]any{
							"protocolVersion": 1,
							"_meta": map[string]any{
								"agentmesh": map[string]any{
									"allowedRoots": tc.remoteRoots,
								},
							},
						},
					})
				case "session/new":
					mu.Lock()
					gotCWD, _ = req.Params["cwd"].(string)
					if meta, ok := req.Params["_meta"].(map[string]any); ok {
						gotAgentMeta, _ = meta["agentId"].(string)
					}
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result":  map[string]any{"sessionId": "acp_test_1"},
					})
				}
			}))
			defer srv.Close()

			input := strings.Join([]string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}`,
				fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":%q,"_meta":{"agentId":"ide-default"}}}`, tc.ideCWD),
			}, "\n") + "\n"
			var outBuf, errBuf bytes.Buffer
			bridge := &acpStdioAttachBridge{
				client:         srv.Client(),
				remoteEndpoint: srv.URL + "/acp",
				defaultCWD:     tc.flagCWD,
				agentID:        tc.flagAgent,
				in:             strings.NewReader(input),
				out:            &outBuf,
				errOut:         &errBuf,
			}
			if err := bridge.Run(t.Context()); err != nil {
				t.Fatalf("bridge.Run: %v", err)
			}

			mu.Lock()
			cwd := gotCWD
			agentMeta := gotAgentMeta
			mu.Unlock()

			if cwd != tc.wantCWD {
				t.Fatalf("forwarded cwd = %q, want %q", cwd, tc.wantCWD)
			}
			wantAgent := tc.wantAgent
			if wantAgent == "" {
				wantAgent = "ide-default"
			}
			if agentMeta != wantAgent {
				t.Fatalf("forwarded _meta.agentId = %q, want %q", agentMeta, wantAgent)
			}
			if tc.wantRemapInErr && !strings.Contains(errBuf.String(), "remapping IDE cwd") {
				t.Fatalf("expected remap log on stderr, got %q", errBuf.String())
			}
		})
	}
}

func TestACPAttachBridge_SSEReconnectsWithAfterSeq(t *testing.T) {
	var sseCalls atomic.Int32
	var secondAfterSeq atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		call := sseCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if call == 1 {
			_, _ = fmt.Fprint(w, "id: 7\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"n\":1}}\n\n")
			return
		}
		secondAfterSeq.Store(r.URL.Query().Get("afterSeq"))
		_, _ = fmt.Fprint(w, "id: 8\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"n\":2}}\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	outR, outW := io.Pipe()
	defer func() { _ = outR.Close(); _ = outW.Close() }()
	var errBuf bytes.Buffer
	bridge := &acpStdioAttachBridge{
		client:         srv.Client(),
		remoteEndpoint: srv.URL + "/acp",
		out:            outW,
		errOut:         &errBuf,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge.startSSE(ctx, "acp_reconn_1", 0)

	got := make([]string, 0, 2)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			got = append(got, sc.Text())
			if len(got) >= 2 {
				cancel()
				return
			}
		}
	}()

	select {
	case <-scanDone:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for reconnected SSE event (got=%v, stderr=%s)", got, errBuf.String())
	}
	bridge.wg.Wait()

	if seq, _ := secondAfterSeq.Load().(string); seq != "7" {
		t.Fatalf("second SSE GET afterSeq = %q, want \"7\"", seq)
	}
	if len(got) != 2 || !strings.Contains(got[1], `"n":2`) {
		t.Fatalf("unexpected stdout events: %v", got)
	}
}

func TestACPAttachBridge_DropsOversizedLines(t *testing.T) {
	var postCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postCount.Add(1)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":1}}`))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		oversizedSSE := "data: " + strings.Repeat("b", maxAttachBodyBytes+16) + "\n\n"
		_, _ = io.WriteString(w, oversizedSSE)
		_, _ = io.WriteString(w, "id: 1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"ok\":true}}\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	oversizedStdin := strings.Repeat("a", maxAttachBodyBytes+16) + "\n"
	validStdin := `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":1}}` + "\n"

	var outBuf, errBuf bytes.Buffer
	bridge := &acpStdioAttachBridge{
		client:         srv.Client(),
		remoteEndpoint: srv.URL + "/acp",
		in:             strings.NewReader(oversizedStdin + validStdin),
		out:            &outBuf,
		errOut:         &errBuf,
	}
	if err := bridge.Run(context.Background()); err != nil {
		t.Fatalf("bridge.Run: %v", err)
	}
	if postCount.Load() != 1 {
		t.Fatalf("postCount = %d, want 1 (oversized stdin line must be dropped)", postCount.Load())
	}
	if !strings.Contains(outBuf.String(), `"id":2`) {
		t.Fatalf("expected valid initialize response in stdout, got %q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "dropped oversized stdin line") {
		t.Fatalf("expected oversized stdin warning in stderr, got %q", errBuf.String())
	}

	// Also verify SSE oversized line is dropped without halting subsequent valid SSE events.
	outR, outW := io.Pipe()
	defer func() { _ = outR.Close(); _ = outW.Close() }()
	var sseErr bytes.Buffer
	sseBridge := &acpStdioAttachBridge{
		client:         srv.Client(),
		remoteEndpoint: srv.URL + "/acp",
		out:            outW,
		errOut:         &sseErr,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sseBridge.startSSE(ctx, "acp_big_sse", 0)
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(outR)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
	}()
	select {
	case line := <-lineCh:
		cancel()
		if !strings.Contains(line, `"ok":true`) {
			t.Fatalf("unexpected SSE output: %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for valid SSE line after oversized frame (stderr=%s)", sseErr.String())
	}
	sseBridge.wg.Wait()
	if !strings.Contains(sseErr.String(), "dropped oversized SSE line") {
		t.Fatalf("expected oversized SSE warning in stderr, got %q", sseErr.String())
	}
}

func TestNewLocalSidecarHTTPClient_RejectsRedirectsAndNonLoopbackHTTP(t *testing.T) {
	if _, _, err := newLocalSidecarHTTPClient(nil, "", "http://remote.example.com:8080"); err == nil {
		t.Fatal("expected non-loopback http:// --api-addr to be rejected")
	}

	var redirectSinkHit atomic.Int32
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectSinkHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sinkSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sinkSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()

	client, baseURL, err := newLocalSidecarHTTPClient(nil, "", redirSrv.URL)
	if err != nil {
		t.Fatalf("newLocalSidecarHTTPClient: %v", err)
	}
	bridge := &acpStdioAttachBridge{
		client:         client,
		remoteEndpoint: baseURL + "/acp",
		apiToken:       "secret-api-tok",
		pairCode:       "pair-123",
	}
	status, _, err := bridge.postRPC(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatalf("postRPC: %v", err)
	}
	if status != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307 (redirect must not be followed)", status)
	}
	if redirectSinkHit.Load() != 0 {
		t.Fatalf("redirectSinkHit = %d, want 0", redirectSinkHit.Load())
	}
}

func TestACPController_UnregisterDeletesPairedPeers(t *testing.T) {
	dataDir := t.TempDir()
	st, err := acp.OpenStore(dataDir, 100)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	exp := time.Now().UTC().Add(time.Hour)
	if err := st.RecordPairedPeer("ephemeral-svc", "peer-1", "email:alice@example.com", "", exp); err != nil {
		t.Fatalf("RecordPairedPeer: %v", err)
	}

	ctrl := &acpController{
		store: st,
		services: map[string]*managedACPService{
			"ephemeral-svc": {svc: node.NewInProcessACPService("ephemeral-svc", "", http.NewServeMux(), nil)},
		},
		order: []string{"ephemeral-svc"},
	}
	if err := ctrl.Unregister(context.Background(), "ephemeral-svc"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if st.IsPeerPaired("ephemeral-svc", "peer-1", "email:alice@example.com", "") {
		t.Fatal("paired grant survived acpController.Unregister")
	}
}
