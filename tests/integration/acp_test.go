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

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/standalone"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestIntegrationFakeACPAgentHelper acts as a deterministic coding agent binary
// spawned by devbox's ACP supervisor in integration tests.
func TestIntegrationFakeACPAgentHelper(t *testing.T) {
	if os.Getenv("GO_WANT_INTEGRATION_ACP_AGENT") != "1" {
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
	var (
		mu      sync.Mutex
		waiters = map[string]chan map[string]any{}
		permSeq int
	)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var env map[string]any
			if json.Unmarshal(line, &env) == nil {
				method, _ := env["method"].(string)
				id, hasID := env["id"]
				if method == "" && hasID {
					mu.Lock()
					ch := waiters[fmt.Sprintf("%v", id)]
					delete(waiters, fmt.Sprintf("%v", id))
					mu.Unlock()
					if ch != nil {
						ch <- env
					}
					continue
				}
				params, _ := env["params"].(map[string]any)
				switch method {
				case "initialize":
					write(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"protocolVersion": 1,
							"agentCapabilities": map[string]any{
								"mcpCapabilities": map[string]any{"http": true},
							},
						},
					})
				case "session/new":
					write(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"sessionId":      "int-agent-1",
							"echoGatewayUrl": os.Getenv("AGENTMESH_GATEWAY_URL"),
							"echoMcpServers": params["mcpServers"],
						},
					})
				case "session/prompt":
					rawParams, _ := json.Marshal(params)
					promptStr := string(rawParams)
					go func(reqID any, ps string) {
						if strings.Contains(ps, "call_llm") {
							baseURL := strings.TrimRight(os.Getenv("ANTHROPIC_BASE_URL"), "/")
							tok := os.Getenv("ANTHROPIC_AUTH_TOKEN")
							reqBody := `{"model":"claude-sonnet-4","max_tokens":16,"messages":[{"role":"user","content":"ping"}]}`
							req, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/messages", strings.NewReader(reqBody))
							req.Header.Set("Content-Type", "application/json")
							req.Header.Set("Authorization", "Bearer "+tok)
							req.Header.Set("anthropic-version", "2023-06-01")
							resp, rErr := (&http.Client{Timeout: 5 * time.Second}).Do(req)
							var text string
							if rErr != nil {
								text = "llm_error:" + rErr.Error()
							} else {
								body, _ := io.ReadAll(resp.Body)
								_ = resp.Body.Close()
								text = fmt.Sprintf("llm_status:%d:%s", resp.StatusCode, strings.TrimSpace(string(body)))
							}
							write(map[string]any{
								"jsonrpc": "2.0",
								"method":  "session/update",
								"params": map[string]any{
									"sessionId": "int-agent-1",
									"update": map[string]any{
										"sessionUpdate": "agent_message_chunk",
										"content":       map[string]any{"type": "text", "text": text},
									},
								},
							})
							write(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"stopReason": "end_turn"}})
							return
						}

						if strings.Contains(ps, "probe_operator_sock") {
							sockPath := os.Getenv("TEST_OPERATOR_SOCK")
							c := &http.Client{
								Timeout: 3 * time.Second,
								Transport: &http.Transport{
									DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
										return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, "unix", sockPath)
									},
								},
							}
							resp, rErr := c.Get("http://localhost/acp/status")
							text := ""
							if rErr != nil {
								text = "operator_sock_err:" + rErr.Error()
							} else {
								_, _ = io.Copy(io.Discard, resp.Body)
								_ = resp.Body.Close()
								text = fmt.Sprintf("operator_sock_status:%d", resp.StatusCode)
							}
							write(map[string]any{
								"jsonrpc": "2.0",
								"method":  "session/update",
								"params": map[string]any{
									"sessionId": "int-agent-1",
									"update": map[string]any{
										"sessionUpdate": "agent_message_chunk",
										"content":       map[string]any{"type": "text", "text": text},
									},
								},
							})
							write(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"stopReason": "end_turn"}})
							return
						}

						write(map[string]any{
							"jsonrpc": "2.0",
							"method":  "session/update",
							"params": map[string]any{
								"sessionId": "int-agent-1",
								"update": map[string]any{
									"sessionUpdate": "agent_message_chunk",
									"content":       map[string]any{"type": "text", "text": "analyzing repository"},
								},
							},
						})
						if strings.Contains(ps, "need_perm_after_detach") {
							// Wait briefly so the caller can close its stream after reading
							// "analyzing repository" and before permission hold + push fires.
							time.Sleep(150 * time.Millisecond)
						}
						permCh := make(chan map[string]any, 1)
						mu.Lock()
						permSeq++
						permID := fmt.Sprintf("perm-req-%d", permSeq)
						waiters[permID] = permCh
						mu.Unlock()
						write(map[string]any{
							"jsonrpc": "2.0",
							"id":      permID,
							"method":  "session/request_permission",
							"params": map[string]any{
								"sessionId": "int-agent-1",
								"title":     "Run build on PRIVATE_CODEBASE",
								"options": []map[string]any{
									{"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
								},
							},
						})
						<-permCh
						write(map[string]any{
							"jsonrpc": "2.0",
							"method":  "session/update",
							"params": map[string]any{
								"sessionId": "int-agent-1",
								"update": map[string]any{
									"sessionUpdate": "agent_message_chunk",
									"content":       map[string]any{"type": "text", "text": "build green"},
								},
							},
						})
						write(map[string]any{
							"jsonrpc": "2.0",
							"id":      reqID,
							"result":  map[string]any{"stopReason": "end_turn"},
						})
					}(id, promptStr)
				}
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func setACPStreamDeadline(s network.Stream, ctx context.Context) {
	if dl, ok := ctx.Deadline(); ok {
		_ = s.SetDeadline(dl)
	} else {
		_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	}
}

func writeACPClientFrame(t *testing.T, w msgio.WriteCloser, f *api.ACPStreamClientFrame) {
	t.Helper()
	b, err := proto.Marshal(f)
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	if err := w.WriteMsg(b); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

func readACPServerFrame(t *testing.T, r msgio.ReadCloser) *api.ACPStreamServerFrame {
	t.Helper()
	raw, err := r.ReadMsg()
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	defer r.ReleaseMsg(raw)
	var f api.ACPStreamServerFrame
	if err := proto.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	return &f
}

func startStandaloneForACP(t *testing.T, ctx context.Context) (*standalone.Server, string) {
	t.Helper()
	meshSrv, err := standalone.New(standalone.Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("standalone.New: %v", err)
	}
	if err := meshSrv.Start(ctx); err != nil {
		t.Fatalf("standalone.Start: %v", err)
	}
	t.Cleanup(func() { _ = meshSrv.Close() })

	_, portStr, _ := net.SplitHostPort(meshSrv.Addr())
	port, _ := strconv.Atoi(portStr)
	waitForActiveRouters(t, port, 1, 10*time.Second)
	return meshSrv, "http://" + meshSrv.Addr()
}

func enrollStandaloneMember(t *testing.T, ctx context.Context, cpURL, joinToken string, nodeCfg *node.NodeConfigComplete) (*node.AgentMeshNode, *node.Store) {
	t.Helper()
	storeDir := t.TempDir()
	st, err := node.NewStore(storeDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// Enroll then restart with the persisted control-plane key + router addrs.
	enrollNode, err := node.NewAgentMeshNode(node.Options{
		PrivKey:       priv,
		Store:         st,
		ListenAddrs:   []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback: true,
		RequiredRole:  api.RoleNode,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode(enroll): %v", err)
	}
	if err := enrollNode.Start(ctx); err != nil {
		t.Fatalf("Start(enroll): %v", err)
	}
	if err := enrollNode.EnrollBootstrap(ctx, cpURL, joinToken); err != nil {
		t.Fatalf("EnrollBootstrap: %v", err)
	}
	if err := st.SaveControlPlaneURL(cpURL); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}
	_ = enrollNode.Teardown()

	cpPub, rawAddrs, err := st.LoadMeshConfig()
	if err != nil {
		t.Fatalf("LoadMeshConfig: %v", err)
	}
	var routerAddrs []multiaddr.Multiaddr
	for _, s := range rawAddrs {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			t.Fatalf("parse router multiaddr %q: %v", s, err)
		}
		routerAddrs = append(routerAddrs, ma)
	}
	n, err := node.NewAgentMeshNode(node.Options{
		PrivKey:            priv,
		ControlPlanePubKey: cpPub,
		RouterAddrs:        routerAddrs,
		Store:              st,
		ListenAddrs:        []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:      true,
		RequiredRole:       api.RoleNode,
		NodeConfig:         nodeCfg,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode(live): %v", err)
	}
	if err := n.SyncControlPlane(ctx); err != nil {
		t.Fatalf("SyncControlPlane: %v", err)
	}
	if err := n.Start(ctx); err != nil {
		t.Fatalf("Start(live): %v", err)
	}
	t.Cleanup(func() { _ = n.Teardown() })
	return n, st
}

func waitForACPDiscovery(t *testing.T, ctx context.Context, caller *node.AgentMeshNode, serviceName, wantPeerID string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		provs, err := caller.DiscoverRemoteServices(ctx, api.ServiceType_SERVICE_TYPE_ACP, serviceName)
		if err == nil {
			for _, p := range provs {
				if p.GetPeerId() == wantPeerID {
					return
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("caller failed to discover acp://%s on peer %s", serviceName, wantPeerID)
}

func startGatewaySidecarForTest(t *testing.T, ctx context.Context, dataDir string, store *node.Store, cfg *node.NodeConfigComplete, n *node.AgentMeshNode, token string) (*node.GatewayRuntime, string) {
	t.Helper()
	rt, err := node.NewGatewayRuntime(ctx, node.GatewayRuntimeOptions{
		DataDir:     dataDir,
		Store:       store,
		NodeConfig:  cfg,
		InitialNode: n,
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	opSock := filepath.Join(dataDir, "operator.sock")
	agentSrv, opSrv, err := node.StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, token, "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	t.Cleanup(func() {
		_ = agentSrv.Close()
		if opSrv != nil {
			_ = opSrv.Close()
		}
	})
	return rt, opSock
}

// TestACPMeshEndToEndCUJ verifies the complete 2-node encrypted libp2p ACP
// remote supervision journey:
//  1. Devbox node hosts acp://devbox backed by GatewayRuntime + local HTTP gateway.
//  2. Caller discovers acp://devbox, dials /mesh/acp/1.0.0, spawns a coding-agent
//     session, and verifies gateway env + HTTP MCP server injection.
//  3. Caller sends session/prompt, receives first chunk, and drops s1 BEFORE the
//     agent reaches permission hold (true zero-client decoupled execution).
//  4. Agent continues uninterrupted, holds session/request_permission, and triggers
//     a strictly content-free wake-up push.
//  5. Caller reconnects on s2, replays buffered updates via after_seq, approves
//     the permission, receives end_turn, and verifies HTTP+SSE fallback.
//  6. External router HTTP ingress refuses acp://devbox (404).
func TestACPMeshEndToEndCUJ(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	var (
		ntfyMu   sync.Mutex
		ntfyBody string
		ntfyCh   = make(chan struct{}, 2)
	)
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ntfyMu.Lock()
		ntfyBody = string(b)
		ntfyMu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case ntfyCh <- struct{}{}:
		default:
		}
	}))
	defer ntfySrv.Close()

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")

	repoDir := filepath.Join(t.TempDir(), "myproject")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{Mode: "mesh"},
		ACP: api.ACPConfig{
			Enabled:           true,
			ServiceName:       "devbox",
			AllowedRoots:      []string{repoDir},
			AllowedPrincipals: []string{"node:" + callerNode.Host.ID().String()},
			AutoDetectAgents:  &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Fake Claude ACP",
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			}},
			Notifications: api.ACPNotificationsConfig{
				NtfyURL:     ntfySrv.URL,
				MinInterval: "1s",
			},
		},
	}

	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), devboxStore, devboxCfg, devboxNode, "devbox-tok")

	// 1. Caller discovers acp://devbox over the mesh directory.
	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	// 2. Caller opens /mesh/acp/1.0.0 stream, creates session, verifies gateway+MCP injection.
	s1, err := callerNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream #1: %v", err)
	}
	setACPStreamDeadline(s1, ctx)
	w1 := msgio.NewVarintWriter(s1)
	r1 := msgio.NewVarintReaderSize(s1, acp.MaxStreamFrameBytes)

	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "c1",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: repoDir},
		},
	})
	created := readACPServerFrame(t, r1)
	sessID := created.GetSessionCreated().GetSession().GetSessionId()
	if sessID == "" {
		t.Fatalf("expected created session_id, got %+v", created)
	}
	var newRes map[string]any
	if err := json.Unmarshal([]byte(created.GetSessionCreated().GetSessionNewResultJson()), &newRes); err != nil {
		t.Fatalf("parse session_new_result_json: %v", err)
	}
	if gotGW := newRes["echoGatewayUrl"]; gotGW != devboxRT.GatewayBaseURL() {
		t.Fatalf("child gateway url = %v, want %q", gotGW, devboxRT.GatewayBaseURL())
	}
	if servers, _ := newRes["echoMcpServers"].([]any); len(servers) != 1 {
		t.Fatalf("expected 1 injected HTTP MCP server, got %#v", newRes["echoMcpServers"])
	}

	// 3. Attach s1, send prompt, wait for first update, then drop s1 BEFORE permission/ntfy fires.
	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "att1",
		Payload: &api.ACPStreamClientFrame_Attach{
			Attach: &api.ACPAttachRequest{SessionId: sessID, AfterSeq: 0},
		},
	})
	for readACPServerFrame(t, r1).GetAttached() == nil {
	}
	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "p1",
		Payload: &api.ACPStreamClientFrame_Rpc{
			Rpc: &api.ACPRPCRequest{
				RequestId:      "p1",
				SessionId:      sessID,
				JsonrpcPayload: []byte(`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"need_perm_after_detach"}]}}`),
			},
		},
	})
	for {
		f := readACPServerFrame(t, r1)
		if ev := f.GetEvent(); ev != nil && strings.Contains(string(ev.GetJsonrpcPayload()), "analyzing repository") {
			break
		}
	}
	// Disconnect s1 completely BEFORE permission hold & wake-up push fire.
	_ = s1.Close()

	select {
	case <-ntfyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ntfy wake-up notification after client detached")
	}
	ntfyMu.Lock()
	bodyCopy := ntfyBody
	ntfyMu.Unlock()
	for _, secret := range []string{"PRIVATE_CODEBASE", "devbox", "myproject"} {
		if strings.Contains(bodyCopy, secret) {
			t.Fatalf("wake-up push leaked %q: %q", secret, bodyCopy)
		}
	}

	// 4. Reconnect on s2, replay from after_seq=0, approve permission.
	s2, err := callerNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream #2: %v", err)
	}
	defer func() { _ = s2.Close() }()
	setACPStreamDeadline(s2, ctx)
	w2 := msgio.NewVarintWriter(s2)
	r2 := msgio.NewVarintReaderSize(s2, acp.MaxStreamFrameBytes)

	writeACPClientFrame(t, w2, &api.ACPStreamClientFrame{
		RequestId: "a1",
		Payload: &api.ACPStreamClientFrame_Attach{
			Attach: &api.ACPAttachRequest{SessionId: sessID, AfterSeq: 0},
		},
	})

	var permID string
	var sawAttached bool
	for !sawAttached {
		f := readACPServerFrame(t, r2)
		if ev := f.GetEvent(); ev != nil && ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED {
			permID = ev.GetPermission().GetPermissionId()
		}
		if ack := f.GetAttached(); ack != nil {
			sawAttached = true
			if permID == "" && len(ack.GetSession().GetPendingPermissions()) > 0 {
				permID = ack.GetSession().GetPendingPermissions()[0].GetPermissionId()
			}
		}
	}
	if permID == "" {
		t.Fatal("reconnecting client did not receive held permission")
	}

	writeACPClientFrame(t, w2, &api.ACPStreamClientFrame{
		RequestId: "res1",
		Payload: &api.ACPStreamClientFrame_ResolvePermission{
			ResolvePermission: &api.ACPResolvePermissionRequest{
				SessionId:    sessID,
				PermissionId: permID,
				OptionId:     "allow_once",
			},
		},
	})

	var sawEndTurn bool
	for !sawEndTurn {
		f := readACPServerFrame(t, r2)
		if ev := f.GetEvent(); ev != nil && ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_PROMPT_RESULT {
			if strings.Contains(string(ev.GetJsonrpcPayload()), `"end_turn"`) {
				sawEndTurn = true
			}
		}
	}

	// 5. Verify HTTP+SSE fallback works over /libp2p-http through caller's egress proxy.
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp/v1/info", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String()),
		nil)
	httpReq.Header.Set(api.HeaderMeshAuthentication, "Bearer caller-tok")
	httpResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP fallback GET /acp/v1/info: %v", err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP fallback status=%d body=%s", httpResp.StatusCode, string(body))
	}
	var info api.ACPServiceInfoResponse
	if err := protojson.Unmarshal(body, &info); err != nil {
		t.Fatalf("unmarshal HTTP fallback info: %v", err)
	}
	if len(info.GetSessions()) != 1 || info.GetSessions()[0].GetSessionId() != sessID {
		t.Fatalf("HTTP fallback missing session %q: %+v", sessID, info.GetSessions())
	}

	// 6. External router HTTP ingress MUST refuse acp://devbox (mesh-internal only).
	ingressURL := fmt.Sprintf("%s/ingress/%s/acp/devbox/acp/v1/info", cpURL, devboxNode.Host.ID().String())
	ingResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(ingressURL)
	if err != nil {
		t.Fatalf("external ingress probe: %v", err)
	}
	_, _ = io.Copy(io.Discard, ingResp.Body)
	_ = ingResp.Body.Close()
	if ingResp.StatusCode != http.StatusNotFound && ingResp.StatusCode != http.StatusForbidden {
		t.Fatalf("external router ingress exposed acp://devbox with status %d, want 404/403", ingResp.StatusCode)
	}
}

// TestACPSecurity_OwnerBindingTarBlockAndOperatorGuard verifies fail-closed
// owner/principal authorization, Biscuit tar_block attenuation enforcement on
// both /mesh/acp/1.0.0 and /libp2p-http, and real child-process operator.sock
// SO_PEERCRED PID-guard rejection.
func TestACPSecurity_OwnerBindingTarBlockAndOperatorGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")

	unauthNode, unauthStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	unauthRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), unauthStore, nil, unauthNode, "unauth-tok")

	repoDir := filepath.Join(t.TempDir(), "secproj")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	devboxDataDir := t.TempDir()
	devboxOpSock := filepath.Join(devboxDataDir, "operator.sock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{Mode: "mesh"},
		ACP: api.ACPConfig{
			Enabled:           true,
			ServiceName:       "devbox",
			AllowedRoots:      []string{repoDir},
			AllowedPrincipals: []string{"node:" + callerNode.Host.ID().String()},
			AutoDetectAgents:  &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env: map[string]string{
					"GO_WANT_INTEGRATION_ACP_AGENT": "1",
					"TEST_OPERATOR_SOCK":            devboxOpSock,
				},
			}},
		},
	}
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	_, _ = startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())
	waitForACPDiscovery(t, ctx, unauthNode, "devbox", devboxNode.Host.ID().String())

	// 1. Unauthorized mesh peer (not in AllowedPrincipals) is refused on /mesh/acp/1.0.0 AND /libp2p-http.
	sUnauth, err := unauthNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream(unauth): %v", err)
	}
	setACPStreamDeadline(sUnauth, ctx)
	writeACPClientFrame(t, msgio.NewVarintWriter(sUnauth), &api.ACPStreamClientFrame{
		RequestId: "u1",
		Payload:   &api.ACPStreamClientFrame_GetInfo{GetInfo: &api.ACPGetInfoRequest{}},
	})
	unauthFrame := readACPServerFrame(t, msgio.NewVarintReaderSize(sUnauth, acp.MaxStreamFrameBytes))
	if unauthFrame.GetError().GetCode() != "unauthorized" {
		t.Fatalf("unauth stream response = %+v, want error code unauthorized", unauthFrame)
	}
	_ = sUnauth.Close()

	unauthHTTPReq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp/v1/info", unauthRT.BoundHTTPAddr, devboxNode.Host.ID().String()),
		nil)
	unauthHTTPReq.Header.Set(api.HeaderMeshAuthentication, "Bearer unauth-tok")
	unauthHTTPResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(unauthHTTPReq)
	if err != nil {
		t.Fatalf("unauth HTTP fallback: %v", err)
	}
	_, _ = io.Copy(io.Discard, unauthHTTPResp.Body)
	_ = unauthHTTPResp.Body.Close()
	if unauthHTTPResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauth HTTP status = %d, want 403", unauthHTTPResp.StatusCode)
	}

	// 2. Biscuit tar_block attenuation restricting caller to mcp://other is refused on both transports.
	callerBiscuit, err := callerStore.LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	deniedTARBiscuit, err := identity.AttenuateBiscuit(callerBiscuit, &api.TaskAuthorizationRule{
		Name:       "only-other-mcp",
		ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"mcp://other"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(deny): %v", err)
	}
	if sDenied, err := callerNode.DialACPStream(node.WithCallerBiscuit(ctx, deniedTARBiscuit), devboxNode.Host.ID(), "acp://devbox", nil); err == nil {
		_ = sDenied.Close()
		t.Fatal("expected tar_block-denied Biscuit to be rejected on /mesh/acp/1.0.0")
	} else if !errors.Is(err, node.ErrAuthRejected) {
		t.Fatalf("tar_block-denied stream error = %v, want ErrAuthRejected", err)
	}

	deniedHTTPReq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp/v1/info", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String()),
		nil)
	deniedHTTPReq.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(deniedTARBiscuit))
	deniedHTTPResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(deniedHTTPReq)
	if err != nil {
		t.Fatalf("tar_block-denied HTTP: %v", err)
	}
	_, _ = io.Copy(io.Discard, deniedHTTPResp.Body)
	_ = deniedHTTPResp.Body.Close()
	if deniedHTTPResp.StatusCode != http.StatusForbidden {
		t.Fatalf("tar_block-denied HTTP status = %d, want 403", deniedHTTPResp.StatusCode)
	}

	// Positive tar_block allowing acp://devbox succeeds AND exercises real child operator.sock 403 guard!
	allowedTARBiscuit, err := identity.AttenuateBiscuit(callerBiscuit, &api.TaskAuthorizationRule{
		Name:       "allow-acp-devbox",
		ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"acp://devbox"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(allow): %v", err)
	}
	sOK, err := callerNode.DialACPStream(node.WithCallerBiscuit(ctx, allowedTARBiscuit), devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream(allowed tar_block): %v", err)
	}
	defer func() { _ = sOK.Close() }()
	setACPStreamDeadline(sOK, ctx)
	wOK := msgio.NewVarintWriter(sOK)
	rOK := msgio.NewVarintReaderSize(sOK, acp.MaxStreamFrameBytes)

	writeACPClientFrame(t, wOK, &api.ACPStreamClientFrame{
		RequestId: "c1",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: repoDir},
		},
	})
	sessID := readACPServerFrame(t, rOK).GetSessionCreated().GetSession().GetSessionId()
	if sessID == "" {
		t.Fatal("expected session_id with allowed tar_block")
	}
	writeACPClientFrame(t, wOK, &api.ACPStreamClientFrame{
		RequestId: "att",
		Payload:   &api.ACPStreamClientFrame_Attach{Attach: &api.ACPAttachRequest{SessionId: sessID}},
	})
	for readACPServerFrame(t, rOK).GetAttached() == nil {
	}

	// 3. Real spawned child process probes operator.sock -> MUST get 403 Forbidden via SO_PEERCRED PID guard.
	writeACPClientFrame(t, wOK, &api.ACPStreamClientFrame{
		RequestId: "probe",
		Payload: &api.ACPStreamClientFrame_Rpc{
			Rpc: &api.ACPRPCRequest{
				RequestId:      "probe",
				SessionId:      sessID,
				JsonrpcPayload: []byte(`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"probe_operator_sock"}]}}`),
			},
		},
	})
	var saw403 bool
	for {
		f := readACPServerFrame(t, rOK)
		if ev := f.GetEvent(); ev != nil {
			if strings.Contains(string(ev.GetJsonrpcPayload()), "operator_sock_status:403") {
				saw403 = true
			}
			if ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_PROMPT_RESULT {
				break
			}
		}
	}
	if !saw403 {
		t.Fatal("spawned ACP child was NOT rejected with 403 on operator.sock")
	}
}

// TestACPLiveRouteSwitchWorkspaceLockAndUsage verifies live /model provider
// switching against real local gateway upstreams, usage ledger reporting via
// ACPStreamClientFrame_GetUsage, and workspace-locked mode enforcement.
func TestACPLiveRouteSwitchWorkspaceLockAndUsage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	makeAnthropicProvider := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"id":"msg_%s","type":"message","role":"assistant","model":"claude-sonnet-4","content":[{"type":"text","text":"served-by:%s"}],"stop_reason":"end_turn","usage":{"input_tokens":100,"output_tokens":50}}`, name, name)
		}))
	}
	provA := makeAnthropicProvider("provA")
	defer provA.Close()
	provB := makeAnthropicProvider("provB")
	defer provB.Close()

	callerNode, _ := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)

	rootDir := t.TempDir()
	freeDir := filepath.Join(rootDir, "free")
	lockedDir := filepath.Join(rootDir, "locked")
	if err := os.MkdirAll(freeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockedDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{
				{
					Name:      "provA",
					Protocol:  "anthropic",
					TrustZone: "public",
					BaseURL:   provA.URL,
					Auth:      "none",
					Models:    []string{"claude-sonnet-4"},
				},
				{
					Name:      "provB",
					Protocol:  "anthropic",
					TrustZone: "public",
					BaseURL:   provB.URL,
					Auth:      "none",
					Models:    []string{"claude-sonnet-4"},
				},
			},
		},
		Workspaces: []api.WorkspaceRule{
			{Path: lockedDir, Mode: "mesh"},
		},
		ACP: api.ACPConfig{
			Enabled:           true,
			ServiceName:       "devbox",
			AllowedRoots:      []string{rootDir},
			AllowedPrincipals: []string{"node:" + callerNode.Host.ID().String()},
			AutoDetectAgents:  &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			}},
		},
	}
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	_, _ = startGatewaySidecarForTest(t, ctx, t.TempDir(), devboxStore, devboxCfg, devboxNode, "devbox-tok")

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	s, err := callerNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream: %v", err)
	}
	defer func() { _ = s.Close() }()
	setACPStreamDeadline(s, ctx)
	w := msgio.NewVarintWriter(s)
	r := msgio.NewVarintReaderSize(s, acp.MaxStreamFrameBytes)

	// 1. Create session in freeDir pinned to provA, call LLM, then switch live to provB.
	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "c-free",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{
				AgentId:        "claude",
				Cwd:            freeDir,
				PinnedProvider: "provA",
			},
		},
	})
	freeSessID := readACPServerFrame(t, r).GetSessionCreated().GetSession().GetSessionId()
	if freeSessID == "" {
		t.Fatal("failed to create free session")
	}
	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "att-free",
		Payload:   &api.ACPStreamClientFrame_Attach{Attach: &api.ACPAttachRequest{SessionId: freeSessID}},
	})
	for readACPServerFrame(t, r).GetAttached() == nil {
	}

	callLLM := func(reqID string) string {
		t.Helper()
		writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
			RequestId: reqID,
			Payload: &api.ACPStreamClientFrame_Rpc{
				Rpc: &api.ACPRPCRequest{
					RequestId:      reqID,
					SessionId:      freeSessID,
					JsonrpcPayload: []byte(`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"call_llm"}]}}`),
				},
			},
		})
		var seen string
		for {
			f := readACPServerFrame(t, r)
			if ev := f.GetEvent(); ev != nil {
				if ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_SESSION_UPDATE {
					seen += string(ev.GetJsonrpcPayload())
				}
				if ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_PROMPT_RESULT {
					return seen
				}
			}
		}
	}

	if out := callLLM("llm-1"); !strings.Contains(out, "served-by:provA") {
		t.Fatalf("first call expected provA, got: %s", out)
	}

	// Switch provider live via SetRoute.
	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "sw-1",
		Payload: &api.ACPStreamClientFrame_SetRoute{
			SetRoute: &api.ACPSetSessionRouteRequest{
				SessionId:      freeSessID,
				ActiveProvider: "provB",
			},
		},
	})
	for {
		f := readACPServerFrame(t, r)
		if f.GetRequestId() == "sw-1" {
			if f.GetSessionUpdated().GetActiveProvider() != "provB" {
				t.Fatalf("expected active_provider=provB, got %+v", f)
			}
			break
		}
	}

	if out := callLLM("llm-2"); !strings.Contains(out, "served-by:provB") {
		t.Fatalf("second call after SetRoute expected provB, got: %s", out)
	}

	// Query live gateway usage over /mesh/acp/1.0.0.
	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "usage-1",
		Payload:   &api.ACPStreamClientFrame_GetUsage{GetUsage: &api.ACPGetUsageRequest{Window: "1h"}},
	})
	for {
		f := readACPServerFrame(t, r)
		if f.GetRequestId() == "usage-1" {
			u := f.GetUsage()
			if u == nil || u.GetTotals().GetRequests() < 2 || u.GetTotals().GetInputTokens() < 200 {
				t.Fatalf("unexpected usage stats: %+v", u)
			}
			break
		}
	}

	// 2. Session in mesh-locked workspace MUST refuse loosening to public via SetRoute.
	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "c-locked",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{
				AgentId:     "claude",
				Cwd:         lockedDir,
				GatewayMode: api.GatewayMode_GATEWAY_MODE_MESH,
			},
		},
	})
	var lockedSessID string
	for {
		f := readACPServerFrame(t, r)
		if f.GetRequestId() == "c-locked" {
			lockedSessID = f.GetSessionCreated().GetSession().GetSessionId()
			break
		}
	}
	if lockedSessID == "" {
		t.Fatal("failed to create locked session")
	}

	writeACPClientFrame(t, w, &api.ACPStreamClientFrame{
		RequestId: "sw-deny",
		Payload: &api.ACPStreamClientFrame_SetRoute{
			SetRoute: &api.ACPSetSessionRouteRequest{
				SessionId: lockedSessID,
				Mode:      api.GatewayMode_GATEWAY_MODE_PUBLIC,
			},
		},
	})
	for {
		f := readACPServerFrame(t, r)
		if f.GetRequestId() == "sw-deny" {
			if f.GetError() == nil {
				t.Fatalf("expected error loosening mesh-locked workspace to public, got %+v", f)
			}
			break
		}
	}
}

// TestACPMultiClientConcurrencyAndRestartPersistence verifies simultaneous
// multi-client attachment (stream + HTTP+SSE) with single-winner permission
// resolution, followed by clean supervisor restart and full SQLite history replay.
func TestACPMultiClientConcurrencyAndRestartPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")

	repoDir := filepath.Join(t.TempDir(), "persistproj")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	devboxDataDir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{Mode: "mesh"},
		ACP: api.ACPConfig{
			Enabled:           true,
			ServiceName:       "devbox",
			AllowedRoots:      []string{repoDir},
			AllowedPrincipals: []string{"node:" + callerNode.Host.ID().String()},
			AutoDetectAgents:  &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			}},
		},
	}
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)

	// Boot runtime #1 (explicit lifecycle so we can restart against the same SQLite acp.db).
	rt1, err := node.NewGatewayRuntime(ctx, node.GatewayRuntimeOptions{
		DataDir:     devboxDataDir,
		Store:       devboxStore,
		NodeConfig:  devboxCfg,
		InitialNode: devboxNode,
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime #1: %v", err)
	}
	agentSrv1, opSrv1, err := node.StartGatewaySidecarServer(rt1, "127.0.0.1:0", "", filepath.Join(devboxDataDir, "operator.sock"), "devbox-tok", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer #1: %v", err)
	}

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	// Client 1 on /mesh/acp/1.0.0 stream.
	s1, err := callerNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream: %v", err)
	}
	setACPStreamDeadline(s1, ctx)
	w1 := msgio.NewVarintWriter(s1)
	r1 := msgio.NewVarintReaderSize(s1, acp.MaxStreamFrameBytes)

	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "c1",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: repoDir},
		},
	})
	sessID := readACPServerFrame(t, r1).GetSessionCreated().GetSession().GetSessionId()
	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "a1",
		Payload:   &api.ACPStreamClientFrame_Attach{Attach: &api.ACPAttachRequest{SessionId: sessID}},
	})
	for readACPServerFrame(t, r1).GetAttached() == nil {
	}

	// Client 2 attached simultaneously via HTTP+SSE over /libp2p-http.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseURL := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp/v1/sessions/%s/events?after_seq=0",
		callerRT.BoundHTTPAddr, devboxNode.Host.ID().String(), sessID)
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, sseURL, nil)
	sseReq.Header.Set(api.HeaderMeshAuthentication, "Bearer caller-tok")
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("SSE attach: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", sseResp.StatusCode)
	}

	ssePermCh := make(chan string, 2)
	sseResolvedCh := make(chan struct{}, 2)
	sseDoneCh := make(chan struct{}, 2)
	go func() {
		defer func() { _ = sseResp.Body.Close() }()
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var ev api.ACPEvent
			if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
				switch ev.GetKind() {
				case api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED:
					select {
					case ssePermCh <- ev.GetPermission().GetPermissionId():
					default:
					}
				case api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_RESOLVED:
					select {
					case sseResolvedCh <- struct{}{}:
					default:
					}
				case api.ACPEventKind_ACP_EVENT_KIND_PROMPT_RESULT:
					select {
					case sseDoneCh <- struct{}{}:
					default:
					}
				}
			}
		}
	}()

	// Trigger permission prompt and wait for BOTH clients to observe it.
	writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
		RequestId: "p1",
		Payload: &api.ACPStreamClientFrame_Rpc{
			Rpc: &api.ACPRPCRequest{
				RequestId:      "p1",
				SessionId:      sessID,
				JsonrpcPayload: []byte(`{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"prompt":[{"type":"text","text":"need_perm"}]}}`),
			},
		},
	})
	var streamPermID string
	for streamPermID == "" {
		f := readACPServerFrame(t, r1)
		if ev := f.GetEvent(); ev != nil && ev.GetKind() == api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED {
			streamPermID = ev.GetPermission().GetPermissionId()
		}
	}
	var ssePermID string
	select {
	case ssePermID = <-ssePermCh:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE client did not receive PERMISSION_REQUESTED")
	}
	if ssePermID != streamPermID {
		t.Fatalf("SSE permID=%q != stream permID=%q", ssePermID, streamPermID)
	}

	// Both clients race to resolve the permission concurrently -> exactly one winner!
	var wins atomic.Int32
	var losses atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		writeACPClientFrame(t, w1, &api.ACPStreamClientFrame{
			RequestId: "res-stream",
			Payload: &api.ACPStreamClientFrame_ResolvePermission{
				ResolvePermission: &api.ACPResolvePermissionRequest{
					SessionId:    sessID,
					PermissionId: streamPermID,
					OptionId:     "allow_once",
				},
			},
		})
		for {
			f := readACPServerFrame(t, r1)
			if f.GetRequestId() == "res-stream" {
				if f.GetError() != nil {
					losses.Add(1)
				} else {
					wins.Add(1)
				}
				break
			}
		}
	}()
	go func() {
		defer wg.Done()
		body, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPResolvePermissionRequest{
			SessionId:    sessID,
			PermissionId: ssePermID,
			OptionId:     "allow_once",
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
			fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp/v1/sessions/%s/permissions/%s",
				callerRT.BoundHTTPAddr, devboxNode.Host.ID().String(), sessID, ssePermID),
			bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer caller-tok")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			losses.Add(1)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			wins.Add(1)
		} else {
			losses.Add(1)
		}
	}()
	wg.Wait()
	if wins.Load() != 1 || losses.Load() != 1 {
		t.Fatalf("concurrent permission race: wins=%d losses=%d, want 1 win and 1 loss", wins.Load(), losses.Load())
	}

	// Verify SSE client also observes PERMISSION_RESOLVED and PROMPT_RESULT.
	select {
	case <-sseResolvedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE client did not receive PERMISSION_RESOLVED")
	}
	select {
	case <-sseDoneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE client did not receive PROMPT_RESULT")
	}

	sseCancel()
	_ = s1.Close()

	// Shut down runtime #1 (simulating daemon restart), keeping devboxDataDir + acp.db.
	_ = agentSrv1.Close()
	if opSrv1 != nil {
		_ = opSrv1.Close()
	}
	// Detach mesh first so devboxNode isn't torn down; then close rt1 (which closes ACP services + SQLite).
	_ = rt1.DetachMesh(ctx)
	_ = rt1.Close(context.Background())

	// Boot runtime #2 against the SAME devboxDataDir and re-attach to devboxNode.
	devboxNode2, devboxStore2 := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	_, _ = startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore2, devboxCfg, devboxNode2, "devbox-tok")
	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode2.Host.ID().String())

	// Attach after restart and verify persisted session was reconciled to EXITED and full history replays.
	s2, err := callerNode.DialACPStream(ctx, devboxNode2.Host.ID(), "acp://devbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream(post-restart): %v", err)
	}
	defer func() { _ = s2.Close() }()
	setACPStreamDeadline(s2, ctx)
	w2 := msgio.NewVarintWriter(s2)
	r2 := msgio.NewVarintReaderSize(s2, acp.MaxStreamFrameBytes)

	writeACPClientFrame(t, w2, &api.ACPStreamClientFrame{
		RequestId: "replay",
		Payload:   &api.ACPStreamClientFrame_Attach{Attach: &api.ACPAttachRequest{SessionId: sessID, AfterSeq: 0}},
	})
	seenKinds := map[api.ACPEventKind]int{}
	for {
		f := readACPServerFrame(t, r2)
		if ev := f.GetEvent(); ev != nil {
			seenKinds[ev.GetKind()]++
		}
		if ack := f.GetAttached(); ack != nil {
			if ack.GetSession().GetStatus() != api.ACPSessionStatus_ACP_SESSION_STATUS_EXITED {
				t.Fatalf("post-restart session status = %v, want EXITED", ack.GetSession().GetStatus())
			}
			break
		}
	}
	for _, kind := range []api.ACPEventKind{
		api.ACPEventKind_ACP_EVENT_KIND_USER_PROMPT,
		api.ACPEventKind_ACP_EVENT_KIND_SESSION_UPDATE,
		api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED,
		api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_RESOLVED,
		api.ACPEventKind_ACP_EVENT_KIND_PROMPT_RESULT,
	} {
		if seenKinds[kind] == 0 {
			t.Fatalf("post-restart replay missing event kind %v (seen: %v)", kind, seenKinds)
		}
	}
}

// syncBuffer is a goroutine-safe io.Writer for capturing child stderr without racing under -race.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestACPJSSDKWireInterop verifies end-to-end wire interoperability between the
// real TypeScript/JavaScript SDK (sdk/js ACPClient) and a real Go agentmesh-node
// over BOTH /mesh/acp/1.0.0 bidirectional protobuf streams AND /libp2p-http HTTP+SSE.
func TestACPJSSDKWireInterop(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node binary required for JS SDK interop test: %v", err)
	}
	root := repoRoot(t)
	sdkEntry := filepath.Join(root, "sdk", "js", "build", "index.js")
	if _, err := os.Stat(sdkEntry); err != nil {
		t.Fatalf("sdk/js build missing at %s (run cd sdk/js && npm run build): %v", sdkEntry, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	tokenFile := filepath.Join(t.TempDir(), "join.tok")
	if err := os.WriteFile(tokenFile, []byte(meshSrv.JoinToken()), 0600); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(t.TempDir(), "jsinterop")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Small ESM driver executed by Node against the live Go standalone mesh.
	script := `
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
const { AgentMesh, ACPEventKind } = await import(pathToFileURL(process.env.SDK_ENTRY).href);
const trace = (msg) => process.stderr.write("[js-interop] " + msg + "\n");

const mesh = await AgentMesh.enroll({
  controlPlaneUrl: process.env.CP_URL,
  allowInsecure: true,
  stateDir: process.env.JS_STATE_DIR,
  bootstrapTokenPath: process.env.JOIN_TOKEN_PATH,
  pollIntervalMs: 100,
});
trace("enrolled " + mesh.peerId);
process.stdout.write(JSON.stringify({ phase: "enrolled", peer_id: mesh.peerId }) + "\n");

const rl = createInterface({ input: process.stdin });
const nextLine = () => new Promise((resolve) => rl.once("line", resolve));
const goMsg = JSON.parse(await nextLine());
trace("joining mesh");

const session = await mesh.join({
  listenAddrs: ["/ip4/127.0.0.1/tcp/0"],
  signal: AbortSignal.timeout(15_000),
  controlPlaneSyncIntervalMs: 0,
  controlPlaneSyncJitterMs: 0,
});
trace("joined mesh");

try {
  // 1. Primary /mesh/acp/1.0.0 bidirectional protobuf stream.
  const streamClient = await session.openACP(goMsg.devbox_addr, "devbox", {
    transport: "stream",
    signal: AbortSignal.timeout(10_000),
  });
  trace("opened ACP stream");
  const info = await streamClient.getInfo();
  const created = await streamClient.createSession({ agentId: "claude", cwd: goMsg.repo_dir });
  const sid = created.session.sessionId;
  trace("created session " + sid);

  let permId = "";
  let sawEndTurn = false;
  let resolvePermPromise;
  const permSeen = new Promise((r) => { resolvePermPromise = r; });
  let resolveEndTurn;
  const endTurnSeen = new Promise((r) => { resolveEndTurn = r; });

  const attached = await streamClient.attachSession(sid, 0, (ev) => {
    if (ev.kind === ACPEventKind.ACP_EVENT_KIND_PERMISSION_REQUESTED && ev.permission?.permissionId && !permId) {
      permId = ev.permission.permissionId;
      resolvePermPromise(permId);
    }
    if (ev.kind === ACPEventKind.ACP_EVENT_KIND_PROMPT_RESULT && new TextDecoder().decode(ev.jsonrpcPayload).includes("end_turn")) {
      sawEndTurn = true;
      resolveEndTurn();
    }
  });
  trace("attached stream");

  const rpcPromise = streamClient.sendRPC(sid, JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "session/prompt",
    params: { prompt: [{ type: "text", text: "need_perm" }] },
  }));

  const gotPerm = await permSeen;
  trace("resolving permission " + gotPerm);
  await streamClient.resolvePermission(sid, gotPerm, "allow_once", false);
  const rpcResp = await rpcPromise;
  await endTurnSeen;
  const usage = await streamClient.getUsage("1h");
  await streamClient.close();
  trace("stream flow done; starting HTTP+SSE fallback");

  // 2. Fallback /libp2p-http HTTP+SSE transport against the same Go node.
  const httpClient = await session.openACP(goMsg.devbox_addr, "devbox", {
    transport: "http",
    signal: AbortSignal.timeout(10_000),
  });
  const httpInfo = await httpClient.getInfo();
  const replayedKinds = [];
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for HTTP SSE replay")), 5_000);
    httpClient.attachSession(sid, 0, (ev) => {
      replayedKinds.push(ev.kind);
      if (ev.kind === ACPEventKind.ACP_EVENT_KIND_PROMPT_RESULT) {
        clearTimeout(timer);
        resolve();
      }
    }).catch((err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
  await httpClient.close();
  trace("HTTP+SSE replay done (" + replayedKinds.length + " events)");

  process.stdout.write(JSON.stringify({
    phase: "done",
    service_name: info.serviceName,
    http_service_name: httpInfo.serviceName,
    session_id: sid,
    perm_id: gotPerm,
    saw_end_turn: sawEndTurn,
    rpc_ok: JSON.stringify(rpcResp).includes("end_turn"),
    attached_ok: Boolean(attached.session?.sessionId),
    usage_ok: usage !== null && typeof usage === "object",
    http_replayed_count: replayedKinds.length,
  }) + "\n");
} finally {
  await Promise.race([session.close(), new Promise((r) => setTimeout(r, 2_000).unref())]);
}
process.exit(0);
`
	scriptFile := filepath.Join(t.TempDir(), "interop.mjs")
	if err := os.WriteFile(scriptFile, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, nodeBin, scriptFile)
	cmd.Env = append(os.Environ(),
		"SDK_ENTRY="+sdkEntry,
		"CP_URL="+cpURL,
		"JS_STATE_DIR="+t.TempDir(),
		"JOIN_TOKEN_PATH="+tokenFile,
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf syncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node interop driver: %v", err)
	}
	t.Cleanup(func() {
		_ = stdinPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	br := bufio.NewReader(stdoutPipe)
	enrolledLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read enrolled line: %v (stderr: %s)", err, stderrBuf.String())
	}
	var enrolled struct {
		Phase  string `json:"phase"`
		PeerID string `json:"peer_id"`
	}
	if err := json.Unmarshal([]byte(enrolledLine), &enrolled); err != nil || enrolled.PeerID == "" {
		t.Fatalf("unexpected enrolled output %q: %v (stderr: %s)", enrolledLine, err, stderrBuf.String())
	}

	// Start devbox authorizing the enrolled JS SDK peer.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{Mode: "mesh"},
		ACP: api.ACPConfig{
			Enabled:           true,
			ServiceName:       "devbox",
			AllowedRoots:      []string{repoDir},
			AllowedPrincipals: []string{"node:" + enrolled.PeerID},
			AutoDetectAgents:  &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			}},
		},
	}
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	_, _ = startGatewaySidecarForTest(t, ctx, t.TempDir(), devboxStore, devboxCfg, devboxNode, "devbox-tok")

	// Build a direct TCP multiaddr for devbox so JS connects directly on loopback.
	var devboxAddr string
	for _, a := range devboxNode.Host.Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			devboxAddr = a.String() + "/p2p/" + devboxNode.Host.ID().String()
			break
		}
	}
	if devboxAddr == "" {
		t.Fatalf("devbox has no TCP listen addr: %v", devboxNode.Host.Addrs())
	}

	goPayload, _ := json.Marshal(map[string]string{
		"devbox_addr": devboxAddr,
		"repo_dir":    repoDir,
	})
	if _, err := stdinPipe.Write(append(goPayload, '\n')); err != nil {
		t.Fatalf("write go payload: %v", err)
	}

	doneLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read interop result: %v (stderr: %s)", err, stderrBuf.String())
	}
	var res struct {
		Phase             string `json:"phase"`
		ServiceName       string `json:"service_name"`
		HTTPServiceName   string `json:"http_service_name"`
		SessionID         string `json:"session_id"`
		PermID            string `json:"perm_id"`
		SawEndTurn        bool   `json:"saw_end_turn"`
		RPCOK             bool   `json:"rpc_ok"`
		AttachedOK        bool   `json:"attached_ok"`
		UsageOK           bool   `json:"usage_ok"`
		HTTPReplayedCount int    `json:"http_replayed_count"`
	}
	if err := json.Unmarshal([]byte(doneLine), &res); err != nil {
		t.Fatalf("decode interop result %q: %v (stderr: %s)", doneLine, err, stderrBuf.String())
	}
	if res.Phase != "done" || res.ServiceName != "devbox" || res.HTTPServiceName != "devbox" ||
		res.SessionID == "" || res.PermID == "" || !res.SawEndTurn || !res.RPCOK || !res.AttachedOK ||
		!res.UsageOK || res.HTTPReplayedCount < 4 {
		t.Fatalf("unexpected JS SDK interop result: %+v (stderr: %s)", res, stderrBuf.String())
	}
}
