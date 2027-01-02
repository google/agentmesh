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
	"path/filepath"
	"slices"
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
	"github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestIntegrationFakeACPAgentHelper acts as a deterministic coding agent binary
// spawned by devbox's ACP supervisor (or command-backed ACPService) in integration tests.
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

// testRuntimeGatewayHook bridges GatewayRuntime to acp.GatewayHook in integration tests.
type testRuntimeGatewayHook struct {
	rt *node.GatewayRuntime
}

func (h *testRuntimeGatewayHook) CreateSession(_ context.Context, client, cwd string, mode api.GatewayMode, pinnedProvider, pinnedModel string, allowRemoteMCPTools bool) (*acp.GatewaySession, error) {
	resp, err := h.rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client:            client,
		Cwd:               cwd,
		Mode:              mode,
		PinnedProvider:    pinnedProvider,
		PinnedModel:       pinnedModel,
		RestrictRemoteMcp: !allowRemoteMCPTools,
	})
	if err != nil {
		return nil, err
	}
	return &acp.GatewaySession{
		WrapSessionID: resp.GetSessionId(),
		LLMToken:      resp.GetLlmToken(),
		ProxyToken:    resp.GetProxyToken(),
		GatewayURL:    h.rt.GatewayBaseURL(),
		EffectiveMode: resp.GetEffectiveMode(),
	}, nil
}

func (h *testRuntimeGatewayHook) BeginSpawn() func() { return h.rt.BeginWrapSpawn() }
func (h *testRuntimeGatewayHook) BindPID(wrapID string, pid int) error {
	return h.rt.BindWrapSessionPID(wrapID, pid)
}
func (h *testRuntimeGatewayHook) UpdateRoute(wrapID string, mode api.GatewayMode, provider, model string, clearOverride bool) (api.GatewayMode, string, string, error) {
	if err := h.rt.UpdateSessionRoute(&api.SetGatewayRouteRequest{
		SessionId:      wrapID,
		Mode:           mode,
		ActiveProvider: provider,
		ActiveModel:    model,
		ClearOverride:  clearOverride,
	}); err != nil {
		return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, "", "", err
	}
	effMode, effProv, effModel, ok := h.rt.WrapSessionRoute(wrapID)
	if !ok {
		return mode, provider, model, nil
	}
	return effMode, effProv, effModel, nil
}
func (h *testRuntimeGatewayHook) RevokeSession(wrapID string) { h.rt.RevokeWrapSession(wrapID) }
func (h *testRuntimeGatewayHook) GatewayInfo(ctx context.Context) (api.GatewayMode, []string, []string) {
	st := h.rt.Status(ctx)
	providers := make([]string, 0, len(st.GetProviders()))
	for _, p := range st.GetProviders() {
		providers = append(providers, p.GetName())
	}
	var models []string
	if gw := h.rt.Gateway(); gw != nil {
		models = gw.ListVisibleModels(ctx, st.GetMode())
	}
	return st.GetMode(), providers, models
}
func (h *testRuntimeGatewayHook) GatewayUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error) {
	return h.rt.QueryUsage(ctx, window)
}
func (h *testRuntimeGatewayHook) BuildEnv(baseEnv []string, client, gwURL, wrapID, llmTok, proxyTok string) []string {
	return node.BuildWrapEnv(baseEnv, client, gwURL, wrapID, llmTok, proxyTok, false)
}

func extractNodeVerifiedCaller(r *http.Request) (acp.CallerIdentity, bool) {
	vc, ok := node.VerifiedCallerFromContext(r.Context())
	if !ok {
		return acp.CallerIdentity{}, false
	}
	return acp.CallerIdentity{
		PeerID:       vc.PeerID,
		NodePeerID:   vc.NodePeerID,
		User:         vc.User,
		Email:        vc.Email,
		Roles:        slices.Clone(vc.Roles),
		Claims:       vc.Claims,
		ExpiresAt:    vc.ExpiresAt,
		CheckRevoked: vc.CheckRevoked,
	}, true
}

func registerInProcessACPSupervisor(t *testing.T, ctx context.Context, dataDir string, rt *node.GatewayRuntime, n *node.AgentMeshNode, cfg api.ACPConfig) *acp.Supervisor {
	t.Helper()
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName:     cfg.ServiceName,
		PeerID:          n.Host.ID().String(),
		OwnerPeerID:     n.Host.ID().String(),
		DataDir:         dataDir,
		Config:          cfg,
		Gateway:         &testRuntimeGatewayHook{rt: rt},
		CallerExtractor: extractNodeVerifiedCaller,
	})
	if err != nil {
		t.Fatalf("acp.NewSupervisor: %v", err)
	}
	svc := node.NewInProcessACPService(sup.ServiceName(), "ACP supervisor", sup.Handler(), sup.Close)
	if err := n.Services().Register(ctx, svc); err != nil {
		_ = sup.Close()
		t.Fatalf("Register(InProcessACPService): %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return sup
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

func postMeshACPRPC(t *testing.T, ctx context.Context, client *http.Client, endpoint, bearerToken string, biscuit []byte, payload any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+bearerToken)
	}
	if len(biscuit) > 0 {
		req.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(biscuit))
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &out)
	}
	return resp.StatusCode, out
}

func openMeshACPSSE(t *testing.T, ctx context.Context, endpoint, bearerToken, sessionID string, afterSeq uint64) (*http.Response, chan map[string]any) {
	t.Helper()
	u := fmt.Sprintf("%s?sessionId=%s&afterSeq=%d", endpoint, sessionID, afterSeq)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if bearerToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+bearerToken)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET SSE %s: %v", u, err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("GET SSE %s status=%d body=%q", u, resp.StatusCode, string(body))
	}
	ch := make(chan map[string]any, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				var m map[string]any
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &m) == nil {
					ch <- m
				}
			}
		}
	}()
	return resp, ch
}

// TestACPService_ThinPassThroughAndExternalIngressRefusal verifies both thin
// pass-through ACPService backends (command over /mesh/acp/1.0.0 and target_url
// over /libp2p-http) on a real 2-node mesh, and confirms external router HTTP
// ingress refuses acp:// services.
func TestACPService_ThinPassThroughAndExternalIngressRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")
	devboxNode, _ := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)

	// 1. Register a command-backed ACPService ("rawbox") over /mesh/acp/1.0.0.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmdSvc, err := node.NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "rawbox"},
		Backend: &api.RegisterServiceRequest_Command{
			Command: &api.CommandBackend{
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServiceFromRequest(command): %v", err)
	}
	if err := devboxNode.Services().Register(ctx, cmdSvc); err != nil {
		t.Fatalf("Register(rawbox): %v", err)
	}

	// 2. Register a URL-backed ACPService ("urlbox") over /libp2p-http.
	urlBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"session/update\"}\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"backend":"urlbox"}}`)
	}))
	defer urlBackend.Close()

	urlSvc, err := node.NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "urlbox"},
		Backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: urlBackend.URL},
	})
	if err != nil {
		t.Fatalf("NewServiceFromRequest(url): %v", err)
	}
	if err := devboxNode.Services().Register(ctx, urlSvc); err != nil {
		t.Fatalf("Register(urlbox): %v", err)
	}

	waitForACPDiscovery(t, ctx, callerNode, "rawbox", devboxNode.Host.ID().String())
	waitForACPDiscovery(t, ctx, callerNode, "urlbox", devboxNode.Host.ID().String())

	// 3. Raw bidirectional NDJSON pass-through over /mesh/acp/1.0.0.
	s, err := callerNode.DialACPStream(ctx, devboxNode.Host.ID(), "acp://rawbox", nil)
	if err != nil {
		t.Fatalf("DialACPStream(rawbox): %v", err)
	}
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(s, "{\"jsonrpc\":\"2.0\",\"id\":\"init1\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":1}}\n"); err != nil {
		t.Fatalf("write initialize: %v", err)
	}
	br := bufio.NewReader(s)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read initialize reply: %v", err)
	}
	if !strings.Contains(line, `"protocolVersion":1`) || !strings.Contains(line, `"init1"`) {
		t.Fatalf("unexpected rawbox reply: %q", line)
	}
	_ = s.Close()

	// 4. URL-backed HTTP+SSE pass-through over /libp2p-http.
	urlEndpoint := fmt.Sprintf("http://%s/mesh/%s/acp/urlbox/acp", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	st, respObj := postMeshACPRPC(t, ctx, &http.Client{Timeout: 5 * time.Second}, urlEndpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	})
	if st != http.StatusOK {
		t.Fatalf("urlbox POST status=%d resp=%#v", st, respObj)
	}
	resMap, _ := respObj["result"].(map[string]any)
	if resMap["backend"] != "urlbox" {
		t.Fatalf("unexpected urlbox response: %#v", respObj)
	}

	// 5. External router HTTP ingress MUST refuse acp:// services (mesh-internal only).
	for _, svcName := range []string{"rawbox", "urlbox"} {
		ingResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(fmt.Sprintf("%s/ingress/%s/acp/%s/acp", cpURL, devboxNode.Host.ID().String(), svcName))
		if err != nil {
			t.Fatalf("external ingress probe(%s): %v", svcName, err)
		}
		_, _ = io.Copy(io.Discard, ingResp.Body)
		_ = ingResp.Body.Close()
		if ingResp.StatusCode != http.StatusNotFound && ingResp.StatusCode != http.StatusForbidden {
			t.Fatalf("external router ingress exposed acp://%s with status %d, want 404/403", svcName, ingResp.StatusCode)
		}
	}
}

// TestACPMeshEndToEndCUJ verifies the full decoupled zero-client ACP journey
// over /libp2p-http standard ACP JSON-RPC 2.0 + SSE:
//   - Devbox runs in-process acp.Supervisor via node.NewInProcessACPService + GatewayRuntime.
//   - Caller creates a session, verifies gateway URL + HTTP MCP injection.
//   - Caller opens SSE, starts session/prompt, receives first chunk, and DROPS all
//     client connections BEFORE the agent reaches permission hold.
//   - Agent runs uninterrupted, holds session/request_permission, fires strictly
//     content-free ntfy wake-up push.
//   - Caller reconnects SSE from afterSeq=0, receives replayed updates + held
//     permission request, approves via standard JSON-RPC response on POST /acp,
//     and receives agentmesh_turn_complete with end_turn!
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
	acpCfg := api.ACPConfig{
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
	}
	devboxCfg := &node.NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "mesh"}, ACP: acpCfg}
	devboxDataDir := t.TempDir()
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	endpoint := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	httpClient := &http.Client{Timeout: 8 * time.Second}

	// 1. Standard ACP initialize returns _meta.agentmesh.
	st, initResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "i1", "method": "initialize", "params": map[string]any{"protocolVersion": 1},
	})
	if st != http.StatusOK || initResp["error"] != nil {
		t.Fatalf("initialize failed: (%d, %#v)", st, initResp)
	}

	// 2. Standard ACP session/new spawns child with gateway env + HTTP MCP server.
	st, newResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "n1", "method": "session/new",
		"params": map[string]any{"cwd": repoDir, "_meta": map[string]any{"agentId": "claude"}},
	})
	if st != http.StatusOK || newResp["error"] != nil {
		t.Fatalf("session/new failed: (%d, %#v)", st, newResp)
	}
	newRes, _ := newResp["result"].(map[string]any)
	sessID, _ := newRes["sessionId"].(string)
	if sessID == "" {
		t.Fatalf("missing sessionId in session/new: %#v", newResp)
	}
	if newRes["echoGatewayUrl"] != devboxRT.GatewayBaseURL() {
		t.Fatalf("child gateway url = %v, want %q", newRes["echoGatewayUrl"], devboxRT.GatewayBaseURL())
	}
	if servers, _ := newRes["echoMcpServers"].([]any); len(servers) != 1 {
		t.Fatalf("expected 1 injected HTTP MCP server, got %#v", newRes["echoMcpServers"])
	}

	// 3. Open SSE #1, fire session/prompt with a short-lived context, observe first chunk,
	// then disconnect BOTH SSE #1 and the prompt POST BEFORE permission hold + ntfy fire!
	sse1Ctx, sse1Cancel := context.WithCancel(ctx)
	sse1Resp, sse1Ch := openMeshACPSSE(t, sse1Ctx, endpoint, "caller-tok", sessID, 0)

	promptCtx, promptCancel := context.WithCancel(ctx)
	go func() {
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": "p1", "method": "session/prompt",
			"params": map[string]any{
				"sessionId": sessID,
				"prompt":    []map[string]any{{"type": "text", "text": "need_perm_after_detach"}},
			},
		})
		req, _ := http.NewRequestWithContext(promptCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer caller-tok")
		if resp, err := (&http.Client{}).Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()

	// Wait for "analyzing repository" then disconnect completely!
	deadline := time.After(5 * time.Second)
	for {
		select {
		case msg := <-sse1Ch:
			b, _ := json.Marshal(msg)
			if strings.Contains(string(b), "analyzing repository") {
				goto detachNow
			}
		case <-deadline:
			t.Fatal("timed out waiting for initial chunk before detach")
		}
	}
detachNow:
	sse1Cancel()
	promptCancel()
	_ = sse1Resp.Body.Close()

	// 4. Child continues with ZERO connected clients and fires strictly content-free wake-up push.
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

	// 5. Reconnect SSE #2 from afterSeq=0 -> replays missed events + held permission request!
	sse2Ctx, sse2Cancel := context.WithCancel(ctx)
	defer sse2Cancel()
	sse2Resp, sse2Ch := openMeshACPSSE(t, sse2Ctx, endpoint, "caller-tok", sessID, 0)
	defer func() { _ = sse2Resp.Body.Close() }()

	var permRPCID string
	deadline = time.After(5 * time.Second)
	for permRPCID == "" {
		select {
		case msg := <-sse2Ch:
			if msg["method"] == "session/request_permission" {
				permRPCID, _ = msg["id"].(string)
			}
		case <-deadline:
			t.Fatal("reconnecting SSE client did not receive held permission")
		}
	}

	// Approve via standard ACP JSON-RPC 2.0 response on POST /acp!
	st, resResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      permRPCID,
		"result":  map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": "allow_once"}},
	})
	if st != http.StatusOK || resResp["error"] != nil {
		t.Fatalf("permission approval failed: (%d, %#v)", st, resResp)
	}

	// Wait for agentmesh_turn_complete carrying end_turn!
	deadline = time.After(5 * time.Second)
	for {
		select {
		case msg := <-sse2Ch:
			b, _ := json.Marshal(msg)
			if strings.Contains(string(b), "agentmesh_turn_complete") && strings.Contains(string(b), "end_turn") {
				goto verifiedTurn
			}
		case <-deadline:
			t.Fatal("timed out waiting for turn completion after permission approval")
		}
	}
verifiedTurn:

	// 6. External router HTTP ingress refuses acp://devbox.
	ingResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(fmt.Sprintf("%s/ingress/%s/acp/devbox/acp", cpURL, devboxNode.Host.ID().String()))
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
// principal authorization, Biscuit tar_block attenuation enforcement on BOTH
// /mesh/acp/1.0.0 and /libp2p-http, and real child-process operator.sock
// SO_PEERCRED PID-guard 403 rejection.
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
	// Not t.TempDir: with this test's name, operator.sock under it passes the
	// 104-byte sun_path limit on macOS, and the gateway does not serve it.
	devboxDataDir, err := os.MkdirTemp("", "am-acp-")
	if err != nil {
		t.Fatalf("create the devbox data directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(devboxDataDir) })
	devboxOpSock := filepath.Join(devboxDataDir, "operator.sock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	acpCfg := api.ACPConfig{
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
	}
	devboxCfg := &node.NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "mesh"}, ACP: acpCfg}
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	// Also register a command-backed raw ACP service to verify /mesh/acp/1.0.0 TAR rejection.
	rawSvc, err := node.NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "rawbox"},
		Backend: &api.RegisterServiceRequest_Command{
			Command: &api.CommandBackend{
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := devboxNode.Services().Register(ctx, rawSvc); err != nil {
		t.Fatal(err)
	}

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())
	waitForACPDiscovery(t, ctx, unauthNode, "devbox", devboxNode.Host.ID().String())

	httpClient := &http.Client{Timeout: 8 * time.Second}

	// 1. Unauthorized mesh peer (not in AllowedPrincipals) gets 403 on POST /acp.
	unauthEndpoint := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp", unauthRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	st, _ := postMeshACPRPC(t, ctx, httpClient, unauthEndpoint, "unauth-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	})
	if st != http.StatusForbidden {
		t.Fatalf("unauth HTTP status = %d, want 403", st)
	}

	// 2. Biscuit tar_block restricting caller to mcp://other is refused on BOTH /mesh/acp/1.0.0 and /libp2p-http.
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
	if sDenied, err := callerNode.DialACPStream(node.WithCallerBiscuit(ctx, deniedTARBiscuit), devboxNode.Host.ID(), "acp://rawbox", nil); err == nil {
		_ = sDenied.Close()
		t.Fatal("expected tar_block-denied Biscuit to be rejected on /mesh/acp/1.0.0")
	} else if !errors.Is(err, node.ErrAuthRejected) {
		t.Fatalf("tar_block-denied stream error = %v, want ErrAuthRejected", err)
	}

	callerEndpoint := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	st, _ = postMeshACPRPC(t, ctx, httpClient, callerEndpoint, "", deniedTARBiscuit, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "initialize",
	})
	if st != http.StatusForbidden {
		t.Fatalf("tar_block-denied HTTP status = %d, want 403", st)
	}

	// 3. Positive tar_block allowing acp://devbox succeeds AND spawned child probing
	// operator.sock gets 403 Forbidden via SO_PEERCRED PID guard!
	allowedTARBiscuit, err := identity.AttenuateBiscuit(callerBiscuit, &api.TaskAuthorizationRule{
		Name:       "allow-acp-devbox",
		ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"acp://devbox"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(allow): %v", err)
	}
	st, newResp := postMeshACPRPC(t, ctx, httpClient, callerEndpoint, "", allowedTARBiscuit, map[string]any{
		"jsonrpc": "2.0", "id": "n1", "method": "session/new",
		"params": map[string]any{"cwd": repoDir, "_meta": map[string]any{"agentId": "claude"}},
	})
	if st != http.StatusOK || newResp["error"] != nil {
		t.Fatalf("session/new with allowed tar_block failed: (%d, %#v)", st, newResp)
	}
	newRes, _ := newResp["result"].(map[string]any)
	sessID, _ := newRes["sessionId"].(string)

	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseResp, sseCh := openMeshACPSSE(t, sseCtx, callerEndpoint, "caller-tok", sessID, 0)
	defer func() { _ = sseResp.Body.Close() }()

	st, pResp := postMeshACPRPC(t, ctx, httpClient, callerEndpoint, "", allowedTARBiscuit, map[string]any{
		"jsonrpc": "2.0", "id": "probe", "method": "session/prompt",
		"params": map[string]any{"sessionId": sessID, "prompt": []map[string]any{{"type": "text", "text": "probe_operator_sock"}}},
	})
	if st != http.StatusOK || pResp["error"] != nil {
		t.Fatalf("probe prompt failed: (%d, %#v)", st, pResp)
	}

	var saw403 bool
	deadline := time.After(5 * time.Second)
	for !saw403 {
		select {
		case msg := <-sseCh:
			b, _ := json.Marshal(msg)
			if strings.Contains(string(b), "operator_sock_status:403") {
				saw403 = true
			}
		case <-deadline:
			t.Fatal("spawned ACP child was NOT rejected with 403 on operator.sock")
		}
	}
}

// TestACPLiveRouteSwitchWorkspaceLockAndUsage verifies live provider switching
// via standard ACP session/set_config_option against real local gateway upstreams,
// usage ledger reporting via agentmesh/usage, and workspace-locked mode enforcement.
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

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")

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
	acpCfg := api.ACPConfig{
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
	}
	devboxCfg := &node.NodeConfigComplete{
		Gateway: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{
				{Name: "provA", Protocol: "anthropic", TrustZone: "public", BaseURL: provA.URL, Auth: "none", Models: []string{"claude-sonnet-4"}},
				{Name: "provB", Protocol: "anthropic", TrustZone: "public", BaseURL: provB.URL, Auth: "none", Models: []string{"claude-sonnet-4"}},
			},
		},
		Workspaces: []api.WorkspaceRule{{Path: lockedDir, Mode: "mesh"}},
		ACP:        acpCfg,
	}
	devboxDataDir := t.TempDir()
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	endpoint := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	httpClient := &http.Client{Timeout: 8 * time.Second}

	// 1. Create session in freeDir pinned to provA.
	st, newResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "c1", "method": "session/new",
		"params": map[string]any{"cwd": freeDir, "_meta": map[string]any{"agentId": "claude", "pinnedProvider": "provA"}},
	})
	if st != http.StatusOK || newResp["error"] != nil {
		t.Fatalf("session/new(freeDir) failed: (%d, %#v)", st, newResp)
	}
	freeSID := newResp["result"].(map[string]any)["sessionId"].(string)

	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseResp, sseCh := openMeshACPSSE(t, sseCtx, endpoint, "caller-tok", freeSID, 0)
	defer func() { _ = sseResp.Body.Close() }()

	callLLMAndExpect := func(reqID, wantSubstring string) {
		t.Helper()
		st, pResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
			"jsonrpc": "2.0", "id": reqID, "method": "session/prompt",
			"params": map[string]any{"sessionId": freeSID, "prompt": []map[string]any{{"type": "text", "text": "call_llm"}}},
		})
		if st != http.StatusOK || pResp["error"] != nil {
			t.Fatalf("call_llm(%s) failed: (%d, %#v)", reqID, st, pResp)
		}
		deadline := time.After(5 * time.Second)
		for {
			select {
			case msg := <-sseCh:
				b, _ := json.Marshal(msg)
				if strings.Contains(string(b), wantSubstring) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q on SSE", wantSubstring)
			}
		}
	}

	callLLMAndExpect("llm1", "served-by:provA")

	// 2. Live switch provider provA -> provB via standard ACP session/set_config_option!
	st, cfgResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "sw1", "method": "session/set_config_option",
		"params": map[string]any{"sessionId": freeSID, "configId": acp.ConfigOptionProvider, "value": "provB"},
	})
	if st != http.StatusOK || cfgResp["error"] != nil {
		t.Fatalf("set_config_option(provB) failed: (%d, %#v)", st, cfgResp)
	}
	callLLMAndExpect("llm2", "served-by:provB")

	// 3. Verify agentmesh/usage reports real gateway usage ledger counts.
	st, usageResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "u1", "method": "agentmesh/usage", "params": map[string]any{"window": "1h"},
	})
	if st != http.StatusOK || usageResp["error"] != nil {
		t.Fatalf("agentmesh/usage failed: (%d, %#v)", st, usageResp)
	}
	uBytes, _ := json.Marshal(usageResp["result"])
	if !strings.Contains(string(uBytes), `"requests":"2"`) {
		t.Fatalf("expected >=2 recorded requests in usage ledger, got %s", string(uBytes))
	}

	// 4. Workspace-locked directory (mesh) MUST refuse loosening to public!
	st, lockResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "lock1", "method": "session/new",
		"params": map[string]any{"cwd": lockedDir, "_meta": map[string]any{"agentId": "claude", "gatewayMode": "public"}},
	})
	if st != http.StatusOK || lockResp["error"] == nil {
		t.Fatalf("expected workspace-locked session/new(public) to fail with JSON-RPC error, got (%d, %#v)", st, lockResp)
	}
}

// TestACPMultiClientConcurrencyAndRestartPersistence verifies two concurrent SSE
// clients racing to resolve a held permission (strictly 1 winner, 1 409 conflict,
// and $/cancel_request broadcast) and verifies persisted SQLite history survives
// a full supervisor restart.
func TestACPMultiClientConcurrencyAndRestartPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	callerNode, callerStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	callerRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), callerStore, nil, callerNode, "caller-tok")

	repoDir := filepath.Join(t.TempDir(), "concproj")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	acpCfg := api.ACPConfig{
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
	}
	devboxCfg := &node.NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "mesh"}, ACP: acpCfg}
	devboxDataDir := t.TempDir()
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	sup1 := registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	waitForACPDiscovery(t, ctx, callerNode, "devbox", devboxNode.Host.ID().String())

	endpoint := fmt.Sprintf("http://%s/mesh/%s/acp/devbox/acp", callerRT.BoundHTTPAddr, devboxNode.Host.ID().String())
	httpClient := &http.Client{Timeout: 8 * time.Second}

	st, newResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "n1", "method": "session/new",
		"params": map[string]any{"cwd": repoDir, "_meta": map[string]any{"agentId": "claude"}},
	})
	if st != http.StatusOK || newResp["error"] != nil {
		t.Fatalf("session/new failed: (%d, %#v)", st, newResp)
	}
	sessID := newResp["result"].(map[string]any)["sessionId"].(string)

	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseA, chA := openMeshACPSSE(t, sseCtx, endpoint, "caller-tok", sessID, 0)
	defer func() { _ = sseA.Body.Close() }()
	sseB, chB := openMeshACPSSE(t, sseCtx, endpoint, "caller-tok", sessID, 0)
	defer func() { _ = sseB.Body.Close() }()

	// Fire prompt in background; both clients observe session/request_permission.
	promptDone := make(chan struct{}, 1)
	go func() {
		_, _ = postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
			"jsonrpc": "2.0", "id": "p1", "method": "session/prompt",
			"params": map[string]any{"sessionId": sessID, "prompt": []map[string]any{{"type": "text", "text": "need_perm"}}},
		})
		promptDone <- struct{}{}
	}()

	waitForPerm := func(ch <-chan map[string]any) string {
		deadline := time.After(5 * time.Second)
		for {
			select {
			case msg := <-ch:
				if msg["method"] == "session/request_permission" {
					id, _ := msg["id"].(string)
					return id
				}
			case <-deadline:
				t.Fatal("timed out waiting for session/request_permission")
			}
		}
	}
	permA := waitForPerm(chA)
	permB := waitForPerm(chB)
	if permA == "" || permA != permB {
		t.Fatalf("expected matching perm IDs across clients, got %q vs %q", permA, permB)
	}

	// Both clients race simultaneously to resolve permA -> strictly 1 winner (200) and 1 conflict (409)!
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, _ := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
				"jsonrpc": "2.0", "id": permA,
				"result": map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": "allow_once"}},
			})
			switch code {
			case http.StatusOK:
				wins.Add(1)
			case http.StatusConflict:
				conflicts.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 1 {
		t.Fatalf("permission race: wins=%d conflicts=%d, want 1 and 1", wins.Load(), conflicts.Load())
	}

	// Verify $/cancel_request arrives on SSE and prompt finishes cleanly.
	sawCancel := false
	deadline := time.After(5 * time.Second)
	for !sawCancel {
		select {
		case msg := <-chB:
			if msg["method"] == "$/cancel_request" {
				sawCancel = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for $/cancel_request on concurrent SSE client")
		}
	}
	select {
	case <-promptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for prompt completion")
	}

	// Simulate supervisor restart: close sup1, open fresh sup2 on same devboxDataDir/acp.db,
	// and verify persisted session reconciles to EXITED while full history replays via SSE!
	sseCancel()
	if err := devboxNode.Services().Unregister(ctx, "devbox"); err != nil {
		t.Fatalf("Unregister(devbox): %v", err)
	}
	if err := sup1.Close(); err != nil {
		t.Fatalf("sup1.Close: %v", err)
	}

	registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	st, listResp := postMeshACPRPC(t, ctx, httpClient, endpoint, "caller-tok", nil, map[string]any{
		"jsonrpc": "2.0", "id": "list-after-restart", "method": "session/list",
	})
	if st != http.StatusOK || listResp["error"] != nil {
		t.Fatalf("session/list after restart failed: (%d, %#v)", st, listResp)
	}
	listBytes, _ := json.Marshal(listResp["result"])
	if !strings.Contains(string(listBytes), sessID) || !strings.Contains(string(listBytes), `"exited"`) {
		t.Fatalf("expected persisted exited session %q after restart, got %s", sessID, string(listBytes))
	}

	// Historical SSE replay streams all persisted updates and closes cleanly at EOF.
	replayCtx, replayCancel := context.WithTimeout(ctx, 5*time.Second)
	defer replayCancel()
	replayResp, replayCh := openMeshACPSSE(t, replayCtx, endpoint, "caller-tok", sessID, 0)
	defer func() { _ = replayResp.Body.Close() }()
	var replayedCount int
	var sawBuildGreen bool
	for msg := range replayCh {
		replayedCount++
		b, _ := json.Marshal(msg)
		if strings.Contains(string(b), "build green") {
			sawBuildGreen = true
		}
	}
	if replayedCount < 3 || !sawBuildGreen {
		t.Fatalf("restart SSE replay got count=%d sawBuildGreen=%v, want >=3 and true", replayedCount, sawBuildGreen)
	}
}
