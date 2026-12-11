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

package node

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/mcpbridge"
	"github.com/google/agentmesh/internal/usage"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func unixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socketPath)
			},
		},
		Timeout: 10 * time.Second,
	}
}

func doProtoJSON(t *testing.T, client *http.Client, method, url string, reqMsg, respMsg proto.Message) (int, []byte) {
	t.Helper()
	var body io.Reader
	if reqMsg != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(reqMsg)
		if err != nil {
			t.Fatalf("marshal protojson: %v", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if reqMsg != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if respMsg != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, respMsg); err != nil {
			t.Fatalf("unmarshal protojson %s: %v (body=%s)", url, err, string(raw))
		}
	}
	return resp.StatusCode, raw
}

func newTestPublicOpenAIUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer upstream-pub-key" {
			http.Error(w, "bad upstream auth: "+got, http.StatusUnauthorized)
			return
		}
		if r.Header.Get(api.HeaderMeshAuthentication) != "" || r.Header.Get(api.HeaderMeshBiscuit) != "" {
			http.Error(w, "mesh auth header leaked", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-test-1",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4.1-mini",
			"choices": []map[string]any{
				{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "hello from mock public"},
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     25,
				"completion_tokens": 10,
				"total_tokens":      35,
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func startTestGatewayServer(t *testing.T, opts GatewayRuntimeOptions) (*GatewayRuntime, *http.Client, string, string) {
	t.Helper()
	// Keep temp socket path short so macOS/Linux 103-byte sun_path limit never trips.
	dir, err := os.MkdirTemp("", "amgw-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	if opts.DataDir == "" {
		opts.DataDir = dir
	}
	if opts.HomeDir == "" {
		opts.HomeDir = dir
	}
	rt, err := NewGatewayRuntime(t.Context(), opts)
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	agentSock := filepath.Join(dir, DefaultSocketName)
	opSock := filepath.Join(dir, DefaultOperatorSocketName)
	staticTok := "static-sidecar-secret-token"

	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", agentSock, opSock, staticTok, "", "", "")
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
	return rt, unixHTTPClient(opSock), "http://" + rt.BoundHTTPAddr, staticTok
}

func TestGatewayRuntimeUnenrolledToHotAttachAndDetach(t *testing.T) {
	t.Setenv("TEST_PUB_KEY", "upstream-pub-key")
	upstream := newTestPublicOpenAIUpstream(t)

	cfg := &NodeConfigComplete{
		Gateway: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{
				{
					Name:         "openai",
					Protocol:     api.GatewayProtocolOpenAIChat,
					TrustZone:    api.TrustZonePublic,
					BaseURL:      upstream.URL + "/v1",
					APIKeyEnv:    "TEST_PUB_KEY",
					DefaultModel: "gpt-4.1-mini",
					Models:       []string{"gpt-4.1-mini", "claude-sonnet-4-6"},
				},
			},
		},
	}

	var attachedNode *AgentMeshNode
	rt, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		NodeConfig: cfg,
		AttachFn: func(ctx context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error) {
			n := &AgentMeshNode{
				gatewayPolicy: &api.GatewayPolicy{
					ForbidMeshDetach: false,
				},
			}
			attachedNode = n
			return n, nil
		},
	})

	// 1. /readyz must return 200 in unenrolled public mode.
	resp, err := http.Get(httpBase + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status = %d, want 200", resp.StatusCode)
	}

	// 2. DNS-rebinding Host header guard on TCP must reject non-loopback Host.
	rebindReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/healthz", nil)
	rebindReq.Host = "evil.example.com"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebind request: %v", err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-loopback Host status = %d, want 403", rebindResp.StatusCode)
	}

	// 3. Mint a wrap session over operator.sock and send an Anthropic /v1/messages call.
	var sessResp api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    "/tmp/personal",
	}, &sessResp)
	if code != http.StatusOK || !strings.HasPrefix(sessResp.GetLlmToken(), wrapTokenPrefixLLM) {
		t.Fatalf("CreateWrapSession failed: code=%d resp=%v", code, &sessResp)
	}

	msgBody := `{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`
	msgReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/v1/messages", strings.NewReader(msgBody))
	msgReq.Header.Set("Content-Type", "application/json")
	msgReq.Header.Set("Authorization", "Bearer "+sessResp.GetLlmToken())
	msgResp, err := http.DefaultClient.Do(msgReq)
	if err != nil {
		t.Fatalf("POST /v1/messages: %v", err)
	}
	rawMsg, _ := io.ReadAll(msgResp.Body)
	_ = msgResp.Body.Close()
	if msgResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/messages status = %d, want 200 (body=%s)", msgResp.StatusCode, string(rawMsg))
	}
	if !strings.Contains(string(rawMsg), "hello from mock public") {
		t.Fatalf("unexpected Anthropic response body: %s", string(rawMsg))
	}

	// 4. Stats over operator.sock must immediately reflect the recorded call (no sleep needed!).
	var stats api.GatewayStatsResponse
	code, _ = doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/stats?session="+sessResp.GetSessionId(), nil, &stats)
	if code != http.StatusOK {
		t.Fatalf("GET /gateway/stats status = %d", code)
	}
	if stats.GetTotals().GetRequests() != 1 || stats.GetTotals().GetInputTokens() != 25 || stats.GetTotals().GetOutputTokens() != 10 {
		t.Fatalf("unexpected stats: reqs=%d in=%d out=%d", stats.GetTotals().GetRequests(), stats.GetTotals().GetInputTokens(), stats.GetTotals().GetOutputTokens())
	}

	// 5. Hot-attach mesh via operator.sock -> default mode switches to mesh!
	var status api.GatewayStatusResponse
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/attach", &api.GatewayMeshAttachRequest{
		ControlPlaneUrl: "https://cp.example.com",
	}, &status)
	if code != http.StatusOK {
		t.Fatalf("POST /gateway/mesh/attach status = %d", code)
	}
	if !status.GetMeshAttached() || status.GetMode() != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("after attach: attached=%v mode=%v, want attached=true mode=MESH", status.GetMeshAttached(), status.GetMode())
	}
	if attachedNode == nil {
		t.Fatalf("expected AttachFn to run")
	}

	// Unwrapped unqualified call in mesh mode must NOT fail over to public (returns 503).
	unqualReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/v1/messages", strings.NewReader(msgBody))
	unqualReq.Header.Set("Content-Type", "application/json")
	unqualReq.Header.Set("Authorization", "Bearer static-sidecar-secret-token")
	unqualResp, err := http.DefaultClient.Do(unqualReq)
	if err != nil {
		t.Fatalf("mesh unqualified request: %v", err)
	}
	_ = unqualResp.Body.Close()
	if unqualResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("mesh mode unqualified public-only model status = %d, want 503", unqualResp.StatusCode)
	}

	// Explicit public provider prefix in mesh mode MUST be refused with 403 Forbidden.
	explicitPubBody := `{"model":"openai:gpt-4.1-mini","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`
	blockedReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/v1/messages", strings.NewReader(explicitPubBody))
	blockedReq.Header.Set("Content-Type", "application/json")
	blockedReq.Header.Set("Authorization", "Bearer static-sidecar-secret-token")
	blockedResp, err := http.DefaultClient.Do(blockedReq)
	if err != nil {
		t.Fatalf("mesh blocked request: %v", err)
	}
	_ = blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mesh mode explicit public call status = %d, want 403", blockedResp.StatusCode)
	}

	// 6. Test forbid_mesh_detach refuses detach, then allow detach.
	rt.SetManagedPolicy(&api.ManagedPolicy{ForbidMeshDetach: true})
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/detach", nil, nil)
	if code != http.StatusForbidden {
		t.Fatalf("detach with forbid_mesh_detach status = %d, want 403", code)
	}
	rt.SetManagedPolicy(nil)
	var detached api.GatewayStatusResponse
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/detach", nil, &detached)
	if code != http.StatusOK || detached.GetMeshAttached() {
		t.Fatalf("detach failed: code=%d attached=%v", code, detached.GetMeshAttached())
	}
}

func TestGatewayCapabilityTokenIsolationAndProxyAuth(t *testing.T) {
	cfg := &NodeConfigComplete{
		Gateway: api.GatewayConfig{
			Mode: "public",
			EgressProxy: api.GatewayEgressProxyConfig{
				Enabled:    true,
				AllowHosts: []string{"allowed.example.com:443"},
			},
		},
	}
	rt, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{NodeConfig: cfg})

	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client:      "claude",
		EnableProxy: true,
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	if !strings.HasPrefix(sess.GetLlmToken(), wrapTokenPrefixLLM) || !strings.HasPrefix(sess.GetProxyToken(), wrapTokenPrefixProxy) {
		t.Fatalf("unexpected token prefixes: llm=%q proxy=%q", sess.GetLlmToken(), sess.GetProxyToken())
	}

	// 1. Proxy token MUST be rejected (403) on LLM and MCP endpoints.
	for _, path := range []string{"/v1/models", "/v1/messages", "/mcp"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+path, nil)
		req.Header.Set("Authorization", "Bearer "+sess.GetProxyToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s with proxy token: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s with proxy token status = %d, want 403", path, resp.StatusCode)
		}
	}

	// 2. LLM token MUST be rejected (407) on CONNECT and forward HTTP proxy.
	sendRawProxy := func(rawReq string) string {
		conn, err := net.DialTimeout("tcp", rt.BoundHTTPAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write raw proxy req: %v", err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read proxy status: %v", err)
		}
		return strings.TrimSpace(line)
	}

	llmBasic := base64.StdEncoding.EncodeToString([]byte("agentmesh:" + sess.GetLlmToken()))
	gotLine := sendRawProxy(fmt.Sprintf("CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", llmBasic))
	if !strings.Contains(gotLine, "407") {
		t.Fatalf("CONNECT with amw_llm_ got %q, want 407", gotLine)
	}

	gotLine = sendRawProxy(fmt.Sprintf("GET http://denied.example.com/test HTTP/1.1\r\nHost: denied.example.com\r\nProxy-Authorization: Basic %s\r\n\r\n", llmBasic))
	if !strings.Contains(gotLine, "407") {
		t.Fatalf("forward HTTP with amw_llm_ got %q, want 407", gotLine)
	}

	// 3. Proxy token via Proxy-Authorization: Basic passes auth and hits egress allowlist (403 denied host, not 407!).
	proxyBasic := base64.StdEncoding.EncodeToString([]byte("agentmesh:" + sess.GetProxyToken()))
	gotLine = sendRawProxy(fmt.Sprintf("CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", proxyBasic))
	if !strings.Contains(gotLine, "403") {
		t.Fatalf("CONNECT with amw_proxy_ to non-allowlisted host got %q, want 403", gotLine)
	}

	gotLine = sendRawProxy(fmt.Sprintf("GET http://denied.example.com/test HTTP/1.1\r\nHost: denied.example.com\r\nProxy-Authorization: Basic %s\r\n\r\n", proxyBasic))
	if !strings.Contains(gotLine, "403") {
		t.Fatalf("forward HTTP with amw_proxy_ to non-allowlisted host got %q, want 403", gotLine)
	}
}

func TestGatewayOperatorSocketPeerPIDRejection(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("peer PID inspection only supported on linux/darwin")
	}
	rt, opClient, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	// Register a wrap session whose PID is our own process (simulating a wrapped coding agent).
	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
		Pid:    int32(os.Getpid()),
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}

	// Subsequent calls over operator.sock from this PID (or any child) must be rejected with 403!
	// Use a fresh transport so the server evaluates ConnContext/SO_PEERCRED cleanly on the request.
	opClient.CloseIdleConnections()
	code, body := doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, nil)
	if code != http.StatusForbidden {
		t.Fatalf("wrapped PID accessing operator.sock status = %d, want 403 (body=%s)", code, string(body))
	}

	// Once revoked, operator.sock permits access again.
	rt.RevokeWrapSession(sess.GetSessionId())
	opClient.CloseIdleConnections()
	var st api.GatewayStatusResponse
	code, _ = doProtoJSON(t, opClient, http.MethodGet, "http://localhost/gateway/status", nil, &st)
	if code != http.StatusOK {
		t.Fatalf("after revoke operator.sock status = %d, want 200", code)
	}
}

func TestGatewayWrapSessionControlPipeCrashRevocation(t *testing.T) {
	_, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "codex",
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}

	// Open the crash-proof hold stream.
	holdCtx, holdCancel := context.WithCancel(t.Context())
	holdReq, _ := http.NewRequestWithContext(holdCtx, http.MethodGet, "http://localhost/gateway/sessions/"+sess.GetSessionId()+"/hold", nil)
	holdResp, err := opClient.Do(holdReq)
	if err != nil {
		holdCancel()
		t.Fatalf("GET /hold: %v", err)
	}
	if holdResp.StatusCode != http.StatusOK {
		holdCancel()
		t.Fatalf("GET /hold status = %d, want 200", holdResp.StatusCode)
	}
	line, err := bufio.NewReader(holdResp.Body).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "held" {
		holdCancel()
		t.Fatalf("GET /hold line = %q, err = %v", line, err)
	}

	// Token works while control pipe is open.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+sess.GetLlmToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		holdCancel()
		t.Fatalf("GET /v1/models: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		holdCancel()
		t.Fatalf("GET /v1/models status = %d, want 200", resp.StatusCode)
	}

	// Simulate SIGKILL: drop the hold stream immediately.
	holdCancel()
	_ = holdResp.Body.Close()

	// Token must become 401 deterministically as soon as the server observes disconnect.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		checkReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/v1/models", nil)
		checkReq.Header.Set("Authorization", "Bearer "+sess.GetLlmToken())
		checkResp, err := http.DefaultClient.Do(checkReq)
		if err == nil {
			_ = checkResp.Body.Close()
			if checkResp.StatusCode == http.StatusUnauthorized {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("wrap session token was not revoked after control pipe closed")
}

func TestGatewayUICookieAndCSRFProtection(t *testing.T) {
	_, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	// Unauthenticated UI access rejected.
	resp, err := http.Get(httpBase + "/ui")
	if err != nil {
		t.Fatalf("GET /ui: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /ui status = %d, want 401", resp.StatusCode)
	}

	// Mint UI session via operator.sock.
	var uiSess api.GatewayUISessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/ui-session", nil, &uiSess)
	if code != http.StatusOK || uiSess.GetToken() == "" || !strings.Contains(uiSess.GetUrl(), "?op_token=") {
		t.Fatalf("POST /gateway/ui-session failed: code=%d resp=%v", code, &uiSess)
	}

	// Exchange ?op_token= into HttpOnly SameSite=Strict cookie without following redirect.
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	handoffResp, err := noRedirect.Get(uiSess.GetUrl())
	if err != nil {
		t.Fatalf("GET ui handoff: %v", err)
	}
	_ = handoffResp.Body.Close()
	if handoffResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("handoff status = %d, want 303", handoffResp.StatusCode)
	}
	var opCookie *http.Cookie
	for _, c := range handoffResp.Cookies() {
		if c.Name == uiSessionCookieName {
			opCookie = c
		}
	}
	if opCookie == nil || !opCookie.HttpOnly || opCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", opCookie)
	}

	// Authenticated GET /ui serves HTML with X-Frame-Options: DENY.
	uiReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/ui", nil)
	uiReq.AddCookie(opCookie)
	uiResp, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatalf("GET /ui with cookie: %v", err)
	}
	uiHTML, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || uiResp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(string(uiHTML), "Agent Mesh Gateway") {
		t.Fatalf("unexpected /ui response: status=%d xfo=%q", uiResp.StatusCode, uiResp.Header.Get("X-Frame-Options"))
	}

	// Cross-origin POST /ui/api/route MUST be rejected with 403.
	csrfReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/ui/api/route", strings.NewReader(`{"mode":"GATEWAY_MODE_OFFLINE"}`))
	csrfReq.AddCookie(opCookie)
	csrfReq.Header.Set("Origin", "https://evil.example.com")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("cross-origin POST: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST /ui/api/route status = %d, want 403", csrfResp.StatusCode)
	}

	// Cross-site Sec-Fetch-Site MUST be rejected with 403.
	sfsReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/ui/api/route", strings.NewReader(`{"mode":"GATEWAY_MODE_OFFLINE"}`))
	sfsReq.AddCookie(opCookie)
	sfsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsResp, err := http.DefaultClient.Do(sfsReq)
	if err != nil {
		t.Fatalf("cross-site POST: %v", err)
	}
	_ = sfsResp.Body.Close()
	if sfsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST /ui/api/route status = %d, want 403", sfsResp.StatusCode)
	}

	// Same-origin POST /ui/api/route succeeds and switches mode.
	okReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/ui/api/route", strings.NewReader(`{"mode":"GATEWAY_MODE_OFFLINE"}`))
	okReq.AddCookie(opCookie)
	okReq.Header.Set("Origin", httpBase)
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatalf("same-origin POST: %v", err)
	}
	rawOK, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin POST /ui/api/route status = %d (body=%s)", okResp.StatusCode, string(rawOK))
	}
	var updated api.GatewayStatusResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(rawOK, &updated); err != nil {
		t.Fatalf("unmarshal updated status: %v", err)
	}
	if updated.GetMode() != api.GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Fatalf("mode = %v, want OFFLINE", updated.GetMode())
	}
}

func TestGatewayZoneScopedMCP(t *testing.T) {
	_, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0"}, nil)
	httpClient := &http.Client{
		Transport: &authHeaderTransport{
			base:  http.DefaultTransport,
			token: sess.GetLlmToken(),
		},
	}
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   httpBase + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	toolsResp, err := session.ListTools(t.Context(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := map[string]bool{}
	for _, tl := range toolsResp.Tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"get_gateway_status", "list_inference_providers", "get_usage_stats"} {
		if !names[want] {
			t.Errorf("missing expected read-only MCP tool %q (got %v)", want, names)
		}
	}
	for _, forbidden := range []string{"set_mode", "switch_provider", "call_remote_tool", "discover_remote_services"} {
		if names[forbidden] {
			t.Errorf("forbidden tool %q exposed in public MCP session", forbidden)
		}
	}

	// Call get_gateway_status and verify topology is scrubbed.
	callRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_gateway_status"})
	if err != nil {
		t.Fatalf("CallTool get_gateway_status: %v", err)
	}
	if len(callRes.Content) == 0 {
		t.Fatalf("empty get_gateway_status content")
	}
	txt := callRes.Content[0].(*mcp.TextContent).Text
	if strings.Contains(txt, "peer_id") || strings.Contains(txt, "control_plane_url") {
		t.Fatalf("private mesh topology leaked to public MCP session: %s", txt)
	}
}

type authHeaderTransport struct {
	base  http.RoundTripper
	token string
}

func (a *authHeaderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	cloned := r.Clone(r.Context())
	cloned.Header.Set("Authorization", "Bearer "+a.token)
	return a.base.RoundTrip(cloned)
}

func TestGatewayWorkspaceMeshGuardrail(t *testing.T) {
	home := t.TempDir()
	cfg := &NodeConfigComplete{
		Workspaces: []api.WorkspaceRule{
			{Path: "~/work/**", Mode: "mesh"},
			{Path: "~/oss/**", Mode: "public"},
		},
	}
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir:    t.TempDir(),
		HomeDir:    home,
		NodeConfig: cfg,
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Default mode inside ~/work/myrepo resolves to mesh.
	resp, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    filepath.Join(home, "work", "myrepo"),
	})
	if err != nil {
		t.Fatalf("CreateWrapSession work: %v", err)
	}
	if resp.GetEffectiveMode() != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("work repo mode = %v, want MESH", resp.GetEffectiveMode())
	}

	// Explicit public override inside ~/work/myrepo without AllowPublicOverride MUST fail.
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    filepath.Join(home, "work", "myrepo"),
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}); err == nil {
		t.Fatalf("expected guardrail error overriding mesh workspace to public without force")
	}

	// Explicit AllowPublicOverride succeeds when no org lock is active.
	forced, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client:              "claude",
		Cwd:                 filepath.Join(home, "work", "myrepo"),
		Mode:                api.GatewayMode_GATEWAY_MODE_PUBLIC,
		AllowPublicOverride: true,
	})
	if err != nil || forced.GetEffectiveMode() != api.GatewayMode_GATEWAY_MODE_PUBLIC {
		t.Fatalf("forced override failed: resp=%v err=%v", forced, err)
	}

	// Managed OS lock to mesh blocks even AllowPublicOverride.
	rt.SetManagedPolicy(&api.ManagedPolicy{LockedMode: "mesh"})
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client:              "claude",
		Cwd:                 filepath.Join(home, "oss", "repo"),
		Mode:                api.GatewayMode_GATEWAY_MODE_PUBLIC,
		AllowPublicOverride: true,
	}); err == nil {
		t.Fatalf("expected mesh managed lock to block public session even with force")
	}
}

func TestGatewayUIEscapesDynamicFields(t *testing.T) {
	html := string(gatewayUIHTML)
	for _, want := range []string{
		"const esc =",
		"${esc(s.client)",
		"${esc(s.cwd)",
		"${esc(ev.client)",
		"${esc(ev.provider)",
		"esc(ev.served_model)",
		"esc(ev.requested_model)",
		"${esc(p.name)",
		"${zoneClass(p.trust_zone)}",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("gateway UI index.html missing expected XSS escape pattern %q", want)
		}
	}
}

func TestLoopbackHostCheckAllowsEnvoyClusterAuthority(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := withLoopbackHostCheck(true, okHandler)

	cases := []struct {
		name string
		host string
		path string
		want int
	}{
		{name: "loopback ui allowed", host: "127.0.0.1:8080", path: "/ui", want: http.StatusOK},
		{name: "dns rebind ui blocked", host: "evil.example:8080", path: "/ui", want: http.StatusForbidden},
		{name: "dns rebind v1 blocked", host: "evil.example:8080", path: "/v1/messages", want: http.StatusForbidden},
		{name: "envoy grpc ext_authz cluster authority allowed", host: "agentmesh_node_b_h2c", path: "/envoy.service.auth.v3.Authorization/Check", want: http.StatusOK},
		{name: "envoy grpc ext_proc cluster authority allowed", host: "agentmesh_node_b_h2c", path: "/envoy.service.ext_proc.v3.ExternalProcessor/Process", want: http.StatusOK},
		{name: "envoy http ext_authz upstream host allowed", host: "api.github.com", path: "/ext_authz/repos/acme/app", want: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+tc.path, nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("Host=%q Path=%q status = %d, want %d", tc.host, tc.path, rec.Code, tc.want)
			}
		})
	}
}

func TestGatewayMCPStdioBridgeEndToEnd(t *testing.T) {
	rt, _, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	bridge, err := mcpbridge.New(mcpbridge.Options{
		Client:   unixHTTPClient(rt.BoundSocketPath),
		Endpoint: "http://localhost/mcp",
	})
	if err != nil {
		t.Fatalf("mcpbridge.New: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_gateway_status","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout bytes.Buffer
	if err := bridge.Run(t.Context(), strings.NewReader(input), &stdout); err != nil {
		t.Fatalf("bridge.Run: %v", err)
	}

	out := stdout.String()
	for _, want := range []string{
		`"agentmesh-gateway-mcp"`,
		`"get_gateway_status"`,
		`"list_inference_providers"`,
		`"get_usage_stats"`,
		`GATEWAY_MODE_PUBLIC`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("mcp-stdio bridge output missing %q:\n%s", want, out)
		}
	}
}

func TestGatewayUIHardeningAndProtoJSONStats(t *testing.T) {
	html := string(gatewayUIHTML)
	if strings.Contains(html, " style=") {
		t.Fatal("gateway UI index.html must not contain inline style= attributes under nonce-only CSP")
	}
	if !strings.Contains(html, `lockedMode === "GATEWAY_MODE_BOTH" && m !== "GATEWAY_MODE_PUBLIC"`) {
		t.Fatal("gateway UI index.html must disable Public button when locked_mode is GATEWAY_MODE_BOTH")
	}
	if !strings.Contains(html, "const num = v => Number(v) || 0;") {
		t.Fatal("gateway UI index.html must coerce protojson int64 strings with Number()")
	}

	rec := httptest.NewRecorder()
	writeProtoJSONResponse(rec, &api.GatewayStatsResponse{
		Totals: &api.GatewayUsageBucket{
			InputTokens:  1200,
			OutputTokens: 300,
		},
	})
	body := rec.Body.String()
	if !strings.Contains(body, `"input_tokens":"1200"`) || !strings.Contains(body, `"output_tokens":"300"`) {
		t.Fatalf("expected protojson int64 string encoding, got %s", body)
	}
}

func TestDialableLocalAddrAndBaseURLs(t *testing.T) {
	cases := []struct {
		bound string
		tls   bool
		want  string
	}{
		{bound: "0.0.0.0:8080", want: "http://127.0.0.1:8080"},
		{bound: "[::]:8080", want: "http://[::1]:8080"},
		{bound: ":8080", want: "http://127.0.0.1:8080"},
		{bound: "127.0.0.1:9090", tls: true, want: "https://127.0.0.1:9090"},
		{bound: "192.0.2.1:8080", want: "http://192.0.2.1:8080"},
	}
	for _, tc := range cases {
		rt := &GatewayRuntime{BoundHTTPAddr: tc.bound, BoundTLS: tc.tls}
		if got := rt.GatewayBaseURL(); got != tc.want {
			t.Errorf("GatewayBaseURL(%q) = %q, want %q", tc.bound, got, tc.want)
		}
		if got := rt.uiBaseURL(); got != tc.want+"/ui" {
			t.Errorf("uiBaseURL(%q) = %q, want %q", tc.bound, got, tc.want+"/ui")
		}
	}
}

type recordingUsageSink struct {
	records []usage.Record
}

func (s *recordingUsageSink) Record(rec usage.Record) {
	s.records = append(s.records, rec)
}

func (s *recordingUsageSink) Close(context.Context) error { return nil }

func TestForwardHTTPBlockedAuditTrustZone(t *testing.T) {
	sink := &recordingUsageSink{}
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	rt.sink = sink

	for _, tc := range []struct {
		mode     api.GatewayMode
		wantZone string
	}{
		{mode: api.GatewayMode_GATEWAY_MODE_OFFLINE, wantZone: api.TrustZoneOnDevice},
		{mode: api.GatewayMode_GATEWAY_MODE_MESH, wantZone: api.TrustZonePrivate},
	} {
		sink.records = nil
		req := httptest.NewRequest(http.MethodGet, "http://internal.example/path", nil)
		rec := httptest.NewRecorder()
		rt.handleGatewayForwardHTTP(rec, req, tc.mode, "ws_1", "claude")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("mode %v status = %d, want 403", tc.mode, rec.Code)
		}
		if len(sink.records) != 1 || sink.records[0].TrustZone != tc.wantZone {
			t.Fatalf("mode %v recorded %+v, want TrustZone=%q", tc.mode, sink.records, tc.wantZone)
		}
	}
}

func TestForwardHTTPHostHeaderAndMeshHeaderHardening(t *testing.T) {
	var gotHost string
	var gotHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Enabled: true,
				EgressProxy: api.GatewayEgressProxyConfig{
					Enabled:    true,
					AllowHosts: []string{"allowed.example", "allowed.example:8080"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Route the forward transport straight to the local test server so we can
	// inspect the exact wire Host header and forwarded headers without DNS.
	upstreamAddr := upstream.Listener.Addr().String()
	rt.forwardTransport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstreamAddr)
		},
	}

	t.Run("rejects mismatched Host header", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			url  string
			host string
		}{
			{name: "different hostname", url: "http://allowed.example/v1", host: "evil.example"},
			{name: "mismatched port", url: "http://allowed.example/v1", host: "allowed.example:8080"},
			{name: "missing explicit port", url: "http://allowed.example:8080/v1", host: "allowed.example"},
			{name: "invalid Host syntax", url: "http://allowed.example/v1", host: "allowed.example:bad:port"},
			{name: "non-numeric port", url: "http://allowed.example/v1", host: "allowed.example:abc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gotHost = ""
				req := httptest.NewRequest(http.MethodGet, tc.url, nil)
				req.Host = tc.host
				rec := httptest.NewRecorder()
				rt.handleGatewayForwardHTTP(rec, req, api.GatewayMode_GATEWAY_MODE_PUBLIC, "ws_1", "claude")
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400 (body=%q)", rec.Code, rec.Body.String())
				}
				if gotHost != "" {
					t.Fatalf("upstream should not have been contacted, got Host=%q", gotHost)
				}
			})
		}
	})

	t.Run("rejects URL userinfo", func(t *testing.T) {
		gotHost = ""
		req := httptest.NewRequest(http.MethodGet, "http://user:pass@allowed.example/v1", nil)
		req.Host = "allowed.example"
		rec := httptest.NewRecorder()
		rt.handleGatewayForwardHTTP(rec, req, api.GatewayMode_GATEWAY_MODE_PUBLIC, "ws_1", "claude")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		if gotHost != "" {
			t.Fatalf("upstream should not have been contacted, got Host=%q", gotHost)
		}
	})

	t.Run("normalizes canonical Host and strips all X-Mesh-* and X-Peer-Id headers", func(t *testing.T) {
		gotHost = ""
		gotHeaders = nil
		req := httptest.NewRequest(http.MethodGet, "http://ALLOWED.EXAMPLE.:80/v1", nil)
		req.Host = "Allowed.Example:80"
		req.Header.Set("X-Mesh-Authentication", "secret-token")
		req.Header.Set("X-Mesh-Principal", "spoofed@example.com")
		req.Header.Set("X-Mesh-Custom", "spoofed")
		req.Header.Set(api.HeaderPeerID, "12D3KooWSpoof")
		req.Header.Set("X-Keep-Me", "ok")
		rec := httptest.NewRecorder()

		rt.handleGatewayForwardHTTP(rec, req, api.GatewayMode_GATEWAY_MODE_PUBLIC, "ws_1", "claude")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
		}
		if gotHost != "allowed.example" {
			t.Fatalf("upstream Host = %q, want %q", gotHost, "allowed.example")
		}
		for _, stripped := range []string{"X-Mesh-Authentication", "X-Mesh-Principal", "X-Mesh-Custom", api.HeaderPeerID} {
			if got := gotHeaders.Get(stripped); got != "" {
				t.Fatalf("header %s leaked to upstream with value %q", stripped, got)
			}
		}
		if got := gotHeaders.Get("X-Keep-Me"); got != "ok" {
			t.Fatalf("X-Keep-Me = %q, want %q", got, "ok")
		}
	})

	t.Run("preserves non-default port in canonical Host", func(t *testing.T) {
		gotHost = ""
		req := httptest.NewRequest(http.MethodGet, "http://allowed.example:8080/v1", nil)
		req.Host = "ALLOWED.EXAMPLE:8080"
		rec := httptest.NewRecorder()
		rt.handleGatewayForwardHTTP(rec, req, api.GatewayMode_GATEWAY_MODE_PUBLIC, "ws_1", "claude")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
		}
		if gotHost != "allowed.example:8080" {
			t.Fatalf("upstream Host = %q, want %q", gotHost, "allowed.example:8080")
		}
	})
}

func TestForwardProxyIPv6HostHeaderAndCanonicalHost(t *testing.T) {
	t.Run("validateForwardProxyHostHeader", func(t *testing.T) {
		cases := []struct {
			name        string
			rawHost     string
			targetHost  string
			targetPort  int
			defaultPort int
			wantErr     bool
		}{
			{
				name:        "portless IPv6 matches default HTTP port",
				rawHost:     "[::1]",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
			},
			{
				name:        "portless uppercase IPv6 matches default HTTPS port",
				rawHost:     "[2001:DB8::1]",
				targetHost:  "2001:db8::1",
				targetPort:  443,
				defaultPort: 443,
			},
			{
				name:        "IPv6 with explicit port matches non-default target port",
				rawHost:     "[::1]:8080",
				targetHost:  "::1",
				targetPort:  8080,
				defaultPort: 80,
			},
			{
				name:        "IPv6 with explicit default port matches",
				rawHost:     "[::1]:80",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
			},
			{
				name:        "portless IPv6 rejected when target port is non-default",
				rawHost:     "[::1]",
				targetHost:  "::1",
				targetPort:  8080,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "IPv6 with non-default port rejected when target port is default",
				rawHost:     "[::1]:8080",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "mismatched IPv6 rejected",
				rawHost:     "[::2]",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "unbracketed IPv6 rejected",
				rawHost:     "::1",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "bracketed hostname rejected",
				rawHost:     "[example.com]",
				targetHost:  "example.com",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "bracketed IPv4 rejected",
				rawHost:     "[127.0.0.1]",
				targetHost:  "127.0.0.1",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "empty brackets rejected",
				rawHost:     "[]",
				targetHost:  "",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
			{
				name:        "IPv6 with empty trailing port rejected",
				rawHost:     "[::1]:",
				targetHost:  "::1",
				targetPort:  80,
				defaultPort: 80,
				wantErr:     true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := validateForwardProxyHostHeader(tc.rawHost, tc.targetHost, tc.targetPort, tc.defaultPort)
				if tc.wantErr && err == nil {
					t.Fatalf("validateForwardProxyHostHeader(%q, %q, %d, %d) = nil, want error", tc.rawHost, tc.targetHost, tc.targetPort, tc.defaultPort)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("validateForwardProxyHostHeader(%q, %q, %d, %d) = %v, want nil", tc.rawHost, tc.targetHost, tc.targetPort, tc.defaultPort, err)
				}
			})
		}
	})

	t.Run("canonicalForwardProxyHost", func(t *testing.T) {
		cases := []struct {
			name        string
			host        string
			port        int
			defaultPort int
			want        string
		}{
			{name: "IPv6 default port re-bracketed", host: "::1", port: 80, defaultPort: 80, want: "[::1]"},
			{name: "IPv6 non-default port bracketed with port", host: "::1", port: 8080, defaultPort: 80, want: "[::1]:8080"},
			{name: "hostname default port", host: "allowed.example", port: 80, defaultPort: 80, want: "allowed.example"},
			{name: "hostname non-default port", host: "allowed.example", port: 8080, defaultPort: 80, want: "allowed.example:8080"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := canonicalForwardProxyHost(tc.host, tc.port, tc.defaultPort); got != tc.want {
					t.Fatalf("canonicalForwardProxyHost(%q, %d, %d) = %q, want %q", tc.host, tc.port, tc.defaultPort, got, tc.want)
				}
			})
		}
	})
}

func TestGatewayRuntimeCloseRejectsLateHotAttach(t *testing.T) {
	attachCalls := 0
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		AttachFn: func(context.Context, *api.GatewayMeshAttachRequest) (*AgentMeshNode, error) {
			attachCalls++
			return &AgentMeshNode{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	if err := rt.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	err = rt.HotAttach(context.Background(), &api.GatewayMeshAttachRequest{
		ControlPlaneUrl: "https://cp.example.com",
		BootstrapToken:  "tok",
	})
	if err != ErrGatewayClosed {
		t.Fatalf("HotAttach after Close = %v, want ErrGatewayClosed", err)
	}
	if attachCalls != 0 || rt.IsAttached() {
		t.Fatalf("attachCalls=%d IsAttached=%v after Close, want 0/false", attachCalls, rt.IsAttached())
	}
}

func TestGatewayRuntimeResolveTargetsRedirectsAndAttestedLabels(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	n, cleanupNode := startBareNode(t, ctx)
	defer cleanupNode()
	enrollUnderRoot(t, n, n)
	rNode, cleanupR := startBareNode(t, ctx)
	defer cleanupR()
	if err := n.Host.Connect(ctx, peer.AddrInfo{ID: rNode.Host.ID(), Addrs: rNode.Host.Addrs()}); err != nil {
		t.Fatalf("Connect mock router: %v", err)
	}
	n.mu.Lock()
	n.authenticatedRouters[rNode.Host.ID()] = true
	n.mu.Unlock()
	n.nodeConfig = &NodeConfigComplete{Labels: map[string]string{"compliance": "hipaa"}}
	svc := newFakeModelService("local-llm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), "m1")
	if err := n.services.Register(ctx, svc); err != nil {
		t.Fatalf("Register: %v", err)
	}

	remotePeer, err := peer.Decode("12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN")
	if err != nil {
		t.Fatalf("peer.Decode: %v", err)
	}

	rt := &GatewayRuntime{
		mesh: &meshSession{
			node: n,
			facade: &openAIFacade{
				localServices: func() []Service { return nil },
				discover:      func(context.Context) ([]*api.DiscoveredProvider, error) { return nil, nil },
				viewProviders: func(string) []modelProvider {
					return []modelProvider{
						{peerID: "", service: "local-llm"},
						{peerID: remotePeer.String(), service: "remote-llm"},
					}
				},
				verifyPeerLabels: func(context.Context, string, string, map[string]string) error { return nil },
				authorizeLocal:   func(context.Context, string, string, string) error { return nil },
			},
			transport: http.DefaultTransport,
		},
	}

	// Standing identity (no caller biscuit).
	targets, err := rt.ResolveTargets(ctx, "m1", nil, nil)
	if err != nil {
		t.Fatalf("ResolveTargets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2", len(targets))
	}
	if len(targets[0].Labels) != 0 {
		t.Fatalf("local target labels = %v, want empty attested labels (not user-editable config labels)", targets[0].Labels)
	}
	for i, tgt := range targets {
		if tgt.Client.CheckRedirect == nil {
			t.Fatalf("target[%d].Client.CheckRedirect is nil", i)
		}
		if err := tgt.Client.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
			t.Fatalf("target[%d].Client.CheckRedirect = %v, want http.ErrUseLastResponse", i, err)
		}
	}

	// meshPeerRoundTripper must refuse cross-peer URL hosts.
	mpr := targets[1].Client.Transport.(*meshPeerRoundTripper)
	badReq := httptest.NewRequest(http.MethodPost, "libp2p://12D3KooWOtherPeer/inference/x/v1/chat/completions", nil)
	if _, err := mpr.RoundTrip(badReq); err == nil || !strings.Contains(err.Error(), "cross-peer") {
		t.Fatalf("meshPeerRoundTripper cross-peer = %v, want cross-peer refusal", err)
	}

	// localHandlerRoundTripper must authorize against actual req.Method and req.URL.Path (R1-M27/T6-07).
	lhr := targets[0].Client.Transport.(*localHandlerRoundTripper)
	var seenPath string
	rt.mesh.facade.authorizeLocal = func(_ context.Context, _, _, path string) error {
		seenPath = path
		if path != "/v1/messages" {
			return fmt.Errorf("denied path %s", path)
		}
		return nil
	}
	if _, err := lhr.RoundTrip(httptest.NewRequest(http.MethodPost, "http://local-mesh/v1/chat/completions", nil)); err == nil {
		t.Fatal("expected /v1/chat/completions to be denied when authorizeLocal only allows /v1/messages")
	}
	if seenPath != "/v1/chat/completions" {
		t.Fatalf("authorizeLocal saw path %q, want /v1/chat/completions", seenPath)
	}
	resp, err := lhr.RoundTrip(httptest.NewRequest(http.MethodPost, "http://local-mesh/v1/messages", nil))
	if err != nil {
		t.Fatalf("expected /v1/messages to succeed: %v", err)
	}
	_ = resp.Body.Close()
	if seenPath != "/v1/messages" {
		t.Fatalf("authorizeLocal saw path %q, want /v1/messages", seenPath)
	}
	_ = identity.SealBiscuitForWire
}
