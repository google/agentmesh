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
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/identity"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestOperatorGuardFailsClosedWithoutPeerCreds(t *testing.T) {
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	h := withOperatorGuard(rt, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Non-socket request rejected.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/gateway/status", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-socket status = %d, want 403", rec.Code)
	}

	// 2. Socket request WITHOUT peer credentials (e.g. unsupported OS or syscall failure) MUST fail CLOSED.
	req := httptest.NewRequest(http.MethodGet, "http://localhost/gateway/status", nil)
	req = req.WithContext(context.WithValue(req.Context(), localSocketContextKey{}, true))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("socket request without peer creds status = %d, want 403 (fail closed)", rec.Code)
	}

	// 3. Socket request with creds.ok=true but pid=0 MUST fail CLOSED.
	reqZero := httptest.NewRequest(http.MethodGet, "http://localhost/gateway/status", nil)
	ctxZero := context.WithValue(reqZero.Context(), localSocketContextKey{}, true)
	ctxZero = context.WithValue(ctxZero, operatorPeerContextKey{}, operatorPeerCreds{uid: os.Getuid(), pid: 0, ok: true})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqZero.WithContext(ctxZero))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("socket request with pid=0 status = %d, want 403 (fail closed)", rec.Code)
	}

	// 4. While BeginWrapSpawn is in flight, both operator.sock AND agentmesh.sock
	// MUST fail closed so a racing child cannot bypass wrap containment before BindWrapSessionPID.
	endSpawn := rt.BeginWrapSpawn()
	defer endSpawn()
	reqSpawn := httptest.NewRequest(http.MethodGet, "http://localhost/gateway/status", nil)
	ctxSpawn := context.WithValue(reqSpawn.Context(), localSocketContextKey{}, true)
	ctxSpawn = context.WithValue(ctxSpawn, operatorPeerContextKey{}, operatorPeerCreds{uid: os.Getuid(), pid: os.Getpid(), ok: true})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqSpawn.WithContext(ctxSpawn))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator.sock during BeginWrapSpawn status = %d, want 403", rec.Code)
	}
	if !rt.isWrappedAgentRequest(reqSpawn.WithContext(ctxSpawn)) {
		t.Fatalf("isWrappedAgentRequest returned false during BeginWrapSpawn, want true (fail closed)")
	}
	endSpawn()
	if rt.isWrappedAgentRequest(reqSpawn.WithContext(ctxSpawn)) {
		t.Fatalf("isWrappedAgentRequest stayed true after endSpawn")
	}
}

func TestWrappedAgentBlockedOnAgentSocketBypass(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("peer PID inspection only supported on linux/darwin/windows")
	}
	dir, err := os.MkdirTemp("", "amgw-bypass-*")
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
	agentClient := unixHTTPClient(agentSock)

	// Bind our own PID as a wrapped agent.
	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions/"+sess.GetSessionId()+"/pid",
		&api.BindWrapSessionPIDRequest{Pid: int32(os.Getpid())}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("BindWrapSessionPID status = %d, want 204", code)
	}

	// Wrapped PID MUST NOT bypass wrap session via unauthenticated agentmesh-node.sock.
	agentClient.CloseIdleConnections()
	for _, p := range []string{"/mesh/identity", "/debug/", "/metrics"} {
		resp, err := agentClient.Get("http://localhost" + p)
		if err != nil {
			t.Fatalf("GET %s on agent.sock: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("wrapped PID GET %s on agent.sock status = %d, want 403", p, resp.StatusCode)
		}
	}
	// /v1/models without wrap token on agent.sock MUST reject wrapped PID with 401.
	resp, err := agentClient.Get("http://localhost/v1/models")
	if err != nil {
		t.Fatalf("GET /v1/models on agent.sock: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrapped PID unauthenticated GET /v1/models on agent.sock status = %d, want 401", resp.StatusCode)
	}

	// Read-only /gateway/session-status WITH the session's amw_llm_ token MUST succeed!
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+rt.BoundHTTPAddr+"/gateway/session-status", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+sess.GetLlmToken())
	stResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /gateway/session-status: %v", err)
	}
	raw, err := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if err != nil {
		t.Fatalf("read session-status: %v", err)
	}
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /gateway/session-status status = %d, want 200 (body=%s)", stResp.StatusCode, string(raw))
	}
	var scoped api.GatewayStatusResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, &scoped); err != nil {
		t.Fatalf("unmarshal session-status: %v", err)
	}
	if len(scoped.GetSessions()) != 0 || scoped.GetUiUrl() != "" {
		t.Fatalf("session-status leaked sessions or ui_url: %+v", &scoped)
	}
}

func TestWrappedAgentBlockedOnSocketOnlyEmptyTokenAndEnvoyRoutes(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("peer PID inspection only supported on linux/darwin")
	}
	dir, err := os.MkdirTemp("", "amgw-empty-tok-*")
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
	// Unix-socket-only server with empty static token (e.g. --bind-addr="" or mTLS).
	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "", agentSock, opSock, "", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer socket-only: %v", err)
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
	agentClient := unixHTTPClient(agentSock)

	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions/"+sess.GetSessionId()+"/pid",
		&api.BindWrapSessionPIDRequest{Pid: int32(os.Getpid())}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("BindWrapSessionPID status = %d, want 204", code)
	}

	agentClient.CloseIdleConnections()

	// Empty staticToken MUST NOT admit wrapped agent on agent.sock without wrap token.
	for _, p := range []string{"/v1/models", "/mcp"} {
		resp, err := agentClient.Get("http://localhost" + p)
		if err != nil {
			t.Fatalf("GET %s on agent.sock: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrapped PID unauthenticated GET %s (empty staticToken) status = %d, want 401", p, resp.StatusCode)
		}
	}

	// Envoy ext_authz / ext_proc routes MUST reject wrapped agents on agent.sock with 403.
	for _, p := range []string{"/ext_authz", "/ext_authz/check", envoy.ExtAuthzV3MethodPath, envoy.ExtAuthzV2MethodPath, envoy.ExtProcMethodPath} {
		resp, err := agentClient.Post("http://localhost"+p, "application/octet-stream", nil)
		if err != nil {
			t.Fatalf("POST %s on agent.sock: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("wrapped PID POST %s on agent.sock status = %d, want 403", p, resp.StatusCode)
		}
	}

	// Verify withGatewayAuth with empty staticToken requires verified mTLS on TCP (never open!).
	h := withGatewayAuth(rt, "", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recPlain := httptest.NewRecorder()
	h.ServeHTTP(recPlain, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/models", nil))
	if recPlain.Code != http.StatusUnauthorized {
		t.Fatalf("plain TCP with empty staticToken status = %d, want 401", recPlain.Code)
	}
	reqMTLS := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8080/v1/models", nil)
	reqMTLS.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&x509.Certificate{}}}}
	recMTLS := httptest.NewRecorder()
	h.ServeHTTP(recMTLS, reqMTLS)
	if recMTLS.Code != http.StatusOK {
		t.Fatalf("verified mTLS TCP with empty staticToken status = %d, want 200", recMTLS.Code)
	}
}

func TestForbidMeshDetachBlocksHotAttachReplacement(t *testing.T) {
	attachCalls := 0
	rt, opClient, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		AttachFn: func(ctx context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error) {
			attachCalls++
			return &AgentMeshNode{
				gatewayPolicy: &api.GatewayPolicy{
					ForbidMeshDetach: true,
					LockedMode:       api.GatewayMode_GATEWAY_MODE_MESH,
				},
			}, nil
		},
	})

	// First attach succeeds.
	var st api.GatewayStatusResponse
	code, body := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/attach",
		&api.GatewayMeshAttachRequest{ControlPlaneUrl: "https://corp-cp.example.com"}, &st)
	if code != http.StatusOK {
		t.Fatalf("first attach status = %d, want 200 (body=%s)", code, string(body))
	}
	if !rt.IsAttached() {
		t.Fatalf("expected runtime to be attached")
	}

	// Second attach attempting to swap to a rogue mesh MUST be rejected with 403!
	code, body = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/attach",
		&api.GatewayMeshAttachRequest{ControlPlaneUrl: "https://rogue-cp.example.com"}, nil)
	if code != http.StatusForbidden {
		t.Fatalf("re-attach under forbid_mesh_detach status = %d, want 403 (body=%s)", code, string(body))
	}
	if attachCalls != 1 {
		t.Fatalf("AttachFn called %d times, want 1", attachCalls)
	}
}

func TestDynamicControlPlaneGatewayPolicyPropagatesLive(t *testing.T) {
	n := &AgentMeshNode{}
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir:     t.TempDir(),
		InitialNode: n,
		NodeConfig:  &NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "both"}},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Initially BOTH mode is allowed.
	if rt.Gateway().Mode() != api.GatewayMode_GATEWAY_MODE_BOTH {
		t.Fatalf("initial mode = %v, want BOTH", rt.Gateway().Mode())
	}

	// Simulate control-plane policy sync pushing locked_mode=MESH.
	n.MeshPolicyMu.Lock()
	n.gatewayPolicy = &api.GatewayPolicy{LockedMode: api.GatewayMode_GATEWAY_MODE_MESH}
	cb := n.onGatewayPolicyChange
	n.MeshPolicyMu.Unlock()
	if cb == nil {
		t.Fatalf("expected GatewayRuntime to register onGatewayPolicyChange callback")
	}
	cb(n.GatewayPolicy())

	if rt.Gateway().Mode() != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("mode after dynamic policy lock = %v, want MESH", rt.Gateway().Mode())
	}
	if err := rt.UpdateSessionRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC}); err == nil {
		t.Fatalf("expected PUBLIC mode switch to be rejected after dynamic policy lock")
	}
}

func TestManagedWorkspaceCannotBeOverriddenWithForceAndOfflineGuardrail(t *testing.T) {
	home := t.TempDir()
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		HomeDir: home,
		NodeConfig: &NodeConfigComplete{
			Workspaces: []api.WorkspaceRule{
				{Path: "~/airgap/**", Mode: "offline"},
			},
		},
		ManagedPolicy: &api.ManagedPolicy{
			Workspaces: []api.WorkspaceRule{
				{Path: "~/corp/**", Mode: "mesh"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Root-owned managed workspace CANNOT be loosened to public even with AllowPublicOverride (--force).
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client:              "claude",
		Cwd:                 filepath.Join(home, "corp", "secret"),
		Mode:                api.GatewayMode_GATEWAY_MODE_PUBLIC,
		AllowPublicOverride: true,
	}); err == nil {
		t.Fatalf("expected managed workspace rule to block --force override to public")
	}

	// User OFFLINE workspace blocks override to public without --force.
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    filepath.Join(home, "airgap", "repo"),
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}); err == nil {
		t.Fatalf("expected user offline workspace to block override without --force")
	}
}

func TestOAuthPassthroughPreservesBearerWithMeshAttached(t *testing.T) {
	var gotAuth, gotAPIKey string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("x-api-key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`))
	}))
	t.Cleanup(upstream.Close)

	// Attach a mesh node alongside a public auth=passthrough Anthropic provider.
	n := &AgentMeshNode{}
	_, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		InitialNode: n,
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "both",
				Providers: []api.GatewayProviderConfig{{
					Name:         "anthropic",
					Protocol:     api.GatewayProtocolAnthropic,
					TrustZone:    api.TrustZonePublic,
					BaseURL:      upstream.URL,
					Auth:         api.GatewayAuthPassthrough,
					DefaultModel: "claude-sonnet-4-6",
					Models:       []string{"claude-sonnet-4-6"},
				}},
			},
		},
	})

	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}

	// Send wrap token in X-Mesh-Authentication AND a 3-segment OAuth JWT in Authorization: Bearer ...
	oauthJWT := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjbGF1ZGUtb2F1dGgifQ.c2lnbmF0dXJl"
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/v1/messages",
		strings.NewReader(`{"model":"anthropic:claude-sonnet-4-6","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+sess.GetLlmToken())
	req.Header.Set("Authorization", "Bearer "+oauthJWT)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/messages: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("oauth-passthrough with mesh attached status = %d, want 200 (body=%s)", resp.StatusCode, string(raw))
	}
	if gotAuth != "Bearer "+oauthJWT {
		t.Fatalf("upstream Authorization = %q, want %q", gotAuth, "Bearer "+oauthJWT)
	}
	if gotAPIKey != "" {
		t.Fatalf("upstream x-api-key = %q, want empty when Bearer OAuth passthrough used", gotAPIKey)
	}
}

func TestGatewayUIHandoffSingleUseAndStrictOrigin(t *testing.T) {
	_, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{})

	var uiSess api.GatewayUISessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/ui-session", nil, &uiSess)
	if code != http.StatusOK {
		t.Fatalf("POST /gateway/ui-session status = %d", code)
	}

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	firstResp, err := noRedirect.Get(uiSess.GetUrl())
	if err != nil {
		t.Fatalf("first handoff: %v", err)
	}
	_ = firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("first handoff status = %d, want 303", firstResp.StatusCode)
	}
	var opCookie *http.Cookie
	for _, c := range firstResp.Cookies() {
		if c.Name == uiSessionCookieName {
			opCookie = c
		}
	}
	if opCookie == nil || opCookie.Value == uiSess.GetToken() {
		t.Fatalf("expected distinct session cookie value, got %+v", opCookie)
	}

	// Replaying the same ?op_token= a second time MUST fail with 401!
	replayResp, err := noRedirect.Get(uiSess.GetUrl())
	if err != nil {
		t.Fatalf("replay handoff: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed ?op_token= status = %d, want 401", replayResp.StatusCode)
	}

	// GET /ui must emit per-request CSP nonce without 'unsafe-inline'.
	uiReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/ui", nil)
	if err != nil {
		t.Fatalf("new GET /ui: %v", err)
	}
	uiReq.AddCookie(opCookie)
	uiResp, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatalf("GET /ui: %v", err)
	}
	_ = uiResp.Body.Close()
	csp := uiResp.Header.Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "'nonce-") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if uiResp.Header.Get("Cache-Control") != "no-store" || uiResp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers: cache-control=%q referrer-policy=%q",
			uiResp.Header.Get("Cache-Control"), uiResp.Header.Get("Referrer-Policy"))
	}

	// POST /ui/api/route with MISSING Origin header MUST be rejected (403).
	noOriginReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/ui/api/route", strings.NewReader(`{"mode":"GATEWAY_MODE_OFFLINE"}`))
	if err != nil {
		t.Fatalf("new noOriginReq: %v", err)
	}
	noOriginReq.AddCookie(opCookie)
	noOriginResp, err := http.DefaultClient.Do(noOriginReq)
	if err != nil {
		t.Fatalf("POST missing Origin: %v", err)
	}
	_ = noOriginResp.Body.Close()
	if noOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing Origin status = %d, want 403", noOriginResp.StatusCode)
	}

	// POST /ui/api/route with mismatched scheme (https on plain http) MUST be rejected (403).
	wrongSchemeReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, httpBase+"/ui/api/route", strings.NewReader(`{"mode":"GATEWAY_MODE_OFFLINE"}`))
	if err != nil {
		t.Fatalf("new wrongSchemeReq: %v", err)
	}
	wrongSchemeReq.AddCookie(opCookie)
	wrongSchemeReq.Header.Set("Origin", strings.Replace(httpBase, "http://", "https://", 1))
	wrongSchemeResp, err := http.DefaultClient.Do(wrongSchemeReq)
	if err != nil {
		t.Fatalf("POST wrong scheme Origin: %v", err)
	}
	_ = wrongSchemeResp.Body.Close()
	if wrongSchemeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched scheme Origin status = %d, want 403", wrongSchemeResp.StatusCode)
	}
}

func TestLoopbackHostCheckHardened(t *testing.T) {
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
		{"empty host rejected", "", "/ui", http.StatusForbidden},
		{"ext_authz dotdot traversal rejected", "evil.example:8080", "/ext_authz/../ui", http.StatusForbidden},
		{"unknown envoy.service prefix rejected", "evil.example:8080", "/envoy.service.other/Foo", http.StatusForbidden},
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

func TestGatewayMCPScrubsTopologyAndProtoJSON(t *testing.T) {
	rt, opClient, httpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		InitialNode: &AgentMeshNode{},
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "both"},
		},
	})
	// Create a second session whose cwd must NOT leak to a public session's MCP status.
	var otherSess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "codex",
		Cwd:    "/home/alice/top-secret-project",
	}, &otherSess)
	if code != http.StatusOK {
		t.Fatalf("create other session: %d", code)
	}

	var pubSess api.CreateWrapSessionResponse
	code, _ = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client: "claude",
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}, &pubSess)
	if code != http.StatusOK {
		t.Fatalf("create pub session: %d", code)
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0"}, nil)
	httpClient := &http.Client{
		Transport: &authHeaderTransport{base: http.DefaultTransport, token: pubSess.GetLlmToken()},
	}
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   httpBase + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	statusRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_gateway_status"})
	if err != nil {
		t.Fatalf("get_gateway_status: %v", err)
	}
	txt := statusRes.Content[0].(*mcp.TextContent).Text
	for _, forbidden := range []string{"top-secret-project", "mesh_attached", "ui_url", rt.BoundHTTPAddr} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("public MCP get_gateway_status leaked %q: %s", forbidden, txt)
		}
	}

	modelsRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_inference_providers"})
	if err != nil {
		t.Fatalf("list_inference_providers: %v", err)
	}
	var vis api.GatewayVisibleModelsResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal([]byte(modelsRes.Content[0].(*mcp.TextContent).Text), &vis); err != nil {
		t.Fatalf("list_inference_providers did not return strict api.GatewayVisibleModelsResponse protojson: %v", err)
	}
	if vis.GetMode() != api.GatewayMode_GATEWAY_MODE_PUBLIC {
		t.Fatalf("visible models mode = %v, want PUBLIC", vis.GetMode())
	}
}

func TestGatewayProxyHardenedAllowListAndHeaderScrubbing(t *testing.T) {
	// Portless allowlist entry MUST only allow defaultPort, not arbitrary ports.
	if !isLocalHostAllowed("api.github.com", 443, 443, []string{"api.github.com"}) {
		t.Errorf("expected api.github.com:443 allowed with defaultPort 443")
	}
	if isLocalHostAllowed("api.github.com", 8080, 443, []string{"api.github.com"}) {
		t.Errorf("portless entry api.github.com must NOT allow port 8080")
	}
	if !isLocalHostAllowed("sub.example.com", 443, 443, []string{"*.example.com"}) {
		t.Errorf("expected sub.example.com allowed by *.example.com")
	}
	if isLocalHostAllowed("example.com", 443, 443, []string{"*.example.com"}) {
		t.Errorf("apex example.com must NOT match *.example.com")
	}

	// Verify stripProxyAndMeshHeaders removes mesh headers and RFC 9110 hop-by-hop headers.
	h := http.Header{
		"Connection":                 []string{"keep-alive, X-Custom-Hop"},
		"X-Custom-Hop":               []string{"secret"},
		"Proxy-Connection":           []string{"keep-alive"},
		api.HeaderMeshAuthentication: []string{"Bearer tok"},
		api.HeaderMeshBiscuit:        []string{"biscuit"},
		api.HeaderMeshRequiredLabels: []string{"region=eu"},
		"X-Keep":                     []string{"ok"},
	}
	stripProxyAndMeshHeaders(h)
	for _, gone := range []string{"Connection", "X-Custom-Hop", "Proxy-Connection", api.HeaderMeshAuthentication, api.HeaderMeshBiscuit, api.HeaderMeshRequiredLabels} {
		if h.Get(gone) != "" {
			t.Errorf("header %q was not stripped", gone)
		}
	}
	if h.Get("X-Keep") != "ok" {
		t.Errorf("non-hop header X-Keep was stripped")
	}

	// Verify locked_mode=OFFLINE blocks proxy CONNECT even for a PUBLIC wrap session!
	rt, opClient, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "public",
				EgressProxy: api.GatewayEgressProxyConfig{
					Enabled:    true,
					AllowHosts: []string{"allowed.example.com:443"},
				},
			},
		},
	})
	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client:      "claude",
		EnableProxy: true,
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	rt.SetManagedPolicy(&api.ManagedPolicy{LockedMode: "offline"})

	conn, err := net.DialTimeout("tcp", rt.BoundHTTPAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	proxyBasic := base64.StdEncoding.EncodeToString([]byte("agentmesh:" + sess.GetProxyToken()))
	if _, err := fmt.Fprintf(conn, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", proxyBasic); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("CONNECT under locked_mode=OFFLINE got %q, want 403", strings.TrimSpace(statusLine))
	}
}

func TestGatewayBothModeEgressFailsClosedWhenMeshDisconnected(t *testing.T) {
	// Attached mesh node with zero connected routers in BOTH mode MUST fail
	// closed with 503 rather than falling back to local public allow_hosts.
	rt, opClient, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		InitialNode: &AgentMeshNode{},
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "both",
				EgressProxy: api.GatewayEgressProxyConfig{
					Enabled:    true,
					AllowHosts: []string{"allowed.example.com:443", "allowed.example.com:80"},
				},
			},
		},
	})
	var sess api.CreateWrapSessionResponse
	code, _ := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/sessions", &api.CreateWrapSessionRequest{
		Client:      "claude",
		Mode:        api.GatewayMode_GATEWAY_MODE_BOTH,
		EnableProxy: true,
	}, &sess)
	if code != http.StatusOK {
		t.Fatalf("CreateWrapSession status = %d", code)
	}
	proxyBasic := base64.StdEncoding.EncodeToString([]byte("agentmesh:" + sess.GetProxyToken()))

	sendRaw := func(rawReq string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", rt.BoundHTTPAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write proxy request: %v", err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read proxy response: %v", err)
		}
		return strings.TrimSpace(line)
	}

	gotConnect := sendRaw(fmt.Sprintf("CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", proxyBasic))
	if !strings.Contains(gotConnect, "503") {
		t.Fatalf("CONNECT in BOTH mode while mesh disconnected got %q, want 503 (fail closed)", gotConnect)
	}

	gotForward := sendRaw(fmt.Sprintf("GET http://allowed.example.com/test HTTP/1.1\r\nHost: allowed.example.com\r\nProxy-Authorization: Basic %s\r\n\r\n", proxyBasic))
	if !strings.Contains(gotForward, "503") {
		t.Fatalf("forward HTTP in BOTH mode while mesh disconnected got %q, want 503 (fail closed)", gotForward)
	}
}

func TestLoadManagedPolicyRejectsNonRootAndSymlink(t *testing.T) {
	// Missing managed-policy.yaml inside a world-writable / non-root directory
	// (e.g. Kubernetes ConfigMap volume mounted at /etc/agentmesh with mode 0777)
	// must return (nil, nil) instead of failing startup.
	worldDir := t.TempDir()
	if err := os.Chmod(worldDir, 0o777); err != nil {
		t.Fatalf("chmod worldDir: %v", err)
	}
	if mp, err := LoadManagedPolicy(filepath.Join(worldDir, "managed-policy.yaml")); err != nil || mp != nil {
		t.Fatalf("missing managed policy in 0777 dir = (%v, %v), want (nil, nil)", mp, err)
	}

	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		p := filepath.Join(dir, "managed-policy.yaml")
		if err := os.WriteFile(p, []byte("locked_mode: mesh\n"), 0644); err != nil {
			t.Fatalf("write temp policy: %v", err)
		}
		if os.Geteuid() != 0 {
			if _, err := LoadManagedPolicy(p); err == nil {
				t.Fatalf("expected non-root managed policy file %s to be rejected", p)
			}
		}
		link := filepath.Join(dir, "link.yaml")
		if err := os.Symlink(p, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadManagedPolicy(link); err == nil {
			t.Fatalf("expected symlink managed policy %s to be rejected", link)
		}
	}

	// Pure ParseManagedPolicy validation tests.
	if mp, err := ParseManagedPolicy([]byte("locked_mode: mesh\nallowed_modes:\n  - mesh\n  - offline\nworkspaces:\n  - path: ~/corp/**\n    mode: mesh\n    preference: mesh-first\n"), "test"); err != nil {
		t.Fatalf("valid ParseManagedPolicy failed: %v", err)
	} else if mp.LockedMode != "mesh" {
		t.Fatalf("locked_mode = %q, want mesh", mp.LockedMode)
	}
	if _, err := ParseManagedPolicy([]byte("allowed_modes:\n  - \"\"\n"), "test"); err == nil {
		t.Fatalf("expected empty allowed_modes entry to be rejected")
	}
	if _, err := ParseManagedPolicy([]byte("workspaces:\n  - path: ~/x\n    mode: mesh\n    preference: bogus\n"), "test"); err == nil {
		t.Fatalf("expected invalid workspace preference to be rejected")
	}
	if _, err := ParseManagedPolicy([]byte("version: v999\nlocked_mode: mesh\n"), "test"); err == nil {
		t.Fatalf("expected unsupported managed policy version v999 to be rejected")
	}
	if _, err := ParseManagedPolicy([]byte("control_plane_url: ftp://bad.example.com\n"), "test"); err == nil {
		t.Fatalf("expected non-http(s) control_plane_url to be rejected")
	}
}

func TestManagedControlPlaneURLAndWorkspaceMeshEnforcement(t *testing.T) {
	home := t.TempDir()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.SaveControlPlaneURL("https://corp.example.com"); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}

	rt, opClient, _, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		HomeDir: home,
		Store:   store,
		ManagedPolicy: &api.ManagedPolicy{
			Version:         api.NodeConfigVersionV1Alpha1,
			ControlPlaneURL: "https://corp.example.com",
			Workspaces: []api.WorkspaceRule{
				{Path: "~/work/**", Mode: "mesh", Mesh: "corp.example.com"},
			},
		},
		AttachFn: func(_ context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error) {
			return &AgentMeshNode{Store: store}, nil
		},
	})

	// 1. HotAttach to a rogue control plane MUST fail with 403.
	code, body := doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/attach",
		&api.GatewayMeshAttachRequest{ControlPlaneUrl: "https://rogue.example.com"}, nil)
	if code != http.StatusForbidden {
		t.Fatalf("HotAttach to rogue CP status = %d, want 403 (body=%s)", code, string(body))
	}

	// 2. Workspace with mesh: corp.example.com MUST reject wrap session while detached.
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    filepath.Join(home, "work", "payments"),
	}); err == nil {
		t.Fatalf("expected workspace mesh binding to fail when detached")
	}

	// 3. HotAttach to the mandated control plane succeeds, then workspace wrap succeeds.
	var st api.GatewayStatusResponse
	code, body = doProtoJSON(t, opClient, http.MethodPost, "http://localhost/gateway/mesh/attach",
		&api.GatewayMeshAttachRequest{ControlPlaneUrl: "https://corp.example.com"}, &st)
	if code != http.StatusOK {
		t.Fatalf("HotAttach to mandated CP status = %d, want 200 (body=%s)", code, string(body))
	}
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Cwd:    filepath.Join(home, "work", "payments"),
	}); err != nil {
		t.Fatalf("CreateWrapSession after attaching mandated mesh failed: %v", err)
	}
}

func TestLocalHandlerRoundTripperEarlyCloseAndAbortPanic(t *testing.T) {
	t.Run("early body close unblocks handler without goroutine leak", func(t *testing.T) {
		done := make(chan struct{})
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(done)
			w.Header().Set("X-Test", "1")
			w.WriteHeader(http.StatusOK)
			for range 1000 {
				if _, err := w.Write([]byte("chunk\n")); err != nil {
					return
				}
			}
		})
		req := httptest.NewRequest(http.MethodGet, "http://local-mesh/stream", nil)
		resp, err := runLocalHandlerRoundTrip(req, handler, "peer1", nil)
		if err != nil {
			t.Fatalf("runLocalHandlerRoundTrip: %v", err)
		}
		if resp.Header.Get("X-Test") != "1" {
			t.Fatalf("missing snapshot header X-Test")
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("resp.Body.Close: %v", err)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("handler goroutine leaked after early Body.Close")
		}
	})

	t.Run("http.ErrAbortHandler panic is recovered cleanly", func(t *testing.T) {
		var closed sync.WaitGroup
		closed.Add(1)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic(http.ErrAbortHandler)
		})
		req := httptest.NewRequest(http.MethodGet, "http://local-mesh/abort", nil)
		_, err := runLocalHandlerRoundTrip(req, handler, "peer1", func() { closed.Done() })
		if err == nil {
			t.Fatalf("expected error from aborted handler")
		}
		closed.Wait()
	})
}

func TestGatewayMetricsIncludeStateGauges(t *testing.T) {
	_, _, httpBase, staticTok := startTestGatewayServer(t, GatewayRuntimeOptions{})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpBase+"/metrics", nil)
	if err != nil {
		t.Fatalf("new /metrics request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+staticTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", resp.StatusCode)
	}
	body := string(raw)
	for _, metric := range []string{
		"agentmesh_gateway_mesh_attached",
		"agentmesh_gateway_wrap_sessions",
		"agentmesh_gateway_wrapped_pids",
		"agentmesh_gateway_ui_sessions",
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("/metrics missing expected gateway state gauge %q", metric)
		}
	}
}

func TestGatewayMCPPropagatesRequiredLabelsAndMDMFloor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 1. Conflicting X-Mesh-Required-Labels vs call_remote_tool required_labels fails closed.
	provider, cleanupProvider := startBareNode(t, ctx)
	defer cleanupProvider()
	caller, cleanupCaller := startBareNode(t, ctx)
	defer cleanupCaller()
	enrollUnderRoot(t, provider, caller)

	_, _, err := caller.handleCallRemoteToolWithLabels(ctx, &mcp.CallToolRequest{}, CallRemoteToolParams{
		PeerID:         provider.Host.ID().String(),
		ToolName:       "mcp://svc/tool",
		RequiredLabels: "region=us",
	}, map[string]string{"region": "eu"})
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("handleCallRemoteToolWithLabels(conflict) = %v, want conflict error", err)
	}

	// 2. GatewayRuntime.SetManagedPolicy propagates mandatory_egress_floor into attached node.
	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{HomeDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	rt.AttachNode(caller, api.GatewayMode_GATEWAY_MODE_BOTH)
	rt.SetManagedPolicy(&api.ManagedPolicy{
		MandatoryEgressFloor: map[string]string{"residency": "eu"},
	})
	floor, fErr := caller.effectiveEgressFloor()
	if fErr != nil || floor["residency"] != "eu" {
		t.Fatalf("attached node effectiveEgressFloor = (%v, %v), want residency=eu", floor, fErr)
	}
}

func TestGatewayRejectsMeshBiscuitBypassForLocalRoutesAndProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Paid local provider that must NEVER be reached using a foreign mcp:// Biscuit.
	localPaidHit := false
	paidSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localPaidHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer paidSrv.Close()

	t.Setenv("TEST_PAID_LOCAL_KEY", "sk-operator-paid-secret")
	rt, _, tcpBase, _ := startTestGatewayServer(t, GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "both",
				Providers: []api.GatewayProviderConfig{
					{
						Name:      "paid-local",
						Protocol:  "openai-chat",
						TrustZone: "public",
						BaseURL:   paidSrv.URL,
						APIKeyEnv: "TEST_PAID_LOCAL_KEY",
						Models:    []string{"gpt-4o"},
					},
				},
				EgressProxy: api.GatewayEgressProxyConfig{
					Enabled:    true,
					AllowHosts: []string{"allowed.example.com:443"},
				},
			},
		},
	})

	node, cleanupNode := startBareNode(t, ctx)
	defer cleanupNode()
	enrollUnderRoot(t, node, node)
	rt.AttachNode(node, api.GatewayMode_GATEWAY_MODE_BOTH)

	nodeTok, err := node.Store.LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	foreignBiscuit, err := identity.AttenuateBiscuit(nodeTok, &api.TaskAuthorizationRule{
		Name:  "mcp-only",
		Rules: []*api.TaskRule{{AllowedServices: []string{"mcp://unrelated-echo"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit: %v", err)
	}
	foreignB64 := base64.StdEncoding.EncodeToString(foreignBiscuit)

	// 1. /gateway/session-stats must reject mesh-only Biscuit (403).
	statsReq, _ := http.NewRequest(http.MethodGet, tcpBase+"/gateway/session-stats", nil)
	statsReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
	statsResp, err := http.DefaultClient.Do(statsReq)
	if err != nil {
		t.Fatalf("GET /gateway/session-stats: %v", err)
	}
	_ = statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("/gateway/session-stats with foreign Biscuit = %d, want 403", statsResp.StatusCode)
	}

	// 2. /mcp must accept a valid mesh Biscuit (reached MCP handler rather than 403 auth refusal).
	mcpReq, _ := http.NewRequest(http.MethodPost, tcpBase+"/mcp", strings.NewReader(`{}`))
	mcpReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode == http.StatusUnauthorized || mcpResp.StatusCode == http.StatusForbidden {
		t.Fatalf("POST /mcp with valid Biscuit = %d, want non-401/403 (mesh Biscuit must be accepted on /mcp)", mcpResp.StatusCode)
	}

	// 3. Forward proxy CONNECT with an unrelated mcp-only Biscuit must be refused (403),
	// while an unrecognized token gets 407 Proxy Authentication Required.
	tcpHost := strings.TrimPrefix(tcpBase, "http://")
	conn, err := net.DialTimeout("tcp", tcpHost, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial tcpBase: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", foreignB64)
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("Read proxy response: %v", err)
	}
	if !strings.Contains(statusLine, "403") && !strings.Contains(statusLine, "404") {
		t.Fatalf("CONNECT with mcp-only Biscuit = %q, want 403 or 404", statusLine)
	}

	conn2, err := net.DialTimeout("tcp", tcpHost, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial tcpBase: %v", err)
	}
	defer func() { _ = conn2.Close() }()
	_, _ = fmt.Fprintf(conn2, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: Bearer invalid-token\r\n\r\n")
	statusLine2, err := bufio.NewReader(conn2).ReadString('\n')
	if err != nil {
		t.Fatalf("Read proxy response 2: %v", err)
	}
	if !strings.Contains(statusLine2, "407") {
		t.Fatalf("CONNECT with invalid token = %q, want 407", statusLine2)
	}

	// 4. /v1/chat/completions with mesh-only Biscuit must force MESH mode and never hit local paid provider.
	llmReq, _ := http.NewRequest(http.MethodPost, tcpBase+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	llmReq.Header.Set("Content-Type", "application/json")
	llmReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
	llmResp, err := http.DefaultClient.Do(llmReq)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	_ = llmResp.Body.Close()
	if llmResp.StatusCode == http.StatusOK || localPaidHit {
		t.Fatalf("mesh-only Biscuit reached local paid provider (status=%d, localPaidHit=%v)", llmResp.StatusCode, localPaidHit)
	}

	// 5. Unmatched path must return 404 rather than falling through to MCP handler.
	notFoundReq, _ := http.NewRequest(http.MethodPost, tcpBase+"/anything-unmatched", strings.NewReader(`{}`))
	notFoundReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
	notFoundResp, err := http.DefaultClient.Do(notFoundReq)
	if err != nil {
		t.Fatalf("POST /anything-unmatched: %v", err)
	}
	_ = notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /anything-unmatched = %d, want 404", notFoundResp.StatusCode)
	}

	// 6. Switching daemon to OFFLINE or PUBLIC mode must reject mesh-only Biscuit
	// on /mcp, /v1/*, and CONNECT (consistent with /mesh/*; Defect #10).
	for _, blockedMode := range []api.GatewayMode{
		api.GatewayMode_GATEWAY_MODE_OFFLINE,
		api.GatewayMode_GATEWAY_MODE_PUBLIC,
	} {
		modeName := api.GatewayModeString(blockedMode)
		if err := rt.gateway.SetRoute(&api.SetGatewayRouteRequest{Mode: blockedMode}); err != nil {
			t.Fatalf("SetRoute(%s): %v", modeName, err)
		}
		modeLLMReq, _ := http.NewRequest(http.MethodPost, tcpBase+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
		modeLLMReq.Header.Set("Content-Type", "application/json")
		modeLLMReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
		modeLLMResp, err := http.DefaultClient.Do(modeLLMReq)
		if err != nil {
			t.Fatalf("POST /v1/chat/completions (%s): %v", modeName, err)
		}
		_ = modeLLMResp.Body.Close()
		if modeLLMResp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /v1/chat/completions in %s mode with mesh Biscuit = %d, want 403", modeName, modeLLMResp.StatusCode)
		}

		modeMCPReq, _ := http.NewRequest(http.MethodPost, tcpBase+"/mcp", strings.NewReader(`{}`))
		modeMCPReq.Header.Set(api.HeaderMeshBiscuit, foreignB64)
		modeMCPResp, err := http.DefaultClient.Do(modeMCPReq)
		if err != nil {
			t.Fatalf("POST /mcp (%s): %v", modeName, err)
		}
		_ = modeMCPResp.Body.Close()
		if modeMCPResp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /mcp in %s mode with mesh Biscuit = %d, want 403", modeName, modeMCPResp.StatusCode)
		}

		connMode, err := net.DialTimeout("tcp", tcpHost, 2*time.Second)
		if err != nil {
			t.Fatalf("Dial tcpBase (%s): %v", modeName, err)
		}
		_, _ = fmt.Fprintf(connMode, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", foreignB64)
		statusLineMode, err := bufio.NewReader(connMode).ReadString('\n')
		_ = connMode.Close()
		if err != nil {
			t.Fatalf("Read proxy response (%s): %v", modeName, err)
		}
		if !strings.Contains(statusLineMode, "403") {
			t.Fatalf("CONNECT in %s mode with mesh Biscuit = %q, want 403", modeName, statusLineMode)
		}
	}
}
