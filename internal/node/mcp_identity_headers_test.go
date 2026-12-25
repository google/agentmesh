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
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-msgio"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"
)

func generateTestPeerID(t *testing.T) peer.ID {
	t.Helper()
	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("IDFromPrivateKey: %v", err)
	}
	return pid
}

func mockOKTransport(captured *http.Header) http.RoundTripper {
	return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		*captured = r.Header.Clone()
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		return rec.Result(), nil
	})
}

func assertIdentityHeadersPresent(t *testing.T, got http.Header, wantPrincipal, wantActorNode, wantPeerID string) {
	t.Helper()
	for k, want := range map[string]string{
		api.HeaderMeshPrincipal: wantPrincipal,
		api.HeaderMeshActorNode: wantActorNode,
		api.HeaderPeerID:        wantPeerID,
	} {
		if v := got.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
}

func assertIdentityHeadersStripped(t *testing.T, got http.Header) {
	t.Helper()
	for _, k := range []string{api.HeaderMeshPrincipal, api.HeaderMeshActorNode, api.HeaderMeshOrigin, api.HeaderPeerID} {
		if v := got.Get(k); v != "" {
			t.Errorf("external backend saw %s = %q, want empty", k, v)
		}
	}
}

func TestPopulateVerifiedIdentityHeaders(t *testing.T) {
	remotePeer := generateTestPeerID(t)

	t.Run("full claims", func(t *testing.T) {
		claims := &identity.VerifiedBiscuitClaims{
			User:            "alice@example.com",
			Email:           "alice@example.com",
			Roles:           []string{"developer", "operator"},
			Labels:          map[string]string{"env": "prod", "region": "us-central1"},
			Claims:          map[string][]string{"dept": {"platform"}, "tier": {"gold"}},
			ActorNodePeerID: generateTestPeerID(t).String(),
			TaskRules: []*api.TaskAuthorizationRule{
				{Name: "tasks/code-review"},
			},
		}

		h := make(http.Header)
		populateVerifiedIdentityHeaders(h, remotePeer, claims)

		assertIdentityHeadersPresent(t, h, "alice@example.com", claims.ActorNodePeerID, remotePeer.String())
		if got := h.Get(api.HeaderMeshOrigin); got != api.MeshOriginRemote {
			t.Errorf("%s = %q, want %q", api.HeaderMeshOrigin, got, api.MeshOriginRemote)
		}
		if got := h.Get(api.HeaderMeshRoles); got != "developer,operator" {
			t.Errorf("%s = %q, want developer,operator", api.HeaderMeshRoles, got)
		}
		if got := h.Get(api.HeaderMeshTask); got != "tasks/code-review" {
			t.Errorf("%s = %q, want tasks/code-review", api.HeaderMeshTask, got)
		}
		if got := h.Get(api.HeaderMeshLabels); !strings.Contains(got, "env=prod") || !strings.Contains(got, "region=us-central1") {
			t.Errorf("%s = %q, want env=prod,region=us-central1", api.HeaderMeshLabels, got)
		}
		if got := h.Get(api.HeaderMeshClaims); !strings.Contains(got, "dept=platform") || !strings.Contains(got, "tier=gold") {
			t.Errorf("%s = %q, want dept=platform,tier=gold", api.HeaderMeshClaims, got)
		}
	})

	t.Run("nil claims handled safely", func(t *testing.T) {
		h := make(http.Header)
		populateVerifiedIdentityHeaders(h, remotePeer, nil)

		if got := h.Get(api.HeaderPeerID); got != remotePeer.String() {
			t.Errorf("%s = %q, want %q", api.HeaderPeerID, got, remotePeer.String())
		}
		if got := h.Get(api.HeaderMeshOrigin); got != api.MeshOriginRemote {
			t.Errorf("%s = %q, want %q", api.HeaderMeshOrigin, got, api.MeshOriginRemote)
		}
		if got := h.Get(api.HeaderMeshPrincipal); got != "" {
			t.Errorf("%s = %q, want empty", api.HeaderMeshPrincipal, got)
		}
		if got := h.Get(api.HeaderMeshActorNode); got != "" {
			t.Errorf("%s = %q, want empty", api.HeaderMeshActorNode, got)
		}
	})

	t.Run("actorNode fallback to NodePeerID then remotePeer", func(t *testing.T) {
		claims := &identity.VerifiedBiscuitClaims{
			NodePeerID: generateTestPeerID(t).String(),
		}
		h := make(http.Header)
		populateVerifiedIdentityHeaders(h, remotePeer, claims)
		if got := h.Get(api.HeaderMeshActorNode); got != claims.NodePeerID {
			t.Errorf("%s = %q, want %q", api.HeaderMeshActorNode, got, claims.NodePeerID)
		}

		claims.NodePeerID = ""
		h = make(http.Header)
		populateVerifiedIdentityHeaders(h, remotePeer, claims)
		if got := h.Get(api.HeaderMeshActorNode); got != remotePeer.String() {
			t.Errorf("%s = %q, want %q", api.HeaderMeshActorNode, got, remotePeer.String())
		}
	})
}

func TestStripMeshIdentityHeaders(t *testing.T) {
	h := make(http.Header)
	h.Set("X-Mesh-Principal", "forged-principal")
	h.Set("x-mesh-roles", "forged-role")
	h.Add("X-Mesh-Roles", "forged-role-2")
	h.Set("X-MESH-CLAIMS", "forged-claim")
	h.Set("X-Mesh-Labels", "forged-label")
	h.Set("X-Mesh-Actor-Node", "forged-node")
	h.Set("X-Mesh-Task", "forged-task")
	h.Set("X-Peer-Id", "forged-peer")
	h.Add("x-peer-id", "forged-peer-2")
	// Non-canonical map keys inserted directly (bypassing textproto canonicalization).
	h["x-mesh-custom"] = []string{"val1", "val2"}
	h["X-PEER-ID"] = []string{"raw-peer-1", "raw-peer-2"}
	h.Set("Content-Type", "application/json")
	h.Set("Authorization", "Bearer valid-token")

	stripMeshIdentityHeaders(h)

	for name := range h {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-mesh-") || strings.EqualFold(name, api.HeaderPeerID) {
			t.Errorf("header %q was not stripped by stripMeshIdentityHeaders", name)
		}
	}
	if got := h.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := h.Get("Authorization"); got != "Bearer valid-token" {
		t.Errorf("Authorization = %q, want Bearer valid-token", got)
	}
}

func TestReverseProxy_PrivacyBoundary(t *testing.T) {
	for _, tc := range []struct {
		name           string
		targetURL      string
		forwardContext bool
		wantHeaders    bool
	}{
		{name: "loopback backend forwards identity headers by default", targetURL: "http://127.0.0.1:8080/mcp", forwardContext: false, wantHeaders: true},
		{name: "external backend strips identity headers by default", targetURL: "http://external.example.com/mcp", forwardContext: false, wantHeaders: false},
		{name: "external backend with forward_context=true delivers identity headers", targetURL: "http://external.example.com/mcp", forwardContext: true, wantHeaders: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var receivedHeaders http.Header
			proxy, err := newReverseProxy(tc.targetURL, tc.forwardContext)
			if err != nil {
				t.Fatalf("newReverseProxy: %v", err)
			}
			proxy.Transport = mockOKTransport(&receivedHeaders)

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set(api.HeaderMeshPrincipal, "alice")
			req.Header.Set(api.HeaderMeshActorNode, "12D3KooWActor")
			req.Header.Set(api.HeaderPeerID, "12D3KooWPeer")

			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if tc.wantHeaders {
				assertIdentityHeadersPresent(t, receivedHeaders, "alice", "12D3KooWActor", "12D3KooWPeer")
			} else {
				assertIdentityHeadersStripped(t, receivedHeaders)
			}
		})
	}
}

func TestMCPService_BackendTransportForStream_PrivacyBoundary(t *testing.T) {
	remotePeer := generateTestPeerID(t)
	actorNode := generateTestPeerID(t).String()

	reqCtx := RequestContext{
		PeerID: remotePeer,
		CallerClaims: &identity.VerifiedBiscuitClaims{
			User:            "bob@example.com",
			Email:           "bob@example.com",
			Roles:           []string{"developer"},
			ActorNodePeerID: actorNode,
			TaskRules: []*api.TaskAuthorizationRule{
				{Name: "tasks/execute-tool"},
			},
		},
	}

	authFile := filepath.Join(t.TempDir(), "backend-token")
	if err := os.WriteFile(authFile, []byte("secret-backend-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		targetURL      string
		targetAuthPath string
		forwardContext bool
		probeOnly      bool
		wantHeaders    bool
		wantAuth       string
	}{
		{
			name:        "loopback backend attaches verified identity headers",
			targetURL:   "http://127.0.0.1:9090/mcp",
			wantHeaders: true,
		},
		{
			name:           "external backend without forward_context does not attach identity headers (no auth)",
			targetURL:      "http://external-mcp.example.com/mcp",
			forwardContext: false,
			wantHeaders:    false,
		},
		{
			name:           "external backend without forward_context does not attach identity headers (with target_auth_path)",
			targetURL:      "http://external-mcp.example.com/mcp",
			targetAuthPath: authFile,
			forwardContext: false,
			wantHeaders:    false,
			wantAuth:       "Bearer secret-backend-token",
		},
		{
			name:           "external backend with forward_context=true attaches verified identity headers",
			targetURL:      "http://external-mcp.example.com/mcp",
			forwardContext: true,
			wantHeaders:    true,
		},
		{
			name:        "discovery probe without caller context sends no identity headers",
			targetURL:   "http://127.0.0.1:9090/mcp",
			probeOnly:   true,
			wantHeaders: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var receivedHeaders http.Header
			targetURL := tc.targetURL
			if tc.targetAuthPath != "" {
				var err error
				targetURL, err = withBackendAuthFile(targetURL, tc.targetAuthPath)
				if err != nil {
					t.Fatalf("withBackendAuthFile: %v", err)
				}
			}

			svc := &MCPService{baseService: baseService{
				info:           &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_MCP, Name: "calc"},
				backend:        &api.RegisterServiceRequest_TargetUrl{TargetUrl: targetURL},
				forwardContext: tc.forwardContext,
			}}

			var (
				transport mcp.Transport
				err       error
			)
			if tc.probeOnly {
				transport, err = svc.backendTransport()
			} else {
				transport, err = svc.backendTransportForStream(reqCtx)
			}
			if err != nil {
				t.Fatalf("backendTransport: %v", err)
			}

			st, ok := transport.(*mcp.StreamableClientTransport)
			if !ok {
				t.Fatalf("got %T, want *mcp.StreamableClientTransport", transport)
			}
			if st.HTTPClient == nil || st.HTTPClient.CheckRedirect == nil {
				t.Fatalf("expected HTTPClient with non-nil CheckRedirect")
			}
			ht, ok := st.HTTPClient.Transport.(backendAuthTransport)
			if !ok {
				t.Fatalf("expected Transport to be backendAuthTransport, got %T", st.HTTPClient.Transport)
			}
			ht.base = mockOKTransport(&receivedHeaders)
			st.HTTPClient.Transport = ht

			req, err := http.NewRequest(http.MethodPost, tc.targetURL, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(api.HeaderMeshPrincipal, "forged-principal")
			req.Header.Set(api.HeaderPeerID, "forged-peer")

			resp, err := st.HTTPClient.Do(req)
			if err != nil {
				t.Fatalf("st.HTTPClient.Do: %v", err)
			}
			_ = resp.Body.Close()

			if tc.wantHeaders {
				assertIdentityHeadersPresent(t, receivedHeaders, "bob@example.com", actorNode, remotePeer.String())
				if got := receivedHeaders.Get(api.HeaderMeshOrigin); got != api.MeshOriginRemote {
					t.Errorf("%s = %q, want %q", api.HeaderMeshOrigin, got, api.MeshOriginRemote)
				}
				if got := receivedHeaders.Get(api.HeaderMeshTask); got != "tasks/execute-tool" {
					t.Errorf("%s = %q, want tasks/execute-tool", api.HeaderMeshTask, got)
				}
			} else {
				assertIdentityHeadersStripped(t, receivedHeaders)
			}
			if got := receivedHeaders.Get("Authorization"); got != tc.wantAuth {
				t.Errorf("Authorization = %q, want %q", got, tc.wantAuth)
			}
		})
	}
}

// TestMCPService_ParityBetweenLibp2pHTTPAndPassThrough verifies that both the
// /mesh/<peer>/mcp/<service> HTTP reverse proxy path and the call_remote_tool
// /mesh/mcp/1.0.0 stream pass-through path deliver equivalent verified identity headers
// to the backend target_url service.
func TestMCPService_ParityBetweenLibp2pHTTPAndPassThrough(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	var lastHeaders http.Header

	mcpHandler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "parity-backend", Version: "1.0.0"}, nil)
		srv.AddTool(&mcp.Tool{
			Name:        "ping",
			Description: "ping tool",
			InputSchema: map[string]any{"type": "object"},
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil
		})
		return srv
	}, nil)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastHeaders = r.Header.Clone()
		mu.Unlock()
		mcpHandler.ServeHTTP(w, r)
	}))
	defer backend.Close()

	remotePeer := generateTestPeerID(t)

	claims := &identity.VerifiedBiscuitClaims{
		User:            "charlie@example.com",
		Email:           "charlie@example.com",
		Roles:           []string{"agent", "tester"},
		Labels:          map[string]string{"env": "test"},
		Claims:          map[string][]string{"team": {"core"}},
		ActorNodePeerID: generateTestPeerID(t).String(),
		TaskRules: []*api.TaskAuthorizationRule{
			{Name: "tasks/ping"},
		},
	}

	svc := &MCPService{baseService: baseService{
		info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_MCP, Name: "parity-service"},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: backend.URL},
	}}
	if err := svc.Init(ctx); err != nil {
		t.Fatalf("svc.Init: %v", err)
	}
	defer func() { _ = svc.Teardown() }()

	// Path 1: /mesh/<peer>/mcp/<service> over /libp2p-http proxy path
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0.0"}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	// Caller supplies forged headers; ingress strips them and stamps verified headers
	req.Header.Set("X-Mesh-Principal", "forged-charlie")
	req.Header.Set("X-Peer-Id", "forged-peer")
	stripMeshIdentityHeaders(req.Header)
	populateVerifiedIdentityHeaders(req.Header, remotePeer, claims)

	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Path 1 (HTTP proxy) returned status %d: %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	httpPathHeaders := lastHeaders.Clone()
	mu.Unlock()

	// Path 2: call_remote_tool stream pass-through over /mesh/mcp/1.0.0
	reqCtx := RequestContext{
		PeerID:       remotePeer,
		CallerClaims: claims,
	}

	streamTransport, err := svc.backendTransportForStream(reqCtx)
	if err != nil {
		t.Fatalf("backendTransportForStream: %v", err)
	}
	st, ok := streamTransport.(*mcp.StreamableClientTransport)
	if !ok {
		t.Fatalf("got %T, want *mcp.StreamableClientTransport", streamTransport)
	}

	// Connect an MCP client to backend through streamTransport's client
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	mu.Lock()
	streamPathHeaders := lastHeaders.Clone()
	mu.Unlock()

	// Verify header parity between both paths
	headersToCheck := []string{
		api.HeaderPeerID,
		api.HeaderMeshOrigin,
		api.HeaderMeshPrincipal,
		api.HeaderMeshRoles,
		api.HeaderMeshClaims,
		api.HeaderMeshLabels,
		api.HeaderMeshActorNode,
		api.HeaderMeshTask,
	}

	for _, h := range headersToCheck {
		httpVal := httpPathHeaders.Get(h)
		streamVal := streamPathHeaders.Get(h)
		if httpVal == "" {
			t.Errorf("Path 1 (HTTP proxy) did not deliver %s", h)
		}
		if streamVal == "" {
			t.Errorf("Path 2 (Stream pass-through) did not deliver %s", h)
		}
		if httpVal != streamVal {
			t.Errorf("Header parity mismatch for %s: Path 1 got %q, Path 2 got %q", h, httpVal, streamVal)
		}
	}
}

func TestInferenceService_PrivacyBoundary(t *testing.T) {
	remotePeer := generateTestPeerID(t).String()
	actorNode := generateTestPeerID(t).String()

	for _, tc := range []struct {
		name           string
		targetURL      string
		forwardContext bool
		wantHeaders    bool
	}{
		{name: "loopback backend forwards identity headers by default", targetURL: "http://127.0.0.1:8080/v1", forwardContext: false, wantHeaders: true},
		{name: "external backend strips identity headers by default", targetURL: "https://llm.example.com/v1", forwardContext: false, wantHeaders: false},
		{name: "external backend with forward_context=true delivers identity headers", targetURL: "https://llm.example.com/v1", forwardContext: true, wantHeaders: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var receivedHeaders http.Header
			mockTransport := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				receivedHeaders = r.Header.Clone()
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "application/json")
				rec.WriteHeader(http.StatusOK)
				_, _ = rec.WriteString(`{"model":"gpt-test","usage":{"prompt_tokens":3,"completion_tokens":5}}`)
				return rec.Result(), nil
			})

			svcName := "llm-" + strings.ReplaceAll(tc.name, " ", "-")
			svc := &InferenceService{baseService: baseService{
				info:           &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_INFERENCE, Name: svcName},
				backend:        &api.RegisterServiceRequest_TargetUrl{TargetUrl: tc.targetURL},
				forwardContext: tc.forwardContext,
			}}
			if err := svc.Init(context.Background()); err != nil {
				t.Fatalf("svc.Init: %v", err)
			}
			rp, ok := svc.newInferenceProxy().(*httputil.ReverseProxy)
			if !ok {
				t.Fatalf("expected *httputil.ReverseProxy")
			}
			it, ok := rp.Transport.(*inferenceTransport)
			if !ok {
				t.Fatalf("expected *inferenceTransport, got %T", rp.Transport)
			}
			it.base = mockTransport
			handler := svc.trackActive(svc.trackUsage(rp))

			beforePrompt := getCounterValue(remotePeer, svcName, "gpt-test", "prompt")

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
			req.RemoteAddr = remotePeer
			req.Header.Set(api.HeaderPeerID, remotePeer)
			req.Header.Set(api.HeaderMeshOrigin, api.MeshOriginRemote)
			req.Header.Set(api.HeaderMeshPrincipal, "alice@example.com")
			req.Header.Set(api.HeaderMeshActorNode, actorNode)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			// Verify metering still attributed tokens to remotePeer even when X-Peer-Id is stripped upstream.
			afterPrompt := getCounterValue(remotePeer, svcName, "gpt-test", "prompt")
			if afterPrompt-beforePrompt != 3 {
				t.Errorf("prompt token counter delta = %v, want 3 (metering must stay intact)", afterPrompt-beforePrompt)
			}

			if tc.wantHeaders {
				assertIdentityHeadersPresent(t, receivedHeaders, "alice@example.com", actorNode, remotePeer)
			} else {
				assertIdentityHeadersStripped(t, receivedHeaders)
			}
		})
	}
}

func TestWithBiscuitAuth_PopulatesCallerClaims(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	callerPeer := generateTestPeerID(t)
	actorPeer := generateTestPeerID(t)

	buildToken := func(extraFacts ...biscuit.Fact) []byte {
		b := biscuit.NewBuilder(priv)
		facts := []biscuit.Fact{
			api.MarkerFact(api.FactGrantedServiceAllTypes),
			api.MarkerFact(api.FactTargetUnrestricted),
			{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(callerPeer.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(callerPeer.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactActorNode, IDs: []biscuit.Term{biscuit.String(actorPeer.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactUser, IDs: []biscuit.Term{biscuit.String("alice")}}},
			{Predicate: biscuit.Predicate{Name: api.FactEmail, IDs: []biscuit.Term{biscuit.String("alice@example.com")}}},
			{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String("developer")}}},
			{Predicate: biscuit.Predicate{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.String("env"), biscuit.String("prod")}}},
			{Predicate: biscuit.Predicate{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.String("dept"), biscuit.String("platform")}}},
			{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}},
		}
		facts = append(facts, extraFacts...)
		for _, f := range facts {
			if err := b.AddAuthorityFact(f); err != nil {
				t.Fatalf("AddAuthorityFact(%v): %v", f, err)
			}
		}
		tok, err := b.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		raw, err := tok.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		return raw
	}

	cache, _ := lru.New[string, int64](1000)
	rl, _ := ratelimit.NewPeerRateLimiter(100)
	n := &AgentMeshNode{
		trustedKeys:    []TrustedKey{{Key: pub, ReceivedAt: time.Now()}},
		revokedPeers:   cache,
		rateLimiter:    rl,
		BiscuitTimeout: 500 * time.Millisecond,
	}

	runAuth := func(tokenBytes []byte) (RequestContext, *api.AuthResponse, bool) {
		pr1, pw1 := io.Pipe()
		pr2, pw2 := io.Pipe()
		serverStream := &mockStream{r: pr1, w: pw2, protocol: protocol.ID(api.MCPProtocolID), conn: &mockConn{remotePeer: callerPeer}}

		var (
			gotCtx RequestContext
			called bool
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			handler := n.WithBiscuitAuth(func(s network.Stream, reqCtx RequestContext) {
				called = true
				gotCtx = reqCtx
			})
			handler(serverStream)
		}()

		writer := msgio.NewVarintWriter(pw1)
		data, _ := proto.Marshal(&api.AuthFrame{Biscuit: tokenBytes, TargetService: "mcp://calc"})
		if err := writer.WriteMsg(data); err != nil {
			t.Fatalf("WriteMsg: %v", err)
		}
		_ = pw1.Close()

		reader := msgio.NewVarintReaderSize(pr2, 1024*64)
		msg, err := reader.ReadMsg()
		if err != nil {
			t.Fatalf("ReadMsg: %v", err)
		}
		var resp api.AuthResponse
		if err := proto.Unmarshal(msg, &resp); err != nil {
			t.Fatalf("Unmarshal AuthResponse: %v", err)
		}
		_ = pr2.Close()
		<-done
		return gotCtx, &resp, called
	}

	t.Run("valid token populates CallerClaims directly", func(t *testing.T) {
		gotCtx, resp, called := runAuth(buildToken())
		if !resp.Success || !called {
			t.Fatalf("expected auth success, got success=%v err=%q called=%v", resp.Success, resp.Error, called)
		}
		if gotCtx.CallerClaims == nil {
			t.Fatal("expected ReqCtx.CallerClaims to be populated")
		}
		if got := gotCtx.CallerClaims.Principal(); got != "alice@example.com" {
			t.Errorf("Principal() = %q, want alice@example.com", got)
		}
		if got := gotCtx.CallerClaims.ActorNodePeerID; got != actorPeer.String() {
			t.Errorf("ActorNodePeerID = %q, want %q", got, actorPeer.String())
		}
		if got := gotCtx.CallerClaims.Labels["env"]; got != "prod" {
			t.Errorf("Labels[env] = %q, want prod", got)
		}
		if got := gotCtx.CallerClaims.Claims["dept"]; len(got) != 1 || got[0] != "platform" {
			t.Errorf("Claims[dept] = %v, want [platform]", got)
		}
	})

	t.Run("malformed claim fact fails closed", func(t *testing.T) {
		badClaim := biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactClaim,
			IDs:  []biscuit.Term{biscuit.String("dept"), biscuit.Integer(42)},
		}}
		_, resp, called := runAuth(buildToken(badClaim))
		if resp.Success || called {
			t.Fatalf("expected fail-closed refusal on malformed claim fact, got success=%v err=%q called=%v", resp.Success, resp.Error, called)
		}
	})
}

func TestOpenAIFacade_ServeLocal_StripsSpoofedMeshHeaders(t *testing.T) {
	f := newTestFacade()
	var gotHeaders http.Header
	local := newFakeModelService("local-llm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}), "m1")
	f.localPeerID = func() string { return "selfPeer" }
	f.localServices = func() []Service { return []Service{local} }

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m1"}`))
	req.Header.Set(api.HeaderMeshPrincipal, "spoofed@evil.com")
	req.Header.Set(api.HeaderMeshRoles, "admin")
	req.Header.Set(api.HeaderMeshClaims, "tier=gold")
	req.Header.Set(api.HeaderMeshTask, "tasks/admin")
	req.Header.Set(api.HeaderMeshOrigin, "mesh-remote")
	req.Header.Set(api.HeaderPeerID, "12D3KooWSpoofed")
	req.Header.Set("Authorization", "Bearer backend-cred")

	rec := httptest.NewRecorder()
	f.handleCompletions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	for _, h := range []string{
		api.HeaderMeshPrincipal,
		api.HeaderMeshRoles,
		api.HeaderMeshClaims,
		api.HeaderMeshTask,
		api.HeaderMeshOrigin,
	} {
		if v := gotHeaders.Get(h); v != "" {
			t.Errorf("local backend saw spoofed %s = %q, want empty", h, v)
		}
	}
	if got := gotHeaders.Get(api.HeaderPeerID); got != "selfPeer" {
		t.Errorf("%s = %q, want selfPeer", api.HeaderPeerID, got)
	}
	if got := gotHeaders.Get("Authorization"); got != "Bearer backend-cred" {
		t.Errorf("Authorization = %q, want Bearer backend-cred", got)
	}
}

func TestRegisterServiceWithForwardContext_KeepsServiceInfoClean(t *testing.T) {
	sCfg := api.ServiceConfig{
		Type:           "a2a",
		Name:           "ext-agent",
		TargetURL:      "https://agent.example.com",
		ForwardContext: true,
	}
	req, err := buildRegisterRequest(sCfg)
	if err != nil {
		t.Fatalf("buildRegisterRequest: %v", err)
	}

	n := &AgentMeshNode{
		services: NewServiceRegistry(nil, time.Second),
	}
	if err := n.registerServiceWithForwardContext(context.Background(), req, sCfg.ForwardContext); err != nil {
		t.Fatalf("registerServiceWithForwardContext: %v", err)
	}
	svc, ok := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_A2A, "ext-agent")
	if !ok {
		t.Fatal("registered service not found")
	}
	a2aSvc, ok := svc.(*A2AService)
	if !ok {
		t.Fatalf("got %T, want *A2AService", svc)
	}
	if !a2aSvc.forwardContext {
		t.Fatal("expected A2AService.forwardContext to be true")
	}
}
