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

package meshnet

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestServer_ListenACP_WhoIsSSEAndExternalIngressRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mesh := newInProcessMeshPair(t, ctx)
	provider := mesh.provider
	caller := mesh.caller

	ep, err := provider.ListenACP(ctx, ACPOptions{
		Name:        "devbox",
		Description: "test ACP supervisor",
	})
	if err != nil {
		t.Fatalf("ListenACP: %v", err)
	}
	defer func() { _ = ep.Close() }()

	if !strings.HasSuffix(ep.PrivateURL.Path, "/acp/devbox") {
		t.Fatalf("PrivateURL = %q, want suffix /acp/devbox", ep.PrivateURL)
	}
	// Duplicate registration must fail cleanly.
	if _, err := provider.ListenACP(ctx, ACPOptions{Name: "devbox", NoAnnounce: true}); err == nil {
		t.Fatal("expected duplicate ListenACP to fail")
	}

	// Serve standard ACP JSON-RPC + SSE over PrivateListener and verify WhoIs.
	mux := http.NewServeMux()
	mux.HandleFunc("/acp", func(w http.ResponseWriter, r *http.Request) {
		ci, ok := provider.WhoIs(r.RemoteAddr)
		if !ok || ci == nil || ci.PeerID == "" {
			http.Error(w, "missing WhoIs", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"peer\":\""+ci.PeerID+"\"}\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"peer":"`+ci.PeerID+`"}`)
	})
	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	defer func() { _ = httpSrv.Close() }()
	go func() { _ = httpSrv.Serve(ep.PrivateListener) }()

	// Direct check that meshnetACPService refuses external ingress headers with 404.
	svc, ok := provider.node.Services().GetTyped(api.ServiceType_SERVICE_TYPE_ACP, "devbox")
	if !ok {
		t.Fatal("ACP service not registered on node")
	}
	if svc.(*meshnetACPService).ExternalIngressAllowed() {
		t.Fatal("meshnetACPService.ExternalIngressAllowed() = true, want false")
	}
	extReq := httptest.NewRequest(http.MethodGet, "/acp", nil)
	extReq.Header.Set(api.HeaderMeshIngress, "true")
	extRec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusNotFound {
		t.Fatalf("external ingress request status = %d, want 404", extRec.Code)
	}

	// Unauthenticated request (no caller biscuit in context) is refused with 403.
	unauthRec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/acp", nil))
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated request status = %d, want 403", unauthRec.Code)
	}

	// Caller invokes provider over real /libp2p-http using HTTPClient() + WhoIs + SSE.
	resp, err := caller.HTTPClient().Post(ep.PrivateURL.String()+"/acp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatalf("HTTPClient POST /acp: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), caller.Status().PeerID) {
		t.Fatalf("POST /acp = (%d, %q), want (200, peer %s)", resp.StatusCode, string(body), caller.Status().PeerID)
	}

	sseResp, err := caller.HTTPClient().Get(ep.PrivateURL.String() + "/acp")
	if err != nil {
		t.Fatalf("HTTPClient GET /acp SSE: %v", err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), caller.Status().PeerID) {
		t.Fatalf("GET /acp SSE = (%d, %q), want (200, peer %s)", sseResp.StatusCode, string(sseBody), caller.Status().PeerID)
	}
}
