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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/google/agentmesh/api"
)

func TestA2AServiceInitRejectsCommand(t *testing.T) {
	svc := &A2AService{baseService: baseService{
		info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
		backend: &api.RegisterServiceRequest_Command{Command: &api.CommandBackend{Command: []string{"echo"}}},
	}}
	if err := svc.Init(context.Background()); err == nil {
		t.Fatal("command backend must be rejected for a2a services")
	}
}

func TestA2AServiceInitURLBackend(t *testing.T) {
	svc := &A2AService{baseService: baseService{
		info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: "http://127.0.0.1:9999"},
	}}
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("url backend must be accepted: %v", err)
	}
	if svc.Handler() == nil {
		t.Fatal("nil handler after Init")
	}
}

func TestNewServiceFromRequestA2A(t *testing.T) {
	req := &api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
		Backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: "http://127.0.0.1:9999"},
	}
	svc, err := NewServiceFromRequest(req)
	if err != nil {
		t.Fatalf("factory must accept a2a: %v", err)
	}
	if _, ok := svc.(*A2AService); !ok {
		t.Fatalf("factory returned %T, want *A2AService", svc)
	}
}

// TestA2AServiceProbe pins advertisement gating on the agent card: an a2a
// service may be declared before its agent is up (a sandbox that has not
// bound its port), and must probe as down until the card is served.
func TestA2AServiceProbe(t *testing.T) {
	newSvc := func(target string) *A2AService {
		return &A2AService{baseService: baseService{
			info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
			backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: target},
		}}
	}

	t.Run("card served means ready", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/agent-card.json" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"name":"agent","version":"1.0.0"}`))
		}))
		defer backend.Close()
		if err := newSvc(backend.URL).Probe(context.Background()); err != nil {
			t.Fatalf("Probe with a served card: %v", err)
		}
	})

	t.Run("no card means not ready", func(t *testing.T) {
		backend := httptest.NewServer(http.NotFoundHandler())
		defer backend.Close()
		if err := newSvc(backend.URL).Probe(context.Background()); err == nil {
			t.Fatal("Probe must fail while the card is not served")
		}
	})

	t.Run("dead backend means not ready", func(t *testing.T) {
		// A declared sandbox service whose agent never bound its port.
		if err := newSvc("http://127.0.0.1:1").Probe(context.Background()); err == nil {
			t.Fatal("Probe must fail when nothing listens")
		}
	})

	t.Run("non-json card means not ready", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<html>login page</html>"))
		}))
		defer backend.Close()
		if err := newSvc(backend.URL).Probe(context.Background()); err == nil {
			t.Fatal("Probe must fail on a non-JSON card")
		}
	})
}

func TestA2AEgressHookNonA2APassthrough(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/mcp/svc/foo", nil)
	req.Header.Set(api.HeaderMeshRequiredLabels, "region=eu")
	_, ok := applyEgressMiddleware(nil, rec, req)
	if !ok {
		t.Fatal("non-a2a path must pass through")
	}
	if req.Header.Get(api.HeaderMeshRequiredLabels) == "" {
		t.Fatal("labels header on non-a2a path must be left untouched")
	}
}

func TestA2AEgressHookMalformedLabels(t *testing.T) {
	// ",," is the fail-open shape: it must not parse to "no requirement".
	for _, header := range []string{"not-a-label", ",,"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/mesh/12D3KooWpeer/a2a/agent/", nil)
		req.Header.Set(api.HeaderMeshRequiredLabels, header)
		_, ok := applyEgressMiddleware(nil, rec, req)
		if ok {
			t.Fatalf("labels header %q must be refused", header)
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("labels header %q: status = %d, want 400", header, rec.Code)
		}
	}
}

// roundTripFunc fakes the mesh transport for agent-card fetches.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cardResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestA2AServeAgentCardRegenerates(t *testing.T) {
	const upstreamCard = `{
	  "name": "T",
	  "description": "d",
	  "version": "1.0.0",
	  "capabilities": {"streaming": true, "extendedAgentCard": true},
	  "supportedInterfaces": [
	    {"url": "http://localhost:7777/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
	    {"url": "localhost:50051", "protocolBinding": "GRPC", "protocolVersion": "1.0"}
	  ],
	  "signatures": [{"protected": "eyJh", "signature": "sig"}],
	  "defaultInputModes": ["text"],
	  "defaultOutputModes": ["text"],
	  "skills": []
	}`
	var outbound *http.Request
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		outbound = r
		return cardResponse(http.StatusOK, upstreamCard), nil
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set(api.HeaderMeshBiscuit, "b64-biscuit")
	req.Header.Set("Accept-Encoding", "gzip")
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("agent-card GET must be handled locally")
	}

	wantURL := "libp2p://12D3KooWpeer/a2a/agent/.well-known/agent-card.json"
	if got := outbound.URL.String(); got != wantURL {
		t.Errorf("outbound fetch URL = %q, want %q", got, wantURL)
	}
	if outbound.Header.Get(api.HeaderMeshBiscuit) != "b64-biscuit" {
		t.Error("egress headers must be carried on the card fetch")
	}
	if outbound.Header.Get("Accept-Encoding") != "" {
		t.Error("card fetch must negotiate identity encoding")
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}
	var card a2a.AgentCard
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatalf("regenerated card is not a valid AgentCard: %v", err)
	}
	base := "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent"
	if len(card.SupportedInterfaces) != 1 {
		t.Fatalf("want 1 HTTP interface after dropping gRPC, got %v", card.SupportedInterfaces)
	}
	if card.SupportedInterfaces[0].URL != base {
		t.Errorf("interface url = %q, want %q", card.SupportedInterfaces[0].URL, base)
	}
	if card.SupportedInterfaces[0].ProtocolBinding != a2a.TransportProtocolJSONRPC {
		t.Errorf("binding = %q, want JSONRPC", card.SupportedInterfaces[0].ProtocolBinding)
	}
	if !card.Capabilities.Streaming {
		t.Errorf("streaming = %v, want true as the agent declares it", card.Capabilities.Streaming)
	}
	if !card.Capabilities.ExtendedAgentCard {
		t.Errorf("extendedAgentCard = %v, want true as the agent declares it", card.Capabilities.ExtendedAgentCard)
	}
	if len(card.Signatures) != 0 {
		t.Errorf("len(signatures) = %d, want 0: stale signatures must be dropped from the regenerated card", len(card.Signatures))
	}
	if card.Name != "T" || card.Version != "1.0.0" {
		t.Errorf("agent identity fields must survive regeneration: %+v", card)
	}
}

// extendedCardAgent fakes the mesh transport for an agent whose public card
// names its JSON-RPC endpoint "invoke" and its HTTP+JSON binding "rest"
// (as the provider's node relativizes them), and whose extended card names
// its own URLs, private ones included, and adds a skill and an input mode.
// Extended card calls answer with extended; every outbound request is kept.
func extendedCardAgent(t *testing.T, extended func(*http.Request) *http.Response) (http.RoundTripper, *[]*http.Request) {
	t.Helper()
	var outbound []*http.Request
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		outbound = append(outbound, r)
		if r.Method == http.MethodGet && r.URL.Path == "/a2a/agent/.well-known/agent-card.json" {
			return cardResponse(http.StatusOK, `{
			  "name": "T", "version": "1.0.0",
			  "capabilities": {"extendedAgentCard": true},
			  "supportedInterfaces": [
			    {"url": "invoke", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
			    {"url": "rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}
			  ],
			  "skills": [{"id": "echo", "name": "echo", "description": "d", "tags": []}],
			  "defaultInputModes": ["text"], "defaultOutputModes": ["text"]
			}`), nil
		}
		return extended(r), nil
	}), &outbound
}

const extendedCardJSON = `{
  "name": "T", "version": "1.0.0",
  "capabilities": {"extendedAgentCard": true},
  "supportedInterfaces": [
    {"url": "http://10.0.0.5:7777/invoke", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
    {"url": "http://agent.internal:8080/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0", "tenant": "t1"},
    {"url": "10.0.0.5:50051", "protocolBinding": "GRPC", "protocolVersion": "1.0"}
  ],
  "signatures": [{"protected": "eyJh", "signature": "sig"}],
  "skills": [
    {"id": "echo", "name": "echo", "description": "d", "tags": []},
    {"id": "vision", "name": "vision", "description": "d", "tags": []}
  ],
  "defaultInputModes": ["text", "image/png"], "defaultOutputModes": ["text"]
}`

// privateCardURLs are the agent's own URLs in extendedCardJSON; none may
// reach a client of the mesh.
var privateCardURLs = []string{"10.0.0.5", "agent.internal"}

// checkRedactedExtendedCard checks an extended card served through the mesh:
// interfaces at the mesh URLs of the public card, the agent's own URLs gone,
// the extended skills and input modes kept, the stale signature dropped.
func checkRedactedExtendedCard(t *testing.T, raw []byte, card *a2a.AgentCard) {
	t.Helper()
	for _, private := range privateCardURLs {
		if strings.Contains(string(raw), private) {
			t.Errorf("served extended card names %q, want none of the agent's own URLs: %s", private, raw)
		}
	}
	base := "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent"
	var got []string
	for _, iface := range card.SupportedInterfaces {
		got = append(got, string(iface.ProtocolBinding)+" "+iface.URL+" "+iface.Tenant)
	}
	want := []string{"JSONRPC " + base + "/invoke ", "HTTP+JSON " + base + "/rest t1"}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("interfaces = %q, want %q", got, want)
	}
	if !card.Capabilities.ExtendedAgentCard {
		t.Errorf("extendedAgentCard = %v, want true as the agent declares it", card.Capabilities.ExtendedAgentCard)
	}
	if len(card.Skills) != 2 || card.Skills[1].ID != "vision" {
		t.Errorf("skills = %+v, want the agent's two extended skills (echo, vision)", card.Skills)
	}
	if got, want := strings.Join(card.DefaultInputModes, ","), "text,image/png"; got != want {
		t.Errorf("defaultInputModes = %q, want %q", got, want)
	}
	if len(card.Signatures) != 0 {
		t.Errorf("len(signatures) = %d, want 0: stale signatures must be dropped from the redacted card", len(card.Signatures))
	}
}

func TestA2AServeExtendedAgentCardJSONRPCRedacts(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":"7","method":"GetExtendedAgentCard","params":{}}`
	rt, outbound := extendedCardAgent(t, func(r *http.Request) *http.Response {
		return cardResponse(http.StatusOK, `{"jsonrpc":"2.0","id":"7","result":`+extendedCardJSON+`}`)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mesh/12D3KooWpeer/a2a/agent/invoke", strings.NewReader(call))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer user")
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("GetExtendedAgentCard must be handled locally")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}

	if len(*outbound) == 0 {
		t.Fatal("no outbound request, want the call forwarded to the agent")
	}
	forwarded := (*outbound)[0]
	if got, want := forwarded.Method+" "+forwarded.URL.String(), "POST libp2p://12D3KooWpeer/a2a/agent/invoke"; got != want {
		t.Errorf("forwarded call = %q, want %q", got, want)
	}
	if got := forwarded.Header.Get("Authorization"); got != "Bearer user" {
		t.Errorf("forwarded Authorization = %q, want %q: the extended card is for the authenticated caller", got, "Bearer user")
	}
	sent, err := io.ReadAll(forwarded.Body)
	if err != nil {
		t.Fatalf("read forwarded body: %v", err)
	}
	if string(sent) != call {
		t.Errorf("forwarded body = %s, want %s", sent, call)
	}

	var resp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      string          `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON-RPC: %v: %s", err, rec.Body.String())
	}
	if resp.JSONRPC != "2.0" || resp.ID != "7" {
		t.Errorf("jsonrpc, id = %q, %q, want %q, %q", resp.JSONRPC, resp.ID, "2.0", "7")
	}
	var card a2a.AgentCard
	if err := json.Unmarshal(resp.Result, &card); err != nil {
		t.Fatalf("result is not an AgentCard: %v", err)
	}
	checkRedactedExtendedCard(t, rec.Body.Bytes(), &card)
}

func TestA2AServeExtendedAgentCardHTTPJSONRedacts(t *testing.T) {
	rt, outbound := extendedCardAgent(t, func(r *http.Request) *http.Response {
		return cardResponse(http.StatusOK, extendedCardJSON)
	})
	for _, upstream := range []string{"rest/extendedAgentCard", "rest/t1/extendedAgentCard"} {
		*outbound = nil
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/"+upstream, nil)
		req.Host = "127.0.0.1:8080"
		if !serveEgressLocally(nil, rt, rec, req) {
			t.Fatalf("GET %s must be handled locally", upstream)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200, body: %s", upstream, rec.Code, rec.Body.String())
		}
		if got, want := (*outbound)[0].URL.String(), "libp2p://12D3KooWpeer/a2a/agent/"+upstream; got != want {
			t.Errorf("forwarded URL = %q, want %q", got, want)
		}
		var card a2a.AgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatalf("GET %s: body is not an AgentCard: %v", upstream, err)
		}
		checkRedactedExtendedCard(t, rec.Body.Bytes(), &card)
	}
}

func TestA2AServeExtendedAgentCardEmptyPathKeepsQuery(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":"7","method":"GetExtendedAgentCard","params":{}}`
	for _, tc := range []struct {
		name, path, wantURL string
	}{
		{"empty path, no query", "/mesh/12D3KooWpeer/a2a/agent", "libp2p://12D3KooWpeer/a2a/agent"},
		{"empty path, query", "/mesh/12D3KooWpeer/a2a/agent?session=1", "libp2p://12D3KooWpeer/a2a/agent?session=1"},
		{"path and query", "/mesh/12D3KooWpeer/a2a/agent/invoke?session=1", "libp2p://12D3KooWpeer/a2a/agent/invoke?session=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, outbound := extendedCardAgent(t, func(*http.Request) *http.Response {
				return cardResponse(http.StatusOK, `{"jsonrpc":"2.0","id":"7","result":`+extendedCardJSON+`}`)
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(call))
			req.Host = "127.0.0.1:8080"
			if !serveEgressLocally(nil, rt, rec, req) {
				t.Fatal("GetExtendedAgentCard must be handled locally")
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
			}
			if len(*outbound) == 0 {
				t.Fatal("no outbound request, want the call forwarded to the agent")
			}
			if got := (*outbound)[0].URL.String(); got != tc.wantURL {
				t.Errorf("forwarded URL = %q, want %q", got, tc.wantURL)
			}
		})
	}
}

func TestA2AServeExtendedAgentCardDropsBindingsTheMeshDoesNotOffer(t *testing.T) {
	// Only the extended card names an interface outside the public card's
	// bindings, or nothing the mesh carries at all: what the public card
	// does not offer through the mesh is redacted, and a card left with no
	// interface fails closed rather than going out with the agent's URLs.
	ext := &a2a.AgentCard{SupportedInterfaces: []*a2a.AgentInterface{
		{URL: "http://10.0.0.5:7777/", ProtocolBinding: a2a.TransportProtocolJSONRPC, ProtocolVersion: "1.0"},
		{URL: "http://10.0.0.5:7777/rest", ProtocolBinding: a2a.TransportProtocolHTTPJSON, ProtocolVersion: "1.0"},
	}}
	public := &a2a.AgentCard{SupportedInterfaces: []*a2a.AgentInterface{
		{URL: "http://mesh/x/invoke", ProtocolBinding: a2a.TransportProtocolJSONRPC, ProtocolVersion: "0.3"},
	}}
	if err := redactExtendedAgentCardForMesh(ext, public); err != nil {
		t.Fatalf("redactExtendedAgentCardForMesh = %v, want nil", err)
	}
	if len(ext.SupportedInterfaces) != 1 || ext.SupportedInterfaces[0].URL != "http://mesh/x/invoke" || ext.SupportedInterfaces[0].ProtocolVersion != "1.0" {
		t.Errorf("interfaces = %+v, want only JSONRPC 1.0 at %q", ext.SupportedInterfaces, "http://mesh/x/invoke")
	}

	grpcOnly := &a2a.AgentCard{SupportedInterfaces: []*a2a.AgentInterface{
		{URL: "10.0.0.5:50051", ProtocolBinding: a2a.TransportProtocolGRPC, ProtocolVersion: "1.0"},
	}}
	if err := redactExtendedAgentCardForMesh(grpcOnly, public); err == nil {
		t.Errorf("redactExtendedAgentCardForMesh = nil, interfaces %+v; want an error for a card the mesh cannot carry", grpcOnly.SupportedInterfaces)
	}
}

func TestA2AServeExtendedAgentCardFailsClosed(t *testing.T) {
	// A card the mesh cannot carry is refused, never relayed as the agent
	// wrote it.
	rt, _ := extendedCardAgent(t, func(r *http.Request) *http.Response {
		return cardResponse(http.StatusOK, `{"name":"T","supportedInterfaces":[{"url":"10.0.0.5:50051","protocolBinding":"GRPC"}]}`)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/extendedAgentCard", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("extended card GET must be handled locally")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}
	if strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Errorf("body = %q, want none of the agent's own URLs", rec.Body.String())
	}
}

func TestA2AServeExtendedAgentCardRelaysErrors(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
		reply                    string
	}{
		{"JSON-RPC error", "POST", "/mesh/12D3KooWpeer/a2a/agent", `{"jsonrpc":"2.0","id":1,"method":"GetExtendedAgentCard"}`,
			http.StatusOK, `{"jsonrpc":"2.0","id":1,"error":{"code":-32007,"message":"not configured"}}`},
		{"JSON-RPC error with null result", "POST", "/mesh/12D3KooWpeer/a2a/agent", `{"jsonrpc":"2.0","id":1,"method":"GetExtendedAgentCard"}`,
			http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32007,"message":"not configured"}}`},
		{"HTTP+JSON status", "GET", "/mesh/12D3KooWpeer/a2a/agent/extendedAgentCard", "",
			http.StatusUnauthorized, `{"error":"unauthenticated"}`},
	} {
		rt, _ := extendedCardAgent(t, func(*http.Request) *http.Response { return cardResponse(tc.status, tc.reply) })
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if !serveEgressLocally(nil, rt, rec, req) {
			t.Fatalf("%s: must be handled locally", tc.name)
		}
		if rec.Code != tc.status || rec.Body.String() != tc.reply {
			t.Errorf("%s: got %d %s, want %d %s", tc.name, rec.Code, rec.Body.String(), tc.status, tc.reply)
		}
	}
}

func TestA2AServeExtendedAgentCardLeavesOtherCallsToTheProxy(t *testing.T) {
	// Every other call streams through the proxy with its body intact,
	// including one too large to be a GetExtendedAgentCard call.
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("mesh request %s %s, want none", r.Method, r.URL)
		return cardResponse(http.StatusOK, "{}"), nil
	})
	large := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"pad":"` + strings.Repeat("x", maxExtendedCardRequestBytes) + `"}}`
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/mesh/12D3KooWpeer/a2a/agent/invoke", `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}`},
		{"POST", "/mesh/12D3KooWpeer/a2a/agent", large},
		{"POST", "/mesh/12D3KooWpeer/a2a/agent", `not json`},
		{"GET", "/mesh/12D3KooWpeer/a2a/agent/tasks/extendedAgentCard", ""},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if serveEgressLocally(nil, rt, rec, req) {
			t.Errorf("%s %s must stream through the proxy", tc.method, tc.path)
			continue
		}
		got, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatalf("read body left for the proxy: %v", err)
		}
		if string(got) != tc.body {
			t.Errorf("%s %s: body left for the proxy has %d bytes, want the %d sent", tc.method, tc.path, len(got), len(tc.body))
		}
	}
}

func TestA2AServeAgentCardMinimalCardStaysParseable(t *testing.T) {
	// An upstream card that omits skills/defaultInputModes/defaultOutputModes:
	// the regenerated card must keep them as arrays, not null, or strict SDK
	// parsers (pydantic) refuse the whole card.
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return cardResponse(http.StatusOK, `{"name":"minimal",`+
			`"supportedInterfaces":[{"url":"http://localhost:7777","protocolBinding":"JSONRPC"}],`+
			`"capabilities":{}}`), nil
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("card GET must be handled locally")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("regenerated card is not JSON: %v", err)
	}
	for _, key := range []string{"skills", "defaultInputModes", "defaultOutputModes", "supportedInterfaces"} {
		if _, ok := raw[key].([]any); !ok {
			t.Errorf("%s = %v (%T), must be a JSON array", key, raw[key], raw[key])
		}
	}
}

func TestA2AServeAgentCardAtServiceRoot(t *testing.T) {
	// a2a-go's stock resolver treats a pathful base URL as the card URL
	// itself, so the bare service root must serve the card too; the fetch
	// upstream still targets the agent's well-known path.
	var outbound *http.Request
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		outbound = r
		return cardResponse(http.StatusOK,
			`{"name":"T","supportedInterfaces":[{"url":"http://localhost:7777","protocolBinding":"JSONRPC"}]}`), nil
	})
	for _, path := range []string{"/mesh/12D3KooWpeer/a2a/agent", "/mesh/12D3KooWpeer/a2a/agent/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = "127.0.0.1:8080"
		if !serveEgressLocally(nil, rt, rec, req) {
			t.Fatalf("GET %s must serve the card", path)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body: %s", path, rec.Code, rec.Body.String())
		}
		if want := "libp2p://12D3KooWpeer/a2a/agent/.well-known/agent-card.json"; outbound.URL.String() != want {
			t.Errorf("upstream fetch URL = %q, want %q", outbound.URL.String(), want)
		}
		var card a2a.AgentCard
		if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
			t.Fatalf("GET %s: invalid card: %v", path, err)
		}
		if len(card.SupportedInterfaces) != 1 || card.SupportedInterfaces[0].URL != "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent" {
			t.Errorf("GET %s: interfaces = %+v", path, card.SupportedInterfaces)
		}
	}
}

func TestA2AServeAgentCardIgnoresNonCardRequests(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("no mesh fetch expected")
		return nil, nil
	})
	for _, tc := range []struct{ method, path string }{
		{"POST", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json"},
		{"POST", "/mesh/12D3KooWpeer/a2a/agent"},
		{"GET", "/mesh/12D3KooWpeer/a2a/agent/tasks/1"},
		{"GET", "/mesh/12D3KooWpeer/mcp/svc/.well-known/agent-card.json"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if serveEgressLocally(nil, rt, rec, req) {
			t.Errorf("%s %s must stream through the proxy", tc.method, tc.path)
		}
	}
}

func TestA2AEgressHookInvalidPeerID(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/not-a-peer/a2a/agent/", nil)
	req.Header.Set(api.HeaderMeshRequiredLabels, "region=eu")
	_, ok := applyEgressMiddleware(nil, rec, req)
	if ok {
		t.Fatal("invalid peer ID must be refused")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestA2AServeAgentCardNoHTTPBindingFailsClosed(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return cardResponse(http.StatusOK,
			`{"name":"T","supportedInterfaces":[{"url":"localhost:50051","protocolBinding":"GRPC"}]}`), nil
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("card GET must be handled locally")
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "mesh can carry") {
		t.Errorf("error must name the refusal reason, got: %s", rec.Body.String())
	}
}

func TestA2AServeAgentCardPre10CardFailsClosed(t *testing.T) {
	// A2A v0.3-shaped card: interfaces live in additionalInterfaces, which the
	// v1.0 type does not carry, so regeneration must refuse rather than serve
	// a card with no usable interface.
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return cardResponse(http.StatusOK, `{"name":"T","url":"http://localhost:9999",`+
			`"preferredTransport":"JSONRPC",`+
			`"additionalInterfaces":[{"url":"http://localhost:9999","transport":"JSONRPC"}]}`), nil
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("card GET must be handled locally")
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "pre-1.0") {
		t.Errorf("error must hint at the card vintage, got: %s", rec.Body.String())
	}
}

func TestA2AServeAgentCardRelaysUpstreamError(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		resp := cardResponse(http.StatusNotFound, "no card here")
		resp.Header.Set("Content-Type", "text/plain")
		return resp, nil
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("card GET must be handled locally")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want the agent's own 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "no card here") {
		t.Errorf("agent's error body must be relayed, got: %s", rec.Body.String())
	}
}

func TestA2AServeAgentCardFetchErrorIs502(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("peer unreachable")
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
	if !serveEgressLocally(nil, rt, rec, req) {
		t.Fatal("card GET must be handled locally")
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestA2AEgressHookUppercaseTypeIsGated(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mesh/not-a-peer/A2A/agent/", nil)
	req.Header.Set(api.HeaderMeshRequiredLabels, "region=eu")
	_, ok := applyEgressMiddleware(nil, rec, req)
	if ok {
		t.Fatal("uppercase A2A path must not bypass the labels gate")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (invalid peer reached after gate engaged)", rec.Code)
	}
	if req.Header.Get(api.HeaderMeshRequiredLabels) != "" {
		t.Fatal("labels header must be stripped on a2a paths regardless of case")
	}
}

// TestA2AServeAgentCardCaching pins the card's HTTP caching through the mesh
// (A2A 1.0, section 8.6.1): the agent's Cache-Control and Last-Modified reach
// the client, the validator matches the regenerated bytes rather than the
// agent's, and a client revalidating with it gets 304.
func TestA2AServeAgentCardCaching(t *testing.T) {
	const upstreamCard = `{"name":"T","version":"1.0.0","supportedInterfaces":[{"url":"http://localhost:7777","protocolBinding":"JSONRPC"}]}`
	var outbound *http.Request
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		outbound = r
		resp := cardResponse(http.StatusOK, upstreamCard)
		resp.Header.Set("Cache-Control", "max-age=300")
		resp.Header.Set("Last-Modified", "Mon, 12 Oct 2026 08:00:00 GMT")
		resp.Header.Set("ETag", `"agent-v1"`)
		return resp, nil
	})
	get := func(ifNoneMatch string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
		req.Host = "127.0.0.1:8080"
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
			req.Header.Set("If-Modified-Since", "Mon, 12 Oct 2026 08:00:00 GMT")
		}
		if !serveEgressLocally(nil, rt, rec, req) {
			t.Fatal("card GET must be handled locally")
		}
		return rec
	}

	first := get("")
	if first.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", first.Code)
	}
	if got := first.Header().Get("Cache-Control"); got != "max-age=300" {
		t.Errorf("Cache-Control = %q, want the agent's max-age=300", got)
	}
	if got := first.Header().Get("Last-Modified"); got != "Mon, 12 Oct 2026 08:00:00 GMT" {
		t.Errorf("Last-Modified = %q, want the agent's", got)
	}
	etag := first.Header().Get("ETag")
	if etag == "" || etag == `"agent-v1"` {
		t.Fatalf("ETag = %q, want a validator of the regenerated card, not the agent's", etag)
	}
	sum := sha256.Sum256(first.Body.Bytes())
	if want := `"` + hex.EncodeToString(sum[:16]) + `"`; etag != want {
		t.Errorf("ETag = %q, want %q for the served bytes", etag, want)
	}

	for _, header := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		again := get(header)
		if again.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %s: status = %d, want 304", header, again.Code)
		}
		if again.Body.Len() != 0 {
			t.Errorf("If-None-Match %s: 304 carries a body", header)
		}
		if outbound.Header.Get("If-None-Match") != "" || outbound.Header.Get("If-Modified-Since") != "" {
			t.Errorf("If-None-Match %s: the node's own fetch must ask the agent for the whole card", header)
		}
	}
	if stale := get(`"agent-v1"`); stale.Code != http.StatusOK {
		t.Errorf("If-None-Match with the agent's validator: status = %d, want 200", stale.Code)
	}
}

// TestA2AServiceCardKeepsInterfacePaths pins that an interface served below
// the agent's root stays reachable through the mesh: the provider names it
// relative to its target URL and the caller's card resolves it under the
// mesh URL. Pointing every interface at the bare service root instead sends
// a client of an agent whose JSON-RPC endpoint is "/invoke", or whose
// HTTP+JSON binding lives under "/rest", to a path the agent does not serve.
func TestA2AServiceCardKeepsInterfacePaths(t *testing.T) {
	const base = "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent"
	for _, tc := range []struct {
		name       string
		targetPath string
		ifaces     []string // url of each JSONRPC/HTTP+JSON interface, %s is the agent origin
		want       []string // url of each interface in the caller's card
	}{
		{
			name:       "agent at the target root",
			targetPath: "",
			ifaces:     []string{"%s/invoke", "%s/a2a/rest", "%s", "%s/"},
			want:       []string{base + "/invoke", base + "/a2a/rest", base, base},
		},
		{
			name:       "target URL with a path",
			targetPath: "/a2a/app",
			ifaces:     []string{"%s/a2a/app", "%s/a2a/app/rest", "%s/a2a/app/"},
			want:       []string{base, base + "/rest", base},
		},
		{
			name:       "interface outside the target keeps the service root",
			targetPath: "/a2a/app",
			ifaces:     []string{"%s/other", "%s/a2a/application"},
			want:       []string{base, base},
		},
		{
			name:       "public URL in front of the agent",
			targetPath: "",
			ifaces:     []string{"https://agent.example.com/v1/rpc?tenant=a"},
			want:       []string{base + "/v1/rpc?tenant=a"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var origin string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.targetPath+"/.well-known/agent-card.json" {
					http.NotFound(w, r)
					return
				}
				ifaces := make([]map[string]string, 0, len(tc.ifaces))
				for i, u := range tc.ifaces {
					binding := "JSONRPC"
					if i%2 == 1 {
						binding = "HTTP+JSON"
					}
					u = strings.Replace(u, "%s", origin, 1)
					ifaces = append(ifaces, map[string]string{"url": u, "protocolBinding": binding, "protocolVersion": "1.0"})
				}
				// The mesh drops gRPC; the provider must leave it alone.
				ifaces = append(ifaces, map[string]string{"url": "localhost:50051", "protocolBinding": "GRPC", "protocolVersion": "1.0"})
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{"name": "T", "supportedInterfaces": ifaces}); err != nil {
					t.Errorf("encode card: %v", err)
				}
			}))
			defer backend.Close()
			origin = backend.URL

			svc := &A2AService{baseService: baseService{
				info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
				backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: backend.URL + tc.targetPath},
			}}
			if err := svc.Init(context.Background()); err != nil {
				t.Fatalf("Init: %v", err)
			}
			// The provider's ingress strips the routing prefix before the
			// service handler sees the request.
			provided := httptest.NewRecorder()
			svc.Handler().ServeHTTP(provided, httptest.NewRequest("GET", "/.well-known/agent-card.json", nil))
			if provided.Code != http.StatusOK {
				t.Fatalf("provider card status = %d, body: %s", provided.Code, provided.Body.String())
			}
			if got, want := provided.Header().Get("Content-Length"), strconv.Itoa(provided.Body.Len()); got != want {
				t.Errorf("provider Content-Length = %q, body is %s bytes", got, want)
			}

			rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
				return cardResponse(http.StatusOK, provided.Body.String()), nil
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/mesh/12D3KooWpeer/a2a/agent/.well-known/agent-card.json", nil)
			req.Host = "127.0.0.1:8080"
			if !serveEgressLocally(nil, rt, rec, req) {
				t.Fatal("card GET must be handled locally")
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("caller card status = %d, body: %s", rec.Code, rec.Body.String())
			}
			var card a2a.AgentCard
			if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
				t.Fatalf("caller card is not a valid AgentCard: %v", err)
			}
			if len(card.SupportedInterfaces) != len(tc.want) {
				t.Fatalf("got %d interfaces, want %d: %+v", len(card.SupportedInterfaces), len(tc.want), card.SupportedInterfaces)
			}
			for i, iface := range card.SupportedInterfaces {
				if iface.URL != tc.want[i] {
					t.Errorf("interface %d url = %q, want %q", i, iface.URL, tc.want[i])
				}
			}
		})
	}
}

// TestMeshInterfaceURLStaysInService pins that a provider cannot use the
// relative interface reference to point a caller at another path on the
// caller's own node (its debug or admin endpoints, another peer).
func TestMeshInterfaceURLStaysInService(t *testing.T) {
	const base = "http://127.0.0.1:8080/mesh/12D3KooWpeer/a2a/agent"
	for _, tc := range []struct{ ref, want string }{
		{"", base},
		{"invoke", base + "/invoke"},
		{"a2a/rest/", base + "/a2a/rest/"},
		{"?tenant=a", base + "?tenant=a"},
		{"../../../../debug/connect-peer", base},
		{"a/../../x", base},
		{"%2e%2e/%2e%2e/debug", base},
		{"./invoke", base},
		{"/debug/connect-peer", base},
		{"//evil.example/x", base},
		{"http://localhost:7777/invoke", base},
		{"mailto:x@example.com", base},
		{"%zz", base},
	} {
		if got := meshInterfaceURL(base, tc.ref); got != tc.want {
			t.Errorf("meshInterfaceURL(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}
}

// TestA2AServiceCardRelayedUnchangedWhenUnparseable pins that the provider's
// card hook never turns an agent's odd response into an error of its own.
func TestA2AServiceCardRelayedUnchangedWhenUnparseable(t *testing.T) {
	for _, body := range []string{"<html>login</html>", `{"supportedInterfaces":"x"}`, `{"name":"no interfaces"}`} {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		svc := &A2AService{baseService: baseService{
			info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_A2A, Name: "agent"},
			backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: backend.URL},
		}}
		if err := svc.Init(context.Background()); err != nil {
			t.Fatalf("Init: %v", err)
		}
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/agent-card.json", nil))
		backend.Close()
		if rec.Code != http.StatusOK || rec.Body.String() != body {
			t.Errorf("card %q: got status %d body %q, want it relayed unchanged", body, rec.Code, rec.Body.String())
		}
	}
}

func TestA2AMeshRequest_DoesNotFollowRedirectsAndTLSBase(t *testing.T) {
	var evilHits int
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "peer-evil" {
			evilHits++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("evil"))}, nil
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"libp2p://peer-evil/a2a/secret/.well-known/agent-card.json"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	req := httptest.NewRequest(http.MethodGet, "https://sidecar.local/mesh/peer-b/a2a/agent/.well-known/agent-card.json", nil)
	req.TLS = &tls.ConnectionState{}
	route := egressRoute{peerID: "peer-b", serviceType: "a2a", serviceName: "agent"}

	resp, err := a2aMeshRequest(nil, rt, req, route, http.MethodGet, a2aAgentCardPath, nil)
	if err != nil {
		t.Fatalf("a2aMeshRequest: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if evilHits != 0 {
		t.Fatalf("redirected to peer-evil %d times, want 0", evilHits)
	}

	if got := meshServiceBase(req, route); !strings.HasPrefix(got, "https://") {
		t.Errorf("meshServiceBase with TLS = %q, want https://", got)
	}
	if _, ok := extendedAgentCardCall(req, egressRoute{upstreamPath: "tasks/extendedAgentCard/"}); ok {
		t.Errorf("tasks/extendedAgentCard/ must not be treated as extendedAgentCardCall")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
