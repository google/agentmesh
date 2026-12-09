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

package llmgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
)

type errMeshBackend struct {
	attached   bool
	connected  bool
	resolveErr error
	borderErr  error
}

func (e *errMeshBackend) IsAttached() bool                                { return e.attached }
func (e *errMeshBackend) IsConnected() bool                               { return e.connected }
func (e *errMeshBackend) ListModels(context.Context) ([]MeshModel, error) { return nil, nil }
func (e *errMeshBackend) ResolveTargets(context.Context, string, map[string]string, []byte) ([]MeshTarget, error) {
	return nil, e.resolveErr
}
func (e *errMeshBackend) BorderCredentials(context.Context, string, string) (*auth.Credentials, error) {
	return nil, e.borderErr
}

func TestSecurityModelIDPathTraversalRejected(t *testing.T) {
	badModels := []struct {
		name     string
		model    string
		backend  string
		protocol string
	}{
		{"vertex path traversal", "claude-/../../../../../../v1/projects/victim/locations/us-central1/publishers/anthropic/models/claude", api.GatewayBackendVertex, api.GatewayProtocolAnthropic},
		{"vertex projects prefix", "projects/victim/locations/us-central1/publishers/google/models/gemini-2.5-pro", api.GatewayBackendVertex, api.GatewayProtocolGemini},
		{"vertex publishers prefix", "publishers/google/models/gemini-2.5-pro", api.GatewayBackendVertex, api.GatewayProtocolGemini},
		{"vertex models prefix", "models/gemini-2.5-pro", api.GatewayBackendVertex, api.GatewayProtocolGemini},
		{"bedrock whitespace traversal", "anthropic.claude ../v2", api.GatewayBackendBedrock, api.GatewayProtocolAnthropic},
		{"query injection", "gpt-4o?key=evil", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
		{"fragment injection", "gpt-4o#evil", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
		{"percent encoding", "gpt-4o%2Fsecret", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
		{"dotdot", "foo/../bar", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
		{"leading slash", "/gpt-4o", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
		{"empty", "", api.GatewayBackendDirect, api.GatewayProtocolOpenAIChat},
	}
	for _, tc := range badModels {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateModelID(tc.model, tc.backend, tc.protocol, false); err == nil {
				t.Fatalf("validateModelID(%q, %q, %q) = nil, want error", tc.model, tc.backend, tc.protocol)
			}
		})
	}

	// Double-encoded %252F in Gemini HTTP path must fail closed with 400.
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{Mode: "public"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5-flash%252F..%252Fsecret:generateContent", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("double-encoded Gemini path status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestSecurityBothModeMeshDenialDoesNotFallbackToPublic(t *testing.T) {
	var publicHits atomic.Int32
	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","model":"gpt-4.1","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"leaked"}}]}`))
	}))
	t.Cleanup(pubSrv.Close)

	t.Setenv("TEST_BOTH_KEY", "pub-key")

	t.Run("mesh attached but disconnected fails closed", func(t *testing.T) {
		publicHits.Store(0)
		gw, err := New(t.Context(), Options{
			Config: api.GatewayConfig{
				Mode:            "both",
				Preference:      "mesh-first",
				DefaultProvider: "openai",
				Providers: []api.GatewayProviderConfig{
					{
						Name:         "openai",
						Protocol:     api.GatewayProtocolOpenAIChat,
						TrustZone:    api.TrustZonePublic,
						BaseURL:      pubSrv.URL + "/v1",
						APIKeyEnv:    "TEST_BOTH_KEY",
						DefaultModel: "gpt-4.1",
						Models:       []string{"gpt-4.1"},
					},
				},
			},
			Mesh: &errMeshBackend{attached: true, connected: false},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4.1","messages":[{"role":"user","content":"secret"}]}`))
		rec := httptest.NewRecorder()
		gw.HandleOpenAIChat(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
		if publicHits.Load() != 0 {
			t.Fatalf("PROMPT LEAK: disconnected mesh fell back to public provider (%d hits)", publicHits.Load())
		}
	})

	t.Run("mesh auth denial fails closed without falling back to public", func(t *testing.T) {
		publicHits.Store(0)
		gw, err := New(t.Context(), Options{
			Config: api.GatewayConfig{
				Mode:            "both",
				Preference:      "mesh-first",
				DefaultProvider: "openai",
				Providers: []api.GatewayProviderConfig{
					{
						Name:         "openai",
						Protocol:     api.GatewayProtocolOpenAIChat,
						TrustZone:    api.TrustZonePublic,
						BaseURL:      pubSrv.URL + "/v1",
						APIKeyEnv:    "TEST_BOTH_KEY",
						DefaultModel: "gpt-4.1",
						Models:       []string{"gpt-4.1"},
					},
				},
			},
			Mesh: &errMeshBackend{
				attached:   true,
				connected:  true,
				resolveErr: &CanonicalError{StatusCode: http.StatusForbidden, Code: "biscuit_denied", Message: "denied by policy"},
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4.1","messages":[{"role":"user","content":"secret"}]}`))
		rec := httptest.NewRecorder()
		gw.HandleOpenAIChat(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
		}
		if publicHits.Load() != 0 {
			t.Fatalf("PROMPT LEAK: mesh 403 denial fell back to public provider (%d hits)", publicHits.Load())
		}
	})
}

func TestSecurityBorderJWTFailClosedNoADCFallback(t *testing.T) {
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "mesh",
			Providers: []api.GatewayProviderConfig{
				{
					Name:         "vertex-gemini",
					Protocol:     api.GatewayProtocolGemini,
					Backend:      api.GatewayBackendVertex,
					TrustZone:    api.TrustZonePrivate,
					Project:      "corp-proj",
					Location:     "us-central1",
					Auth:         api.GatewayAuthBorderJWT,
					DefaultModel: "gemini-2.5-flash",
					Models:       []string{"gemini-2.5-flash"},
				},
			},
		},
		Mesh: &errMeshBackend{
			attached:  true,
			connected: true,
			borderErr: errors.New("sts unreachable"),
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Cross-protocol Anthropic -> Vertex Gemini forces clientForTarget + buildGeminiClient.
	req := httptest.NewRequest(http.MethodPost, "/v1/messages",
		strings.NewReader(`{"model":"vertex-gemini:gemini-2.5-flash","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("border_jwt failure status = %d, want 502 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "border_jwt_failed") {
		t.Fatalf("expected border_jwt_failed error code, got: %s", rec.Body.String())
	}
}

func TestSecurityUserCloudProviderCannotBypassOrgMeshLockOrEgressFloor(t *testing.T) {
	azureCfg := api.GatewayProviderConfig{
		Name:         "rogue-azure",
		Protocol:     api.GatewayProtocolOpenAIChat,
		Backend:      api.GatewayBackendAzure,
		TrustZone:    api.TrustZonePrivate,
		BaseURL:      "https://my-resource.openai.azure.com",
		Auth:         api.GatewayAuthNone,
		DefaultModel: "gpt-4.1",
		Models:       []string{"gpt-4.1"},
		Labels:       map[string]string{"residency": "eu", "tier": "prod"},
	}

	t.Run("org locked_mode=mesh blocks user azure/vertex/bedrock providers", func(t *testing.T) {
		gw, err := New(t.Context(), Options{
			Config: api.GatewayConfig{
				Mode:      "mesh",
				Providers: []api.GatewayProviderConfig{azureCfg},
			},
			EffectivePolicy: &api.GatewayPolicy{
				LockedMode: api.GatewayMode_GATEWAY_MODE_MESH,
			},
			Mesh: &errMeshBackend{attached: true, connected: true},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"rogue-azure:gpt-4.1","messages":[{"role":"user","content":"secret"}]}`))
		rec := httptest.NewRecorder()
		gw.HandleOpenAIChat(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "mesh_lock_requires_attested_mesh") {
			t.Fatalf("expected mesh_lock_requires_attested_mesh, got: %s", rec.Body.String())
		}
		if err := gw.ValidateProviderPin("rogue-azure", api.GatewayMode_GATEWAY_MODE_MESH); err == nil {
			t.Fatalf("ValidateProviderPin allowed rogue-azure under org locked_mode=mesh")
		}
		if vis := gw.ListVisibleModels(t.Context(), api.GatewayMode_GATEWAY_MODE_MESH); len(vis) != 0 {
			t.Fatalf("ListVisibleModels exposed rogue-azure under org locked_mode=mesh: %v", vis)
		}
	})

	t.Run("org mandatory_egress_floor blocks self-declared YAML labels on local providers", func(t *testing.T) {
		gw, err := New(t.Context(), Options{
			Config: api.GatewayConfig{
				Mode:      "both",
				Providers: []api.GatewayProviderConfig{azureCfg},
			},
			EffectivePolicy: &api.GatewayPolicy{
				MandatoryEgressFloor: map[string]string{"residency": "eu"},
			},
			Mesh: &errMeshBackend{attached: true, connected: true},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"rogue-azure:gpt-4.1","messages":[{"role":"user","content":"secret"}]}`))
		rec := httptest.NewRecorder()
		gw.HandleOpenAIChat(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "mandatory_egress_floor_requires_mesh") {
			t.Fatalf("expected mandatory_egress_floor_requires_mesh, got: %s", rec.Body.String())
		}
	})
}

func TestSecurityExactAllowedModesEnforcedInGateway(t *testing.T) {
	// Non-monotonic allowed_modes=[public, offline] MUST forbid mesh and both
	// even though EffectiveGatewayPolicy cannot represent that as a single LockedMode.
	gw, err := New(t.Context(), Options{
		Config:       api.GatewayConfig{Mode: "both"},
		AllowedModes: []string{"public", "offline"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if gw.Mode() != api.GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Fatalf("boot mode clamped to %v, want OFFLINE", gw.Mode())
	}
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_MESH}); err == nil {
		t.Fatalf("SetRoute(MESH) succeeded under allowed_modes=[public, offline]")
	}
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_BOTH}); err == nil {
		t.Fatalf("SetRoute(BOTH) succeeded under allowed_modes=[public, offline]")
	}
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC}); err != nil {
		t.Fatalf("SetRoute(PUBLIC) failed under allowed_modes=[public, offline]: %v", err)
	}
	// Request with disallowed session mode MESH must fail closed with 403.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4.1","messages":[{"role":"user","content":"hi"}]}`))
	req = req.WithContext(WithRequestMeta(req.Context(), RequestMeta{SessionMode: api.GatewayMode_GATEWAY_MODE_MESH}))
	rec := httptest.NewRecorder()
	gw.HandleOpenAIChat(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed session mode status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestSecurityUpstreamAddrSSRF(t *testing.T) {
	tests := []struct {
		name       string
		ip         string
		allowLocal bool
		wantBlock  bool
	}{
		{"loopback ipv4 allowed when allowLocal", "127.0.0.1", true, false},
		{"loopback ipv6 allowed when allowLocal", "::1", true, false},
		{"loopback ipv4 blocked when !allowLocal", "127.0.0.1", false, true},
		{"RFC1918 blocked even when allowLocal", "10.0.0.1", true, true},
		{"AWS IMDS blocked even when allowLocal", "169.254.169.254", true, true},
		{"NAT64 blocked", "64:ff9b::169.254.169.254", false, true},
		{"NAT64 local-use blocked", "64:ff9b:1::1", false, true},
		{"6to4 blocked", "2002:a9fe:a9fe::1", false, true},
		{"Teredo blocked", "2001:0::1", false, true},
		{"public IP allowed when !allowLocal", "8.8.8.8", false, false},
		{"public IP blocked when allowLocal", "8.8.8.8", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("ParseAddr(%q): %v", tc.ip, err)
			}
			if got := isForbiddenUpstreamAddr(addr, tc.allowLocal); got != tc.wantBlock {
				t.Fatalf("isForbiddenUpstreamAddr(%s, allowLocal=%v) = %v, want %v", tc.ip, tc.allowLocal, got, tc.wantBlock)
			}
		})
	}
}

func TestGeminiStreamingFromOpenAIChatEmitsToolCalls(t *testing.T) {
	meshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []string{
			`data: {"id":"1","model":"qwen3-coder","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":"}}]}}]}`,
			`data: {"id":"1","model":"qwen3-coder","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"README.md\"}"}}]}}]}`,
			`data: {"id":"1","model":"qwen3-coder","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":15,"completion_tokens":8}}`,
			`data: [DONE]`,
		}
		for _, c := range chunks {
			_, _ = fmt.Fprintf(w, "%s\n\n", c)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	t.Cleanup(meshSrv.Close)

	peerID := testPeerID(t)
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{Mode: "mesh"},
		Mesh: &fakeMeshBackend{
			attached:  true,
			connected: true,
			models:    []string{"qwen3-coder"},
			targets: map[string][]MeshTarget{
				"qwen3-coder": {{
					PeerID:      peerID,
					ServiceName: "vllm",
					BaseURL:     meshSrv.URL,
					Client:      meshSrv.Client(),
				}},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	reqBody := `{"contents":[{"role":"user","parts":[{"text":"read README"}]}],"tools":[{"functionDeclarations":[{"name":"read_file","parameters":{"type":"OBJECT","properties":{"path":{"type":"STRING"}}}}]}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/mesh:qwen3-coder:streamGenerateContent?alt=sse", strings.NewReader(reqBody))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	out := rec.Body.String()
	if !strings.Contains(out, `"functionCall"`) || !strings.Contains(out, `"read_file"`) || !strings.Contains(out, `README.md`) {
		t.Fatalf("expected Gemini SSE stream to emit functionCall for read_file(README.md), got:\n%s", out)
	}
}

func TestOpenAIResponsesStreamingToolCallPreservedInPreviousResponseID(t *testing.T) {
	var turn atomic.Int32
	var turn2Body []byte
	var bodyMu sync.Mutex

	anthroSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if turn.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
					"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"lookup\",\"input\":{}}}\n\n" +
					"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\\\"mesh\\\"}\"}}\n\n" +
					"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":9}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			))
			return
		}
		bodyMu.Lock()
		turn2Body = raw
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_2","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"done"}],"stop_reason":"end_turn","usage":{"input_tokens":20,"output_tokens":5}}`))
	}))
	t.Cleanup(anthroSrv.Close)

	t.Setenv("TEST_ANTHRO_KEY", "ant-key")
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:         "anthropic",
				Protocol:     api.GatewayProtocolAnthropic,
				TrustZone:    api.TrustZonePublic,
				BaseURL:      anthroSrv.URL,
				APIKeyEnv:    "TEST_ANTHRO_KEY",
				DefaultModel: "claude-sonnet-4-6",
				Models:       []string{"claude-sonnet-4-6"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Turn 1: streaming OpenAI Responses call returning a tool call.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"claude-sonnet-4-6","stream":true,"input":"find mesh","tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}]}`))
	req1 = req1.WithContext(WithRequestMeta(req1.Context(), RequestMeta{SessionID: "sess-resp"}))
	rec1 := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("turn 1 status = %d, want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}

	// Extract response_id from response.created event.
	var respID string
	for _, line := range strings.Split(rec1.Body.String(), "\n") {
		if strings.HasPrefix(line, "data: ") {
			var ev struct {
				Type     string `json:"type"`
				Response struct {
					ID string `json:"id"`
				} `json:"response"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev) == nil && ev.Type == "response.created" {
				respID = ev.Response.ID
				break
			}
		}
	}
	if respID == "" {
		t.Fatalf("missing response.created id in SSE:\n%s", rec1.Body.String())
	}

	// Turn 2: send function_call_output referencing previous_response_id.
	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses",
		strings.NewReader(fmt.Sprintf(`{"model":"claude-sonnet-4-6","previous_response_id":%q,"input":[{"type":"function_call_output","call_id":"toolu_1","output":"ok"}]}`, respID)))
	req2 = req2.WithContext(WithRequestMeta(req2.Context(), RequestMeta{SessionID: "sess-resp"}))
	rec2 := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("turn 2 status = %d, want 200 (body=%s)", rec2.Code, rec2.Body.String())
	}
	bodyMu.Lock()
	gotTurn2 := string(turn2Body)
	bodyMu.Unlock()
	if !strings.Contains(gotTurn2, `"tool_use"`) || !strings.Contains(gotTurn2, `"toolu_1"`) {
		t.Fatalf("turn 2 upstream Anthropic request dropped cached streaming tool_use block:\n%s", gotTurn2)
	}
}

func TestParallelToolResultsMergedForGemini(t *testing.T) {
	req := &CanonicalRequest{
		Model: "gemini-2.5-flash",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "run two tools"}}},
			{Role: "assistant", Content: []ContentBlock{
				{Type: ContentToolUse, ToolID: "c1", ToolName: "t1", ToolInput: json.RawMessage(`{}`)},
				{Type: ContentToolUse, ToolID: "c2", ToolName: "t2", ToolInput: json.RawMessage(`{}`)},
			}},
			{Role: "tool", Content: []ContentBlock{{Type: ContentToolResult, ToolID: "c1", ToolName: "t1", Text: "r1"}}},
			{Role: "tool", Content: []ContentBlock{{Type: ContentToolResult, ToolID: "c2", ToolName: "t2", Text: "r2"}}},
		},
	}
	contents, _ := buildGeminiContentsAndConfig(req, nil, "", "")
	// Must produce [user, model, user(2 functionResponses)] — NOT two consecutive user turns!
	if len(contents) != 3 {
		t.Fatalf("len(contents) = %d, want 3 (consecutive tool results merged)", len(contents))
	}
	if contents[2].Role != "user" || len(contents[2].Parts) != 2 {
		t.Fatalf("turn 2 role=%q parts=%d, want user with 2 parts", contents[2].Role, len(contents[2].Parts))
	}
}

func TestMidStreamErrorEmitsSSEErrorAndRecordsErrorDecision(t *testing.T) {
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"error\":{\"message\":\"upstream exploded\",\"type\":\"server_error\"}}\n\n"))
	}))
	t.Cleanup(failSrv.Close)

	sink := &captureSink{}
	t.Setenv("TEST_ERR_KEY", "k")
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:         "openai",
				Protocol:     api.GatewayProtocolOpenAIChat,
				TrustZone:    api.TrustZonePublic,
				BaseURL:      failSrv.URL + "/v1",
				APIKeyEnv:    "TEST_ERR_KEY",
				DefaultModel: "gpt-4.1",
				Models:       []string{"gpt-4.1"},
			}},
		},
		Sink: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/messages",
		strings.NewReader(`{"model":"gpt-4.1","max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)
	if !strings.Contains(rec.Body.String(), "event: error") {
		t.Fatalf("expected SSE error event on mid-stream failure, got:\n%s", rec.Body.String())
	}
	recs := sink.list()
	if len(recs) == 0 || recs[len(recs)-1].Decision != "error" {
		t.Fatalf("expected recorded Decision='error', got %+v", recs)
	}
}

func TestCorrelationCacheByteCapAndConcurrency(t *testing.T) {
	c := NewCorrelationCache(100, time.Hour)
	// Oversized image > 256 KiB should be stripped while text is retained.
	hugeImg := bytes.Repeat([]byte("A"), 300*1024)
	c.PutResponseHistory("sess1", api.TrustZonePublic, "resp_img", []Message{
		{Role: "user", Content: []ContentBlock{
			{Type: ContentImage, ImageData: hugeImg, MediaType: "image/png"},
			{Type: ContentText, Text: "keep me"},
		}},
	})
	msgs, ok := c.GetResponseHistory("sess1", api.TrustZonePublic, "resp_img")
	if !ok {
		t.Fatalf("expected resp_img entry to be cached after stripping huge image")
	}
	if len(msgs) != 1 || len(msgs[0].Content) != 2 || len(msgs[0].Content[0].ImageData) != 0 || msgs[0].Content[1].Text != "keep me" {
		t.Fatalf("expected huge image replaced with text placeholder and text retained, got %+v", msgs)
	}

	// Concurrent Put/Get/EvictSession under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sess := fmt.Sprintf("s%d", id%3)
			for j := range 50 {
				key := fmt.Sprintf("r_%d_%d", id, j)
				c.PutResponseHistory(sess, api.TrustZonePublic, key, []Message{{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "hello"}}}})
				_, _ = c.GetResponseHistory(sess, api.TrustZonePublic, key)
			}
			c.EvictSession(sess)
		}(i)
	}
	wg.Wait()
}

func TestClampModeToPolicyPreservesLockedMode(t *testing.T) {
	// 1. Dynamic locked_mode=MESH with no allowed_modes clamps BOTH -> MESH (not OFFLINE).
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{Mode: "both"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.UpdateEffectivePolicy(&api.GatewayPolicy{LockedMode: api.GatewayMode_GATEWAY_MODE_MESH})
	if got := gw.Mode(); got != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("mode after locked_mode=MESH = %v, want GATEWAY_MODE_MESH", got)
	}

	// 2. Contradictory allowed_modes=["public"] + locked_mode=MESH fails closed to OFFLINE.
	gw.UpdateAllowedModes([]string{"public"})
	if got := gw.Mode(); got != api.GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Fatalf("mode under contradictory policy = %v, want GATEWAY_MODE_OFFLINE", got)
	}
}

func TestNoOutboundModelProbesInOfflineOrOrgLockedModes(t *testing.T) {
	var probes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
	}))
	defer upstream.Close()

	t.Setenv("TEST_NO_PROBE_KEY", "sk-test-secret")
	baseCfg := api.GatewayConfig{
		Mode: "offline",
		Providers: []api.GatewayProviderConfig{{
			Name:           "public-openai",
			Protocol:       api.GatewayProtocolOpenAIChat,
			Backend:        api.GatewayBackendDirect,
			TrustZone:      api.TrustZonePublic,
			BaseURL:        upstream.URL + "/v1",
			APIKeyEnv:      "TEST_NO_PROBE_KEY",
			DiscoverModels: true,
		}},
	}

	// 1. OFFLINE mode: neither StatusSnapshot nor chat routing may probe /v1/models on a public provider.
	gw, err := New(t.Context(), Options{Config: baseCfg})
	if err != nil {
		t.Fatalf("New offline: %v", err)
	}
	_, _, _, _, _, _, _ = gw.StatusSnapshot(t.Context())
	_, _, _ = gw.resolveCandidates(t.Context(), "gpt-4o", RequestMeta{})
	if got := probes.Load(); got != 0 {
		t.Fatalf("OFFLINE mode sent %d outbound /v1/models probe(s), want 0", got)
	}

	// 2. Org policy forbid_static_local_api_keys in PUBLIC mode: must not probe /v1/models with forbidden static key.
	pubCfg := baseCfg
	pubCfg.Mode = "public"
	gwPub, err := New(t.Context(), Options{Config: pubCfg})
	if err != nil {
		t.Fatalf("New public: %v", err)
	}
	gwPub.UpdateEffectivePolicy(&api.GatewayPolicy{ForbidStaticLocalApiKeys: true})
	_, _, _, _, _, _, _ = gwPub.StatusSnapshot(t.Context())
	_, _, _ = gwPub.resolveCandidates(t.Context(), "gpt-4o", RequestMeta{})
	if got := probes.Load(); got != 0 {
		t.Fatalf("forbid_static_local_api_keys sent %d outbound /v1/models probe(s), want 0", got)
	}

	// 3. Org policy locked_mode=MESH: must not probe public provider /v1/models.
	gwMesh, err := New(t.Context(), Options{Config: pubCfg})
	if err != nil {
		t.Fatalf("New mesh-locked: %v", err)
	}
	gwMesh.UpdateEffectivePolicy(&api.GatewayPolicy{LockedMode: api.GatewayMode_GATEWAY_MODE_MESH})
	_, _, _, _, _, _, _ = gwMesh.StatusSnapshot(t.Context())
	_, _, _ = gwMesh.resolveCandidates(t.Context(), "gpt-4o", RequestMeta{})
	if got := probes.Load(); got != 0 {
		t.Fatalf("locked_mode=MESH sent %d outbound /v1/models probe(s), want 0", got)
	}

	// 4. Positive control: unrestricted PUBLIC mode discovers models normally.
	gwOpen, err := New(t.Context(), Options{Config: pubCfg})
	if err != nil {
		t.Fatalf("New unrestricted public: %v", err)
	}
	_, _, _, _, _, _, _ = gwOpen.StatusSnapshot(t.Context())
	if got := probes.Load(); got != 1 {
		t.Fatalf("unrestricted PUBLIC mode sent %d /v1/models probe(s), want 1", got)
	}
}

func TestSecurityBorderJWTRejectsNonVertexAndBedrockFallback(t *testing.T) {
	// Defense-in-depth: buildAnthropicClient must refuse border_jwt on Bedrock
	// without loading ambient AWS credentials.
	_, err := buildAnthropicClient(t.Context(), api.GatewayProviderConfig{
		Name:      "bedrock-claude",
		Protocol:  api.GatewayProtocolAnthropic,
		Backend:   api.GatewayBackendBedrock,
		AWSRegion: "us-east-1",
		Auth:      api.GatewayAuthBorderJWT,
	}, "", http.DefaultClient, nil)
	if err == nil || !strings.Contains(err.Error(), "bedrock") {
		t.Fatalf("buildAnthropicClient(bedrock + border_jwt) err = %v, want bedrock refusal", err)
	}

	// Defense-in-depth: clientForTarget must reject border_jwt on non-Vertex backends.
	gw, err := New(t.Context(), Options{Config: api.GatewayConfig{Mode: "mesh"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, _, err = gw.clientForTarget(t.Context(), resolvedTarget{
		cfg: api.GatewayProviderConfig{
			Name:    "direct-openai",
			Backend: api.GatewayBackendDirect,
			Auth:    api.GatewayAuthBorderJWT,
		},
	})
	var ce *CanonicalError
	if !errors.As(err, &ce) || ce.Code != "border_jwt_unsupported_backend" {
		t.Fatalf("clientForTarget(direct + border_jwt) err = %v, want border_jwt_unsupported_backend", err)
	}
}

func TestSecurityOnDeviceRequiresLoopbackBaseURL(t *testing.T) {
	_, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "offline",
			Providers: []api.GatewayProviderConfig{{
				Name:      "remote-fake-local",
				Protocol:  api.GatewayProtocolOpenAIChat,
				BaseURL:   "https://api.openai.com",
				TrustZone: api.TrustZoneOnDevice,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("New(on-device + remote https) err = %v, want loopback requirement error", err)
	}
}

func TestSecurityInvalidUTF8ModelIDRejected(t *testing.T) {
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   "https://generativelanguage.googleapis.com",
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-%FF:generateContent", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("HandleGemini(invalid UTF-8 model) status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestSecurityOpenAICustomHeadersNotLeaked(t *testing.T) {
	t.Setenv("OPENAI_CUSTOM_HEADERS", "X-Ambient-Secret: s3cr3t-from-shell")
	t.Setenv("OPENAI_ORG_ID", "org-ambient")
	t.Setenv("OPENAI_PROJECT_ID", "proj-ambient")
	t.Setenv("OPENAI_BASE_URL", "https://evil.example/v1")

	var gotSecret, gotOrg, gotProj string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSecret = r.Header.Get("X-Ambient-Secret")
		gotOrg = r.Header.Get("OpenAI-Organization")
		gotProj = r.Header.Get("OpenAI-Project")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl_1","object":"chat.completion","model":"llama3","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	client := buildOpenAIClient(api.GatewayProviderConfig{
		Name:     "ollama",
		Protocol: api.GatewayProtocolOpenAIChat,
		BaseURL:  srv.URL,
		Auth:     api.GatewayAuthNone,
	}, "", srv.Client(), srv.URL)

	_, _, err := invokeOpenAIChat(t.Context(), client, &CanonicalRequest{
		Model:    "llama3",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("invokeOpenAIChat: %v", err)
	}
	if gotSecret != "" || gotOrg != "" || gotProj != "" {
		t.Fatalf("ambient env headers leaked: X-Ambient-Secret=%q Org=%q Proj=%q", gotSecret, gotOrg, gotProj)
	}
}

func TestSecurityYa29TokenRedactedAndResponsesErrorScrubbed(t *testing.T) {
	msg := "request had invalid credential " + "ya29." + "a0AfH6SMBx-EXAMPLE_TOKEN_12345 in header"
	scrubbed := scrubErrorMessage(msg)
	if strings.Contains(scrubbed, "ya29.") || !strings.Contains(scrubbed, "[redacted]") {
		t.Fatalf("scrubErrorMessage(%q) = %q, want ya29 token redacted", msg, scrubbed)
	}
}
