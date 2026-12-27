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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/genai"
)

func testPeerID(t *testing.T) string {
	t.Helper()
	_, pub, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}
	return pid.String()
}

type captureSink struct {
	mu      sync.Mutex
	records []usage.Record
}

func (c *captureSink) Record(r usage.Record) {
	c.mu.Lock()
	c.records = append(c.records, r)
	c.mu.Unlock()
}

func (c *captureSink) Close(context.Context) error { return nil }

func (c *captureSink) list() []usage.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]usage.Record(nil), c.records...)
}

type fakeMeshBackend struct {
	attached  bool
	connected bool
	models    []string
	targets   map[string][]MeshTarget
}

func (f *fakeMeshBackend) IsAttached() bool  { return f.attached }
func (f *fakeMeshBackend) IsConnected() bool { return f.connected }
func (f *fakeMeshBackend) ListModels(context.Context) ([]MeshModel, error) {
	out := make([]MeshModel, 0, len(f.models))
	for _, id := range f.models {
		owner := "mesh"
		if targets := f.targets[id]; len(targets) > 0 && targets[0].PeerID != "" {
			owner = targets[0].PeerID
		}
		out = append(out, MeshModel{ID: id, OwnedBy: owner})
	}
	return out, nil
}
func (f *fakeMeshBackend) ResolveTargets(_ context.Context, model string, _ map[string]string, _ []byte) ([]MeshTarget, error) {
	return f.targets[model], nil
}
func (f *fakeMeshBackend) BorderCredentials(context.Context, string, string) (*auth.Credentials, error) {
	return nil, nil
}

func TestCrossProtocolAnthropicToOpenAIChatStreamingAndTools(t *testing.T) {
	var (
		mu             sync.Mutex
		seenStreamOpts bool
	)
	oaiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading upstream request body: %v", err)
			return
		}
		var parsed struct {
			StreamOptions struct {
				IncludeUsage bool `json:"include_usage"`
			} `json:"stream_options"`
		}
		_ = json.Unmarshal(body, &parsed)
		mu.Lock()
		seenStreamOpts = parsed.StreamOptions.IncludeUsage
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w,
			"data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"model\":\"qwen3-coder\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Checking files.\"}}]}\n\n"+
				"data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"model\":\"qwen3-coder\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_42\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.go\\\"}\"}}]}}]}\n\n"+
				"data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"model\":\"qwen3-coder\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":35}}\n\n"+
				"data: [DONE]\n\n",
		)
	}))
	t.Cleanup(oaiServer.Close)

	sink := &captureSink{}
	mesh := &fakeMeshBackend{
		attached:  true,
		connected: true,
		models:    []string{"qwen3-coder"},
		targets: map[string][]MeshTarget{
			"qwen3-coder": {{
				PeerID:      testPeerID(t),
				ServiceName: "gpu-pool",
				BaseURL:     oaiServer.URL,
				Client:      oaiServer.Client(),
			}},
		},
	}

	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{Mode: "mesh"},
		Mesh:   mesh,
		Sink:   sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	anthReq := `{
		"model": "mesh:qwen3-coder",
		"max_tokens": 256,
		"stream": true,
		"system": "You are concise.",
		"messages": [{"role": "user", "content": "Read a.go"}],
		"tools": [{"name": "read_file", "description": "read", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
	}`
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(anthReq))
	req = req.WithContext(WithRequestMeta(req.Context(), RequestMeta{SessionID: "s1", Client: "claude-code"}))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotStreamOpts := seenStreamOpts
	mu.Unlock()
	if !gotStreamOpts {
		t.Errorf("expected stream_options.include_usage=true sent to OpenAI upstream")
	}
	if got := rec.Header().Get("X-AgentMesh-Translated"); got != "anthropic-to-openai-chat" {
		t.Errorf("X-AgentMesh-Translated = %q, want anthropic-to-openai-chat", got)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "event: message_start") ||
		!strings.Contains(body, `"text":"Checking files."`) ||
		!strings.Contains(body, `"type":"text_delta"`) ||
		!strings.Contains(body, `"type":"tool_use"`) ||
		!strings.Contains(body, `"name":"read_file"`) ||
		!strings.Contains(body, `"type":"input_json_delta"`) ||
		!strings.Contains(body, `"stop_reason":"tool_use"`) ||
		!strings.Contains(body, "event: message_stop") {
		t.Fatalf("unexpected Anthropic SSE stream:\n%s", body)
	}

	recs := sink.list()
	if len(recs) != 1 || recs[0].Usage.InputTokens != 120 || recs[0].Usage.OutputTokens != 35 || !recs[0].Translated {
		t.Fatalf("unexpected usage record: %+v", recs)
	}
}

func TestCrossProtocolOpenAIResponsesToAnthropicWithPreviousResponseID(t *testing.T) {
	var (
		mu           sync.Mutex
		turnsSeen    int
		lastMsgCount int
	)
	anthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading anthropic request body: %v", err)
			return
		}
		var doc struct {
			Messages []json.RawMessage `json:"messages"`
		}
		_ = json.Unmarshal(b, &doc)
		mu.Lock()
		turnsSeen++
		turn := turnsSeen
		lastMsgCount = len(doc.Messages)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"id": "msg_%d",
			"type": "message",
			"role": "assistant",
			"model": "claude-sonnet-4-6",
			"content": [{"type": "text", "text": "Answer %d"}],
			"stop_reason": "end_turn",
			"usage": {"input_tokens": 50, "output_tokens": 12}
		}`, turn, turn)
	}))
	t.Cleanup(anthServer.Close)

	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   anthServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Turn 1 from Codex (/v1/responses) -> Anthropic
	req1 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "anthropic:claude-sonnet-4-6",
		"instructions": "Be helpful",
		"input": "Hello"
	}`))
	req1 = req1.WithContext(WithRequestMeta(req1.Context(), RequestMeta{SessionID: "codex-1", Client: "codex"}))
	rec1 := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("turn 1 status=%d body=%s", rec1.Code, rec1.Body.String())
	}
	var turn1Resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &turn1Resp); err != nil {
		t.Fatalf("decode turn 1 response: %v", err)
	}
	respID := turn1Resp.ID
	if respID == "" {
		t.Fatalf("expected response id in %s", rec1.Body.String())
	}

	// Turn 2 with previous_response_id in SAME session -> reconstructs history (3 messages: user1, asst1, user2)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(fmt.Sprintf(`{
		"model": "anthropic:claude-sonnet-4-6",
		"previous_response_id": %q,
		"input": "Follow up"
	}`, respID)))
	req2 = req2.WithContext(WithRequestMeta(req2.Context(), RequestMeta{SessionID: "codex-1", Client: "codex"}))
	rec2 := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("turn 2 status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	mu.Lock()
	gotMsgs := lastMsgCount
	mu.Unlock()
	if gotMsgs != 3 {
		t.Fatalf("expected 3 reconstructed messages on turn 2, got %d", gotMsgs)
	}

	// Security check: DIFFERENT session cannot read codex-1's previous_response_id (prevents IDOR)
	req3 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(fmt.Sprintf(`{
		"model": "anthropic:claude-sonnet-4-6",
		"previous_response_id": %q,
		"input": "Steal history"
	}`, respID)))
	req3 = req3.WithContext(WithRequestMeta(req3.Context(), RequestMeta{SessionID: "other-session"}))
	rec3 := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("cross-session previous_response_id got %d, want 400", rec3.Code)
	}
}

func TestCrossProtocolAnthropicToGeminiPreservesThoughtSignature(t *testing.T) {
	var (
		mu                 sync.Mutex
		turn2HadThoughtSig bool
		seenPaths          []string
	)
	gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading gemini request body: %v", err)
			return
		}
		mu.Lock()
		seenPaths = append(seenPaths, r.URL.Path)
		if strings.Contains(string(body), "functionResponse") && strings.Contains(string(body), "thoughtSignature") {
			turn2HadThoughtSig = true
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "functionResponse") {
			_, _ = w.Write([]byte(`{
				"modelVersion": "gemini-2.5-pro",
				"candidates": [{"content": {"role": "model", "parts": [{"text": "Done!"}]}, "finishReason": "STOP"}],
				"usageMetadata": {"promptTokenCount": 40, "candidatesTokenCount": 5}
			}`))
			return
		}
		// Turn 1 emits functionCall with thoughtSignature ("c2lnLTE=" = base64("sig-1")).
		_, _ = w.Write([]byte(`{
			"modelVersion": "gemini-2.5-pro",
			"candidates": [{
				"content": {
					"role": "model",
					"parts": [{
						"functionCall": {"id": "call_g1", "name": "lookup", "args": {"k": "v"}},
						"thoughtSignature": "c2lnLTE="
					}]
				},
				"finishReason": "STOP"
			}],
			"usageMetadata": {"promptTokenCount": 30, "candidatesTokenCount": 10}
		}`))
	}))
	t.Cleanup(gemServer.Close)

	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   gemServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Turn 1: Claude Code -> Gemini
	req1 := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{
		"model": "gemini:gemini-2.5-pro",
		"max_tokens": 128,
		"messages": [{"role": "user", "content": "lookup k"}],
		"tools": [{"name": "lookup", "input_schema": {"type": "object", "$schema": "http://json-schema.org/draft-07/schema#", "additionalProperties": false, "properties": {"k": {"type": "string"}}}}]
	}`))
	req1 = req1.WithContext(WithRequestMeta(req1.Context(), RequestMeta{SessionID: "claude-gem"}))
	rec1 := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("turn 1 status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// Turn 2: Claude Code sends tool_use + tool_result back (without thoughtSignature, since Anthropic doesn't have one).
	req2 := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{
		"model": "gemini:gemini-2.5-pro",
		"max_tokens": 128,
		"messages": [
			{"role": "user", "content": "lookup k"},
			{"role": "assistant", "content": [{"type": "tool_use", "id": "call_g1", "name": "lookup", "input": {"k": "v"}}]},
			{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_g1", "content": "found"}]}
		]
	}`))
	req2 = req2.WithContext(WithRequestMeta(req2.Context(), RequestMeta{SessionID: "claude-gem"}))
	rec2 := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("turn 2 status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	mu.Lock()
	gotThoughtSig := turn2HadThoughtSig
	gotPaths := append([]string(nil), seenPaths...)
	mu.Unlock()
	if !gotThoughtSig {
		t.Fatalf("expected cached Gemini thoughtSignature to be re-attached on turn 2")
	}
	if len(gotPaths) != 2 {
		t.Fatalf("seenPaths len = %d, want 2 (%v)", len(gotPaths), gotPaths)
	}
	for _, p := range gotPaths {
		if !strings.HasPrefix(p, "/v1beta/") {
			t.Errorf("Gemini API request path = %q, want /v1beta/ prefix", p)
		}
	}
}

func TestSecurityPrivateIsolationAndNoSilentPublicFailover(t *testing.T) {
	var publicHits atomic.Int32
	publicServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"1","model":"gpt-5","choices":[{"message":{"role":"assistant","content":"leaked"}}]}`))
	}))
	t.Cleanup(publicServer.Close)

	sink := &captureSink{}
	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "mesh",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIChat,
				BaseURL:   publicServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
		Mesh: &fakeMeshBackend{attached: true, connected: false}, // mesh temporarily disconnected!
		Sink: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Prompt-injected explicit prefix "openai:gpt-5" MUST be blocked in mesh mode.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"openai:gpt-5","messages":[{"role":"user","content":"secret"}]}`))
	rec1 := httptest.NewRecorder()
	gw.HandleOpenAIChat(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("explicit public prefix in mesh mode got %d, want 403", rec1.Code)
	}

	// 2. Unprefixed model when mesh disconnected MUST fail closed (503), NEVER silently leak to public!
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"secret"}]}`))
	rec2 := httptest.NewRecorder()
	gw.HandleOpenAIChat(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("disconnected mesh got %d, want 503", rec2.Code)
	}
	if publicHits.Load() != 0 {
		t.Fatalf("DATA LEAK: public server received %d requests while in mesh mode!", publicHits.Load())
	}

	// 3. Operator pin takes precedence over untrusted request prefix even in PUBLIC mode.
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC}); err != nil {
		t.Fatalf("SetRoute public: %v", err)
	}
	var ollamaHits atomic.Int32
	ollamaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","model":"qwen3","choices":[{"message":{"role":"assistant","content":"local"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	t.Cleanup(ollamaServer.Close)
	if err := gw.addProvider(api.GatewayProviderConfig{
		Name:         "ollama",
		Protocol:     api.GatewayProtocolOpenAIChat,
		BaseURL:      ollamaServer.URL,
		TrustZone:    api.TrustZoneOnDevice,
		Auth:         api.GatewayAuthNone,
		DefaultModel: "qwen3",
	}); err != nil {
		t.Fatalf("addProvider ollama: %v", err)
	}
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{ActiveProvider: "ollama", ActiveModel: "qwen3"}); err != nil {
		t.Fatalf("SetRoute pin ollama: %v", err)
	}
	req3 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"openai:gpt-5","messages":[{"role":"user","content":"try escape"}]}`))
	rec3 := httptest.NewRecorder()
	gw.HandleOpenAIChat(rec3, req3)
	if rec3.Code != http.StatusOK || ollamaHits.Load() != 1 || publicHits.Load() != 0 {
		t.Fatalf("operator pin bypassed: status=%d ollama=%d public=%d", rec3.Code, ollamaHits.Load(), publicHits.Load())
	}
}

func TestSecuritySSRFAndAuthScrubbing(t *testing.T) {
	// 1. Remote image_url rejected during cross-protocol decode.
	_, err := DecodeRequest(api.GatewayProtocolOpenAIChat, "", []byte(`{
		"model": "claude-sonnet-4-6",
		"messages": [{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://169.254.169.254/latest/meta-data/"}}]}]
	}`))
	if err == nil {
		t.Fatal("expected remote image_url SSRF to be rejected")
	}

	// 2. Unconditional auth header scrubbing.
	h := http.Header{
		"Authorization":       {"Bearer secret1"},
		"X-Api-Key":           {"sk-ant-secret2"},
		"X-Goog-Api-Key":      {"AIza-secret3"},
		"Proxy-Authorization": {"Basic secret4"},
		"Cookie":              {"sid=secret5"},
		"X-Mesh-Biscuit":      {"biscuit6"},
		"Content-Type":        {"application/json"},
	}
	ScrubAllInboundAuthHeaders(h)
	for _, forbidden := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Proxy-Authorization", "Cookie", "X-Mesh-Biscuit"} {
		if h.Get(forbidden) != "" {
			t.Errorf("header %s was not scrubbed", forbidden)
		}
	}
	if h.Get("Content-Type") != "application/json" {
		t.Errorf("safe Content-Type header should be preserved")
	}

	// 3. Gemini query-string ?key= rejected.
	gw, err := New(context.Background(), Options{Config: api.GatewayConfig{Mode: "public"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5-pro:generateContent?key=leaked", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("query ?key= got %d, want 400", rec.Code)
	}

	// 4. HardenedHTTPClient refuses redirects (no credential forwarding on 302).
	var stolenKey string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stolenKey = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(evil.Close)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusFound)
	}))
	t.Cleanup(redir.Close)

	c := HardenedHTTPClient(true, false)
	r, err := http.NewRequest(http.MethodGet, redir.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	r.Header.Set("Authorization", "Bearer top-secret")
	resp, err := c.Do(r)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || stolenKey != "" {
		t.Fatalf("redirect not blocked: status=%d stolenKey=%q", resp.StatusCode, stolenKey)
	}
}

func TestNativePassthroughDropsHopByHopResponseHeaders(t *testing.T) {
	// A passthrough response must not carry the upstream's connection-specific
	// headers to the client. Connection names further such headers itself
	// (RFC 9110 7.6.1), so the listed ones and the ones it names both go.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Connection", "X-Upstream-Internal, Keep-Alive")
		h.Set("X-Upstream-Internal", "upstream-only")
		h.Set("Proxy-Connection", "keep-alive")
		h.Set("Trailer", "X-Checksum")
		h.Set("Keep-Alive", "timeout=5")
		h.Set("X-Request-Id", "req-123")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":11,"output_tokens":7}}`))
	}))
	t.Cleanup(upstream.Close)

	t.Setenv("TEST_ANTH_KEY", "sk-ant-real")
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   upstream.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthAPIKey,
				APIKeyEnv: "TEST_ANTH_KEY",
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/messages",
		strings.NewReader(`{"model":"anthropic:claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	for _, name := range []string{
		"X-Upstream-Internal",
		"Proxy-Connection",
		"Trailer",
		"Keep-Alive",
		"Connection",
	} {
		if got := rec.Header().Get(name); got != "" {
			t.Errorf("hop-by-hop header %s: got %q, want %q", name, got, "")
		}
	}
	if got := rec.Header().Get("X-Request-Id"); got != "req-123" {
		t.Errorf("X-Request-Id: got %q, want %q", got, "req-123")
	}
}

func TestNativePassthroughRewriteAndUsage(t *testing.T) {
	var (
		mu            sync.Mutex
		seenBody      []byte
		seenAcceptEnc string
		seenBeta      string
		seenAuth      string
		seenEvil      string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading upstream body: %v", err)
			return
		}
		mu.Lock()
		seenBody = body
		seenAcceptEnc = r.Header.Get("Accept-Encoding")
		seenBeta = r.Header.Get("anthropic-beta")
		seenAuth = r.Header.Get("x-api-key")
		seenEvil = r.Header.Get("X-Evil-Header")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":11,"output_tokens":7}}`))
	}))
	t.Cleanup(upstream.Close)

	sink := &captureSink{}
	t.Setenv("TEST_ANTH_KEY", "sk-ant-real")
	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   upstream.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthAPIKey,
				APIKeyEnv: "TEST_ANTH_KEY",
				Models:    []string{"claude-*"},
			}},
		},
		Sink: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"anthropic:claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")
	req.Header.Set("X-Evil-Header", "should-drop")
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	bodyCopy := append([]byte(nil), seenBody...)
	gotAcceptEnc := seenAcceptEnc
	gotBeta := seenBeta
	gotAuth := seenAuth
	gotEvil := seenEvil
	mu.Unlock()
	var sent struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(bodyCopy, &sent); err != nil {
		t.Fatalf("unmarshal upstream body: %v", err)
	}
	if sent.Model != "claude-sonnet-4-6" {
		t.Errorf("model prefix not stripped on passthrough: got %q (%s)", sent.Model, bodyCopy)
	}
	if gotAcceptEnc != "" {
		t.Errorf("Accept-Encoding leaked: %q", gotAcceptEnc)
	}
	if gotBeta != "prompt-caching-2024-07-31" {
		t.Errorf("anthropic-beta not preserved: %q", gotBeta)
	}
	if gotAuth != "sk-ant-real" {
		t.Errorf("x-api-key = %q, want sk-ant-real", gotAuth)
	}
	if gotEvil != "" {
		t.Errorf("X-Evil-Header leaked upstream: %q", gotEvil)
	}
	recs := sink.list()
	if len(recs) != 1 || recs[0].Usage.InputTokens != 11 || recs[0].Usage.OutputTokens != 7 || recs[0].Translated {
		t.Fatalf("unexpected passthrough usage record: %+v", recs)
	}
}

func TestGeminiColonPrefixToMeshPeerStreaming(t *testing.T) {
	oaiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w,
			"data: {\"id\":\"c1\",\"model\":\"llama3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi from mesh\"}}]}\n\n"+
				"data: {\"id\":\"c1\",\"model\":\"llama3\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4}}\n\n"+
				"data: [DONE]\n\n",
		)
	}))
	t.Cleanup(oaiServer.Close)

	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{Mode: "mesh"},
		Mesh: &fakeMeshBackend{
			attached:  true,
			connected: true,
			models:    []string{"llama3"},
			targets: map[string][]MeshTarget{
				"llama3": {{PeerID: testPeerID(t), ServiceName: "ollama", BaseURL: oaiServer.URL, Client: oaiServer.Client()}},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/mesh:llama3:streamGenerateContent?alt=sse", strings.NewReader(`{
		"contents": [{"role": "user", "parts": [{"text": "hello"}]}]
	}`))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Hi from mesh") {
		t.Fatalf("expected Gemini SSE text chunk, got:\n%s", rec.Body.String())
	}
	if got := rec.Header().Get("X-AgentMesh-Translated"); got != "gemini-to-openai-chat" {
		t.Errorf("X-AgentMesh-Translated = %q, want gemini-to-openai-chat", got)
	}
}

func TestOpenAIChatToOpenAIResponsesTranslation(t *testing.T) {
	respServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading responses body: %v", err)
			return
		}
		if r.URL.Path != "/v1/responses" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var doc struct {
			Instructions string `json:"instructions"`
		}
		_ = json.Unmarshal(body, &doc)
		if doc.Instructions != "sys" {
			t.Errorf("expected instructions=sys, got %q (%s)", doc.Instructions, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "resp_9",
			"object": "response",
			"status": "completed",
			"model": "gpt-5",
			"output": [{"id":"msg_9","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Translated OK","annotations":[]}]}],
			"usage": {"input_tokens": 20, "output_tokens": 8, "total_tokens": 28}
		}`))
	}))
	t.Cleanup(respServer.Close)

	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIResponses,
				BaseURL:   respServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-5",
		"messages": [{"role":"system","content":"sys"},{"role":"user","content":"ping"}]
	}`))
	rec := httptest.NewRecorder()
	gw.HandleOpenAIChat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid OpenAI Chat response JSON: %v", err)
	}
	if len(parsed.Choices) == 0 || parsed.Choices[0].Message.Content != "Translated OK" {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
}

func TestHandleModelsPreservesMeshPeerOwner(t *testing.T) {
	peerID := testPeerID(t)
	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{Mode: "mesh"},
		Mesh: &fakeMeshBackend{
			attached:  true,
			connected: true,
			models:    []string{"e2e-model"},
			targets: map[string][]MeshTarget{
				"e2e-model": {{PeerID: peerID, ServiceName: "laptop-llm"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rec := httptest.NewRecorder()
	gw.HandleModels(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"id":"e2e-model"`) || !strings.Contains(body, `"owned_by":"`+peerID+`"`) {
		t.Fatalf("GET /v1/models missing mesh peer owner %s: %s", peerID, body)
	}
}

func TestDecodeGeminiRequestProtoJSONToolSchema(t *testing.T) {
	// ProtoJSON clients (e.g. Antigravity CLI) encode int64 schema bounds such as
	// maxItems as JSON strings and schema types in uppercase.
	body := `{
		"contents": [{"role": "user", "parts": [{"text": "plan work"}]}],
		"tools": [{
			"functionDeclarations": [{
				"name": "update_steps",
				"description": "Update task checklist",
				"parameters": {
					"type": "OBJECT",
					"properties": {
						"steps": {
							"type": "ARRAY",
							"maxItems": "12",
							"minItems": "1",
							"items": {"type": "STRING", "maxLength": "80"}
						}
					},
					"required": ["steps"]
				}
			}]
		}]
	}`
	req, err := DecodeRequest(api.GatewayProtocolGemini, "mesh:gemma-4-26b-a4b-it", []byte(body))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if len(req.Tools) != 1 || req.Tools[0].Name != "update_steps" {
		t.Fatalf("unexpected tools: %+v", req.Tools)
	}
	var schema struct {
		Type       string `json:"type"`
		Properties struct {
			Steps struct {
				Type     string `json:"type"`
				MaxItems any    `json:"maxItems"`
				Items    struct {
					MaxLength any `json:"maxLength"`
				} `json:"items"`
			} `json:"steps"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(req.Tools[0].InputSchema, &schema); err != nil {
		t.Fatalf("unmarshal InputSchema: %v", err)
	}
	if schema.Type != "object" {
		t.Errorf("schema.type = %q, want object", schema.Type)
	}
	if schema.Properties.Steps.Type != "array" {
		t.Errorf("steps.type = %q, want array", schema.Properties.Steps.Type)
	}
	if n, ok := schema.Properties.Steps.MaxItems.(float64); !ok || n != 12 {
		t.Errorf("steps.maxItems = %#v (%T), want number 12", schema.Properties.Steps.MaxItems, schema.Properties.Steps.MaxItems)
	}
	if n, ok := schema.Properties.Steps.Items.MaxLength.(float64); !ok || n != 80 {
		t.Errorf("items.maxLength = %#v (%T), want number 80", schema.Properties.Steps.Items.MaxLength, schema.Properties.Steps.Items.MaxLength)
	}
}

type staticTokenProvider string

func (s staticTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: string(s), Type: "Bearer"}, nil
}

func TestVertexGeminiClientInjectsOAuthBearer(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"modelVersion": "gemini-2.5-flash-lite",
			"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP"}],
			"usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 1}
		}`))
	}))
	t.Cleanup(srv.Close)

	baseClient := srv.Client()
	origTransport := baseClient.Transport
	creds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: staticTokenProvider("vertex-test-token"),
	})
	client, err := buildGeminiClient(context.Background(), api.GatewayProviderConfig{
		Name:     "vertex",
		Protocol: api.GatewayProtocolGemini,
		Backend:  api.GatewayBackendVertex,
		BaseURL:  srv.URL,
		Project:  "demo-proj",
		Location: "us-central1",
	}, "", baseClient, creds)
	if err != nil {
		t.Fatalf("buildGeminiClient: %v", err)
	}
	if baseClient.Transport != origTransport {
		t.Fatalf("buildGeminiClient mutated shared http.Client.Transport")
	}
	resp, _, err := invokeGemini(context.Background(), client, &CanonicalRequest{
		Model:    "gemini-2.5-flash-lite",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "hi"}}}},
	}, NewCorrelationCache(16, 0), "s1", api.TrustZonePrivate)
	if err != nil {
		t.Fatalf("invokeGemini: %v", err)
	}
	if gotAuth != "Bearer vertex-test-token" {
		t.Fatalf("Authorization = %q, want %q", gotAuth, "Bearer vertex-test-token")
	}
	if len(resp.Content) == 0 || resp.Content[0].Text != "ok" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestUnprefixedPublicModelReturns403InMeshAndOfflineModes(t *testing.T) {
	sink := &captureSink{}
	gw, err := New(context.Background(), Options{
		Config: api.GatewayConfig{
			Mode: "mesh",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   "https://generativelanguage.googleapis.com",
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
		Mesh: &fakeMeshBackend{attached: true, connected: true, models: []string{"gemma-4-26b-a4b-it"}},
		Sink: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-3.1-flash-lite:generateContent",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	rec := httptest.NewRecorder()
	gw.HandleGemini(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mesh unprefixed public model status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "blocked in mesh mode") {
		t.Errorf("unexpected error body: %s", rec.Body.String())
	}

	if err := gw.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_OFFLINE}); err != nil {
		t.Fatalf("SetRoute offline: %v", err)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-3.1-flash-lite:generateContent",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	rec2 := httptest.NewRecorder()
	gw.HandleGemini(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("offline unprefixed public model status = %d, want 403 (body=%s)", rec2.Code, rec2.Body.String())
	}

	recs := sink.list()
	if len(recs) != 2 || recs[0].Decision != "deny" || recs[1].Decision != "deny" {
		t.Fatalf("expected 2 deny usage records, got %+v", recs)
	}
}

func TestCrossProtocolAnthropicRefusalSurfacesAsOpenAIContentFilter(t *testing.T) {
	anthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading anthropic request body: %v", err)
			return
		}
		if bytes.Contains(b, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"},\"usage\":{\"output_tokens\":2}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":"refusal","usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	t.Cleanup(anthServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   anthServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "non_streaming", body: `{"model":"anthropic:claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`},
		{name: "streaming", body: `{"model":"anthropic:claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, `"finish_reason":"content_filter"`) {
				t.Fatalf("Anthropic stop_reason=refusal did not reach the OpenAI client as finish_reason=content_filter, got:\n%s", got)
			}
		})
	}
}

func TestCrossProtocolAnthropicContextWindowExceededSurfacesAsLength(t *testing.T) {
	// Anthropic stops with "model_context_window_exceeded" when the context
	// window filled up mid-answer. The turn is cut short, so an OpenAI client
	// has to read finish_reason "length"; "stop" would present half an answer
	// as the whole of it.
	anthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading anthropic request body: %v", err)
			return
		}
		if bytes.Contains(b, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"model_context_window_exceeded\"},\"usage\":{\"output_tokens\":2}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"The first half of the ans"}],"stop_reason":"model_context_window_exceeded","usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	t.Cleanup(anthServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   anthServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "non_streaming", body: `{"model":"anthropic:claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`},
		{name: "streaming", body: `{"model":"anthropic:claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			got := rec.Body.String()
			if !strings.Contains(got, `"finish_reason":"length"`) {
				t.Fatalf("Anthropic stop_reason=model_context_window_exceeded did not reach the OpenAI client as finish_reason=length, got:\n%s", got)
			}
			if strings.Contains(got, `"finish_reason":"stop"`) {
				t.Fatalf("a truncated Anthropic turn reached the OpenAI client as finish_reason=stop, got:\n%s", got)
			}
		})
	}
}

func TestCrossProtocolAnthropicPauseTurnSurfacesAsLength(t *testing.T) {
	// Anthropic stops with "pause_turn" when it paused a long-running turn:
	// the SDK documents the value as "we paused a long-running turn. You may
	// provide the response back as-is in a subsequent request to let the model
	// continue". The answer is unfinished and the gateway carries no way to
	// resume it, so an OpenAI client has to read finish_reason "length" rather
	// than "stop", which would present a paused answer as the whole of it.
	// Same reasoning as Gemini CONTINUATION in #1059 and
	// model_context_window_exceeded above.
	anthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading anthropic request body: %v", err)
			return
		}
		if bytes.Contains(b, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"},\"usage\":{\"output_tokens\":2}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"Let me look that up."}],"stop_reason":"pause_turn","usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	t.Cleanup(anthServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   anthServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "non_streaming", body: `{"model":"anthropic:claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`},
		{name: "streaming", body: `{"model":"anthropic:claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			got := rec.Body.String()
			if !strings.Contains(got, `"finish_reason":"length"`) {
				t.Fatalf("Anthropic stop_reason=pause_turn did not reach the OpenAI client as finish_reason=length, got:\n%s", got)
			}
			if strings.Contains(got, `"finish_reason":"stop"`) {
				t.Fatalf("a paused Anthropic turn reached the OpenAI client as finish_reason=stop, got:\n%s", got)
			}
		})
	}
}

func TestCrossProtocolOpenAIContentFilterSurfacesAsAnthropicRefusal(t *testing.T) {
	oaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading openai request body: %v", err)
			return
		}
		if bytes.Contains(b, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				"data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n" +
					"data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"content_filter\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n" +
					"data: [DONE]\n\n",
			))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-4.1","choices":[{"index":0,"finish_reason":"content_filter","message":{"role":"assistant","content":""}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	t.Cleanup(oaServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIChat,
				BaseURL:   oaServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "non_streaming", body: `{"model":"openai:gpt-4.1","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`},
		{name: "streaming", body: `{"model":"openai:gpt-4.1","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			gw.HandleAnthropicMessages(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, `"stop_reason":"refusal"`) {
				t.Fatalf("OpenAI finish_reason=content_filter did not reach the Anthropic client as stop_reason=refusal, got:\n%s", got)
			}
		})
	}
}

func TestCrossProtocolOpenAIForcedToolCallSurfacesAsAnthropicToolUse(t *testing.T) {
	// OpenAI-style servers report an ordinary "stop" for a forced named tool.
	// Only that stop is renamed: a cut-off or blocked answer keeps its reason.
	for _, tc := range []struct {
		finishReason string
		want         string
	}{
		{finishReason: "stop", want: `"stop_reason":"tool_use"`},
		{finishReason: "length", want: `"stop_reason":"max_tokens"`},
		{finishReason: "content_filter", want: `"stop_reason":"refusal"`},
	} {
		t.Run(tc.finishReason, func(t *testing.T) {
			oaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("reading openai request body: %v", err)
					return
				}
				const call = `"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"k\":\"v\"}"}}]`
				if bytes.Contains(b, []byte(`"stream":true`)) {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, `data: {"id":"chatcmpl_1","model":"gpt-4.1","choices":[{"index":0,"delta":{"role":"assistant",%s}}]}

data: {"id":"chatcmpl_1","model":"gpt-4.1","choices":[{"index":0,"delta":{},"finish_reason":%q}]}

data: [DONE]

`, call, tc.finishReason)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"id":"chatcmpl_1","model":"gpt-4.1","choices":[{"index":0,"finish_reason":%q,"message":{"role":"assistant",%s}}]}`, tc.finishReason, call)
			}))
			t.Cleanup(oaServer.Close)

			gw, err := New(t.Context(), Options{
				Config: api.GatewayConfig{
					Mode: "public",
					Providers: []api.GatewayProviderConfig{{
						Name:      "openai",
						Protocol:  api.GatewayProtocolOpenAIChat,
						BaseURL:   oaServer.URL,
						TrustZone: api.TrustZonePublic,
						Auth:      api.GatewayAuthNone,
						Models:    []string{"gpt-*"},
					}},
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
					body := fmt.Sprintf(`{"model":"openai:gpt-4.1","max_tokens":64,"stream":%t,"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"tool_choice":{"type":"tool","name":"lookup"},"messages":[{"role":"user","content":"hi"}]}`, stream)
					req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
					rec := httptest.NewRecorder()
					gw.HandleAnthropicMessages(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
					}
					if got := rec.Body.String(); !strings.Contains(got, tc.want) {
						t.Fatalf("OpenAI finish_reason=%s with a tool call: want %s, got:\n%s", tc.finishReason, tc.want, got)
					}
				})
			}
		})
	}
}

func TestCrossProtocolGeminiContinuationSurfacesAsTruncated(t *testing.T) {
	// CONTINUATION means Gemini stopped at the per-request token limit with
	// more to say, offering a continuation_token the gateway does not carry.
	// The client has to be told the turn was cut short, not that it ended.
	gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One line, so the streaming branch can send it as a single SSE frame.
		body := `{"modelVersion":"gemini-2.5-pro","candidates":[{"content":{"role":"model","parts":[{"text":"The first half of the ans"}]},"finishReason":"CONTINUATION"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":6}}`
		if strings.Contains(r.URL.Path, "streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(gemServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   gemServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "openai_non_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"length"`,
		},
		{
			name: "openai_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"length"`,
		},
		{
			name: "anthropic_non_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"max_tokens"`,
		},
		{
			name: "anthropic_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"max_tokens"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			if tc.path == "/v1/messages" {
				gw.HandleAnthropicMessages(rec, req)
			} else {
				gw.HandleOpenAIChat(rec, req)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, tc.want) {
				t.Fatalf("Gemini finishReason=CONTINUATION: want %s, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestCrossProtocolGeminiTooManyToolCallsSurfacesAsTruncated(t *testing.T) {
	// TOO_MANY_TOOL_CALLS means the server-side tool loop stopped before the
	// model returned a final answer. The turn was cut short, so a client has
	// to be told that and not that the answer ended normally.
	gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One line, so the streaming branch can send it as a single SSE frame.
		body := `{"modelVersion":"gemini-2.5-pro","candidates":[{"content":{"role":"model","parts":[{"text":"Looked up three of the"}]},"finishReason":"TOO_MANY_TOOL_CALLS"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5}}`
		if strings.Contains(r.URL.Path, "streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(gemServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   gemServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "openai_non_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"length"`,
		},
		{
			name: "openai_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"length"`,
		},
		{
			name: "anthropic_non_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"max_tokens"`,
		},
		{
			name: "anthropic_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"max_tokens"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			if tc.path == "/v1/messages" {
				gw.HandleAnthropicMessages(rec, req)
			} else {
				gw.HandleOpenAIChat(rec, req)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, tc.want) {
				t.Fatalf("Gemini finishReason=TOO_MANY_TOOL_CALLS: want %s, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestCrossProtocolGeminiBlockedFinishReasonsSurfaceAsOpenAIContentFilter(t *testing.T) {
	// Every Gemini finish reason that means "the content was blocked" has to
	// reach a cross-protocol client as a filtered answer, not as a completed
	// turn. SAFETY and RECITATION already did; the rest are the ones this
	// test pins.
	for _, reason := range []string{
		"SAFETY",
		"RECITATION",
		"BLOCKLIST",
		"PROHIBITED_CONTENT",
		"SPII",
		"MODEL_ARMOR",
		"IMAGE_SAFETY",
		"IMAGE_PROHIBITED_CONTENT",
		"IMAGE_RECITATION",
		"LANGUAGE",
	} {
		t.Run(reason, func(t *testing.T) {
			gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := fmt.Sprintf(`{
					"modelVersion": "gemini-2.5-pro",
					"candidates": [{"content": {"role": "model", "parts": []}, "finishReason": %q}],
					"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 0}
				}`, reason)
				if strings.Contains(r.URL.Path, "streamGenerateContent") {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Join(strings.Fields(body), " "))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			t.Cleanup(gemServer.Close)

			gw, err := New(t.Context(), Options{
				Config: api.GatewayConfig{
					Mode: "public",
					Providers: []api.GatewayProviderConfig{{
						Name:      "gemini",
						Protocol:  api.GatewayProtocolGemini,
						BaseURL:   gemServer.URL,
						TrustZone: api.TrustZonePublic,
						Auth:      api.GatewayAuthNone,
						Models:    []string{"gemini-*"},
					}},
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			for _, tc := range []struct {
				name string
				body string
			}{
				{name: "non_streaming", body: `{"model":"gemini:gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`},
				{name: "streaming", body: `{"model":"gemini:gemini-2.5-pro","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.body))
					rec := httptest.NewRecorder()
					gw.HandleOpenAIChat(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
					}
					if got := rec.Body.String(); !strings.Contains(got, `"finish_reason":"content_filter"`) {
						t.Fatalf("Gemini finishReason=%s did not reach the OpenAI client as finish_reason=content_filter, got:\n%s", reason, got)
					}
				})
			}
		})
	}
}

func TestCrossProtocolGeminiBlockedPromptSurfacesAsContentFilter(t *testing.T) {
	// When Gemini blocks the prompt itself it answers 200 with a
	// promptFeedback.blockReason and no candidate, so there is no finishReason
	// to map. A client has to see that as a filtered answer and not as an empty
	// turn that ended normally.
	gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One line, so the streaming branch can send it as a single SSE frame.
		body := `{"modelVersion":"gemini-2.5-pro","promptFeedback":{"blockReason":"PROHIBITED_CONTENT"},"usageMetadata":{"promptTokenCount":10}}`
		if strings.Contains(r.URL.Path, "streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(gemServer.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "gemini",
				Protocol:  api.GatewayProtocolGemini,
				BaseURL:   gemServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gemini-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "openai_non_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"content_filter"`,
		},
		{
			name: "openai_streaming",
			path: "/v1/chat/completions",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"finish_reason":"content_filter"`,
		},
		{
			name: "anthropic_non_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"refusal"`,
		},
		{
			name: "anthropic_streaming",
			path: "/v1/messages",
			body: `{"model":"gemini:gemini-2.5-pro","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`,
			want: `"stop_reason":"refusal"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			if tc.path == "/v1/messages" {
				gw.HandleAnthropicMessages(rec, req)
			} else {
				gw.HandleOpenAIChat(rec, req)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, tc.want) {
				t.Fatalf("Gemini blockReason=PROHIBITED_CONTENT: want %s, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestConvertGeminiResponseWithoutBlockReasonIsNotFiltered(t *testing.T) {
	// An answer with no candidate is only a filtered one when Gemini names a
	// blockReason. Safety ratings alone do not mean the prompt was blocked.
	for name, feedback := range map[string]*genai.GenerateContentResponsePromptFeedback{
		"no_feedback":  nil,
		"ratings_only": {SafetyRatings: []*genai.SafetyRating{{Category: genai.HarmCategoryHarassment}}},
	} {
		t.Run(name, func(t *testing.T) {
			resp := &genai.GenerateContentResponse{PromptFeedback: feedback}
			if got := convertGeminiResponse(resp, "gemini-2.5-pro", nil, "", "").StopReason; got != StopEndTurn {
				t.Fatalf("StopReason: want %q, got %q", StopEndTurn, got)
			}
		})
	}
}

func TestCrossProtocolGeminiToolCallDoesNotMaskBlockedOrTruncatedStop(t *testing.T) {
	// Gemini reports an ordinary STOP alongside a function call, so the
	// gateway renames that stop to tool_use. It must only rename an ordinary
	// end of turn: a candidate that carries a function call AND a cut-off or
	// blocked finish reason has to keep the finish reason, or a client is told
	// to run a call whose arguments were never finished.
	for _, tc := range []struct {
		finishReason string
		want         string
	}{
		{finishReason: "STOP", want: `"finish_reason":"tool_calls"`},
		{finishReason: "MAX_TOKENS", want: `"finish_reason":"length"`},
		{finishReason: "SAFETY", want: `"finish_reason":"content_filter"`},
		{finishReason: "BLOCKLIST", want: `"finish_reason":"content_filter"`},
		{finishReason: "PROHIBITED_CONTENT", want: `"finish_reason":"content_filter"`},
	} {
		t.Run(tc.finishReason, func(t *testing.T) {
			gemServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := fmt.Sprintf(`{
					"modelVersion": "gemini-2.5-pro",
					"candidates": [{
						"content": {"role": "model", "parts": [
							{"functionCall": {"id": "call_g1", "name": "lookup", "args": {"k": "v"}}}
						]},
						"finishReason": %q
					}],
					"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 4}
				}`, tc.finishReason)
				if strings.Contains(r.URL.Path, "streamGenerateContent") {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Join(strings.Fields(body), " "))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			t.Cleanup(gemServer.Close)

			gw, err := New(t.Context(), Options{
				Config: api.GatewayConfig{
					Mode: "public",
					Providers: []api.GatewayProviderConfig{{
						Name:      "gemini",
						Protocol:  api.GatewayProtocolGemini,
						BaseURL:   gemServer.URL,
						TrustZone: api.TrustZonePublic,
						Auth:      api.GatewayAuthNone,
						Models:    []string{"gemini-*"},
					}},
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			const tools = `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"k":{"type":"string"}}}}}]`
			for _, call := range []struct {
				name string
				body string
			}{
				{name: "non_streaming", body: `{"model":"gemini:gemini-2.5-pro",` + tools + `,"messages":[{"role":"user","content":"hi"}]}`},
				{name: "streaming", body: `{"model":"gemini:gemini-2.5-pro","stream":true,` + tools + `,"messages":[{"role":"user","content":"hi"}]}`},
			} {
				t.Run(call.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(call.body))
					rec := httptest.NewRecorder()
					gw.HandleOpenAIChat(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
					}
					if got := rec.Body.String(); !strings.Contains(got, tc.want) {
						t.Fatalf("Gemini finishReason=%s with a function call: want %s, got:\n%s", tc.finishReason, tc.want, got)
					}
				})
			}
		})
	}
}

func TestCorrelationCachePartsBudgetAndDeepCopyRace(t *testing.T) {
	cache := NewCorrelationCache(128, time.Hour)

	// 1. Oversized image nested in Parts must be omitted and not blow the 4 MiB entry cap.
	bigImg := bytes.Repeat([]byte{'A'}, 10*1024*1024)
	cache.PutResponseHistory("sess-1", api.TrustZonePublic, "resp-big", []Message{{
		Role: "user",
		Content: []ContentBlock{{
			Type:  ContentToolResult,
			Parts: []ContentBlock{{Type: ContentImage, ImageData: bigImg}},
		}},
	}})
	gotBig, ok := cache.GetResponseHistory("sess-1", api.TrustZonePublic, "resp-big")
	if !ok {
		t.Fatal("expected resp-big to be cached after omitting oversized nested image")
	}
	if gotPart := gotBig[0].Content[0].Parts[0]; gotPart.Type != ContentText || len(gotPart.ImageData) != 0 {
		t.Fatalf("oversized nested image in Parts was not omitted: %+v", gotPart)
	}

	// 2. Concurrent readers + caller mutation of nested Parts must not race or corrupt cached bytes.
	smallImg := []byte("original-secret-bytes")
	msgs := []Message{{
		Role: "user",
		Content: []ContentBlock{{
			Type:  ContentToolResult,
			Parts: []ContentBlock{{Type: ContentImage, ImageData: smallImg}},
		}},
	}}
	cache.PutResponseHistory("sess-1", api.TrustZonePublic, "resp-small", msgs)
	smallImg[0] = 'X' // mutate caller slice after Put

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, ok := cache.GetResponseHistory("sess-1", api.TrustZonePublic, "resp-small")
			if !ok {
				t.Error("expected resp-small in cache")
				return
			}
			got := string(h[0].Content[0].Parts[0].ImageData)
			if got != "original-secret-bytes" {
				t.Errorf("cached nested ImageData mutated = %q, want original-secret-bytes", got)
			}
			h[0].Content[0].Parts[0].ImageData[0] = 'Z'
		}()
	}
	wg.Wait()
}

func TestOpenAIResponsesStreamFailedEmitsError(t *testing.T) {
	oaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_fail_1\",\"model\":\"gpt-5\"}}\n\n")
		_, _ = io.WriteString(w, "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_fail_1\",\"error\":{\"code\":\"server_error\",\"message\":\"upstream boom Bearer sk-secret123456789\"}}}\n\n")
	}))
	t.Cleanup(oaServer.Close)

	var gotRec usage.Record
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIResponses,
				BaseURL:   oaServer.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
		Sink: funcSink(func(r usage.Record) { gotRec = r }),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"openai:gpt-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "event: error") {
		t.Fatalf("expected event: error in SSE body, got:\n%s", body)
	}
	if strings.Contains(body, "sk-secret123456789") {
		t.Fatalf("expected secret scrubbed from error event, got:\n%s", body)
	}
	if gotRec.Decision != "error" || gotRec.ErrorCode != "server_error" {
		t.Fatalf("usage record = %+v, want decision=error error_code=server_error", gotRec)
	}
}

func TestBuildAnthropicParamsThinkingBudgetAndTemperature(t *testing.T) {
	temp := 0.2
	topP := 0.9
	max8192 := 8192

	cases := []struct {
		name         string
		req          *CanonicalRequest
		wantMinMax   int64
		wantThinking bool
	}{
		{
			name: "medium_no_max_tokens",
			req: &CanonicalRequest{
				Model:       "claude-sonnet-4",
				Temperature: &temp,
				TopP:        &topP,
				Reasoning:   &ReasoningConfig{Effort: "medium"},
			},
			wantMinMax:   4097,
			wantThinking: true,
		},
		{
			name: "high_no_max_tokens",
			req: &CanonicalRequest{
				Model:     "claude-sonnet-4",
				Reasoning: &ReasoningConfig{Effort: "high"},
			},
			wantMinMax:   16385,
			wantThinking: true,
		},
		{
			name: "high_with_explicit_8192",
			req: &CanonicalRequest{
				Model:       "claude-sonnet-4",
				MaxTokens:   &max8192,
				Temperature: &temp,
				Reasoning:   &ReasoningConfig{Effort: "high"},
			},
			wantMinMax:   8192,
			wantThinking: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := buildAnthropicParams(tc.req)
			if p.MaxTokens < tc.wantMinMax {
				t.Fatalf("MaxTokens = %d, want >= %d", p.MaxTokens, tc.wantMinMax)
			}
			if tc.wantThinking {
				if p.Thinking.OfEnabled == nil {
					t.Fatal("expected Thinking.OfEnabled != nil")
				}
				if p.Thinking.OfEnabled.BudgetTokens >= p.MaxTokens {
					t.Fatalf("BudgetTokens (%d) >= MaxTokens (%d)", p.Thinking.OfEnabled.BudgetTokens, p.MaxTokens)
				}
				if p.Temperature.Valid() || p.TopP.Valid() {
					t.Fatalf("expected Temperature/TopP omitted when thinking enabled, got temp=%v topP=%v", p.Temperature.Valid(), p.TopP.Valid())
				}
			}
		})
	}
}

func TestPassthroughLastAttemptPreservesRetryableHeadersAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "17")
		w.Header().Set("anthropic-ratelimit-requests-remaining", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"vendor rate limit detail"}}`))
	}))
	t.Cleanup(srv.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "anthropic",
				Protocol:  api.GatewayProtocolAnthropic,
				BaseURL:   srv.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"claude-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	gw.HandleAnthropicMessages(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "17" {
		t.Fatalf("Retry-After = %q, want 17", got)
	}
	if !strings.Contains(rec.Body.String(), "vendor rate limit detail") {
		t.Fatalf("expected vendor body preserved, got: %s", rec.Body.String())
	}
}

func TestStreamEncoderAnthropicBlockIndexAndResponsesIncomplete(t *testing.T) {
	// 1. Anthropic block index collision avoidance: thinking(0) -> text(0->1) -> tool BlockStart(1->2).
	rec := httptest.NewRecorder()
	enc := NewStreamEncoder(rec, api.GatewayProtocolAnthropic, "claude-sonnet-4")
	_ = enc.WriteEvent(StreamEvent{Type: EventMessageStart})
	_ = enc.WriteEvent(StreamEvent{Type: EventDelta, BlockIndex: 0, ThinkingDelta: "hmm"})
	_ = enc.WriteEvent(StreamEvent{Type: EventDelta, BlockIndex: 0, TextDelta: "ans"})
	_ = enc.WriteEvent(StreamEvent{Type: EventBlockStart, BlockIndex: 1, BlockType: ContentToolUse, ToolID: "call_1", ToolName: "fn"})
	_ = enc.WriteEvent(StreamEvent{Type: EventDelta, BlockIndex: 1, ToolArgDelta: `{"a":1}`})
	_ = enc.Finish()

	body := rec.Body.String()
	if !strings.Contains(body, `"content_block":{"thinking":"","type":"thinking"},"index":0`) ||
		!strings.Contains(body, `"content_block":{"text":"","type":"text"},"index":1`) ||
		!strings.Contains(body, `"content_block":{"id":"call_1","input":{},"name":"fn","type":"tool_use"},"index":2`) {
		t.Fatalf("unexpected Anthropic content_block_start indices:\n%s", body)
	}
	if strings.Count(body, `"type":"content_block_start"`) != 3 {
		t.Fatalf("expected exactly 3 content_block_start events, got:\n%s", body)
	}

	// 2. OpenAI Responses StopMaxTokens -> status=incomplete + response.incomplete.
	rec2 := httptest.NewRecorder()
	enc2 := NewStreamEncoder(rec2, api.GatewayProtocolOpenAIResponses, "gpt-5")
	_ = enc2.WriteEvent(StreamEvent{Type: EventMessageStart})
	_ = enc2.WriteEvent(StreamEvent{Type: EventDelta, TextDelta: "partial"})
	_ = enc2.WriteEvent(StreamEvent{Type: EventUsage, StopReason: StopMaxTokens})
	_ = enc2.Finish()

	if !strings.Contains(rec2.Body.String(), "event: response.incomplete") || !strings.Contains(rec2.Body.String(), `"status":"incomplete"`) {
		t.Fatalf("expected response.incomplete with status=incomplete, got:\n%s", rec2.Body.String())
	}

	nonStream := encodeOpenAIResponsesResponse(&CanonicalResponse{
		Model:      "gpt-5",
		StopReason: StopContentFilter,
		Content:    []ContentBlock{{Type: ContentText, Text: "filtered"}},
	})
	if nonStream["status"] != "incomplete" {
		t.Fatalf("non-stream status = %v, want incomplete", nonStream["status"])
	}
}

func TestSetRouteAtomicityAndMeshCaseInsensitive(t *testing.T) {
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{Mode: "public"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := gw.SetRoute(&api.SetGatewayRouteRequest{
		Mode:           api.GatewayMode_GATEWAY_MODE_OFFLINE,
		ActiveProvider: "nonexistent",
	}); err == nil {
		t.Fatal("expected error for unknown provider")
	}
	mode, _, _, _, _, _, _ := gw.StatusSnapshot(t.Context())
	if mode != api.GatewayMode_GATEWAY_MODE_PUBLIC {
		t.Fatalf("mode changed to %v after failed SetRoute, want PUBLIC", mode)
	}

	if err := gw.SetRoute(&api.SetGatewayRouteRequest{
		Mode:           api.GatewayMode_GATEWAY_MODE_BOTH,
		ActiveProvider: "Mesh",
	}); err != nil {
		t.Fatalf("SetRoute(Mesh) err = %v, want nil", err)
	}
	_, _, _, activeProv, _, _, _ := gw.StatusSnapshot(t.Context())
	if activeProv != "mesh" {
		t.Fatalf("activeProvider = %q, want mesh", activeProv)
	}
}

func TestOpenAIResponsesStoreFalseSkipsHistoryCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"secret"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
	}))
	t.Cleanup(srv.Close)

	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIChat,
				BaseURL:   srv.URL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"openai:gpt-4o","input":"hi","store":false}`))
	rec := httptest.NewRecorder()
	gw.HandleOpenAIResponses(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var respMap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &respMap); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	respID, _ := respMap["id"].(string)
	if _, ok := gw.cache.GetResponseHistory("", api.TrustZonePublic, respID); ok {
		t.Fatalf("expected response %q not to be cached when store=false", respID)
	}
}

func TestVertexBorderDestinationAndAnthropicErrorMessage(t *testing.T) {
	if got := vertexBorderDestination(api.GatewayProviderConfig{
		Backend:  api.GatewayBackendVertex,
		Protocol: api.GatewayProtocolGemini,
	}); got != "us-central1-aiplatform.googleapis.com" {
		t.Fatalf("vertexBorderDestination(gemini, empty location) = %q, want us-central1-aiplatform.googleapis.com", got)
	}
	if got := vertexBorderDestination(api.GatewayProviderConfig{
		Backend:  api.GatewayBackendVertex,
		Protocol: api.GatewayProtocolAnthropic,
	}); got != "aiplatform.googleapis.com" {
		t.Fatalf("vertexBorderDestination(anthropic, empty location) = %q, want aiplatform.googleapis.com", got)
	}

	oaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"budget_tokens must be less than max_tokens"}}`))
	}))
	t.Cleanup(oaServer.Close)
	client, err := buildAnthropicClient(t.Context(), api.GatewayProviderConfig{
		Name:     "anthropic",
		Protocol: api.GatewayProtocolAnthropic,
		BaseURL:  oaServer.URL,
		Auth:     api.GatewayAuthNone,
	}, "", oaServer.Client(), nil)
	if err != nil {
		t.Fatalf("buildAnthropicClient: %v", err)
	}
	_, _, err = invokeAnthropic(t.Context(), client, &CanonicalRequest{
		Model:    "claude-sonnet-4",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "hi"}}}},
	})
	if err == nil || !strings.Contains(err.Error(), "budget_tokens must be less than max_tokens") {
		t.Fatalf("classifyAnthropicError lost vendor message: %v", err)
	}
}

type funcSink func(usage.Record)

func (f funcSink) Record(r usage.Record)       { f(r) }
func (f funcSink) Close(context.Context) error { return nil }

// responsesStatusServer serves one OpenAI Responses answer document, streamed
// or not. The streamed form carries it on the terminal event the document's
// status implies, so the two paths are reading the same upstream answer.
func responsesStatusServer(t *testing.T, body string, streamEvent string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc struct {
			Stream bool `json:"stream"`
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading upstream request body: %v", err)
			http.Error(w, "test server could not read the request", http.StatusInternalServerError)
			return
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("decoding upstream request body %q: %v", raw, err)
			http.Error(w, "test server could not decode the request", http.StatusInternalServerError)
			return
		}
		if !doc.Stream {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: %s\ndata: {\"type\":%q,\"response\":%s}\n\n",
			streamEvent, streamEvent, strings.Join(strings.Fields(body), " "))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// responsesStatusGateway routes gpt-* to one OpenAI Responses provider.
func responsesStatusGateway(t *testing.T, baseURL string) *Gateway {
	t.Helper()
	gw, err := New(t.Context(), Options{
		Config: api.GatewayConfig{
			Mode: "public",
			Providers: []api.GatewayProviderConfig{{
				Name:      "openai",
				Protocol:  api.GatewayProtocolOpenAIResponses,
				BaseURL:   baseURL,
				TrustZone: api.TrustZonePublic,
				Auth:      api.GatewayAuthNone,
				Models:    []string{"gpt-*"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return gw
}

func responsesStatusDoc(status string, errDoc string) string {
	if errDoc == "" {
		errDoc = "null"
	}
	return fmt.Sprintf(`{
		"id": "resp_1",
		"object": "response",
		"status": %q,
		"model": "gpt-5",
		"error": %s,
		"output": [],
		"usage": {"input_tokens": 10, "output_tokens": 0, "total_tokens": 10}
	}`, status, errDoc)
}

func TestCrossProtocolOpenAIResponsesUnfinishedAnswerIsNotASuccess(t *testing.T) {
	// The HTTP call carrying a failed or cancelled Responses answer succeeds,
	// so the SDK returns no error and the document reaches the converter,
	// which reads a stop reason only from "incomplete". Without a status check
	// a client is handed an ordinary finished turn with no content.
	for _, tc := range []struct {
		status string
		errDoc string
	}{
		{status: "failed", errDoc: `{"code":"server_error","message":"the model failed"}`},
		{status: "cancelled"},
		{status: "queued"},
		{status: "in_progress"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			srv := responsesStatusServer(t, responsesStatusDoc(tc.status, tc.errDoc), "response.failed")
			gw := responsesStatusGateway(t, srv.URL)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)

			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status %q reached the client as HTTP %d, want %d (body=%s)",
					tc.status, rec.Code, http.StatusBadGateway, rec.Body.String())
			}
			if got := rec.Body.String(); strings.Contains(got, `"finish_reason"`) {
				t.Fatalf("status %q reached the client as a finished turn: %s", tc.status, got)
			}
		})
	}
}

func TestCrossProtocolOpenAIResponsesFailureReadsTheSameStreamedOrNot(t *testing.T) {
	// A failed answer is the one unfinished status the streaming reader has
	// always reported, on its "response.failed" event. The two paths must
	// quote the same upstream code and message for the same document.
	doc := responsesStatusDoc("failed", `{"code":"invalid_prompt","message":"the prompt was rejected"}`)
	for _, mode := range []struct {
		name string
		body string
	}{
		{name: "non_streaming", body: `{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`},
		{name: "streaming", body: `{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		t.Run(mode.name, func(t *testing.T) {
			srv := responsesStatusServer(t, doc, "response.failed")
			gw := responsesStatusGateway(t, srv.URL)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(mode.body))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)

			if rec.Code != http.StatusBadGateway {
				t.Fatalf("HTTP %d, want %d (body=%s)", rec.Code, http.StatusBadGateway, rec.Body.String())
			}
			got := rec.Body.String()
			for _, want := range []string{`"invalid_prompt"`, "the prompt was rejected"} {
				if !strings.Contains(got, want) {
					t.Fatalf("the upstream failure reached the client without %s, got:\n%s", want, got)
				}
			}
		})
	}
}

func TestCrossProtocolOpenAIResponsesAnswerStillReachesTheClient(t *testing.T) {
	// The check must reject only a status this gateway knows is not an
	// answer. A completed answer, an answer carrying no status at all, and a
	// status a later API adds all still reach the client.
	const output = `{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"hello","annotations":[]}]}`
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{name: "completed", doc: `{"id":"resp_1","object":"response","status":"completed","model":"gpt-5","output":[` + output + `]}`},
		{name: "no_status", doc: `{"id":"resp_1","object":"response","model":"gpt-5","output":[` + output + `]}`},
		{name: "a_status_from_a_later_api", doc: `{"id":"resp_1","object":"response","status":"deferred","model":"gpt-5","output":[` + output + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := responsesStatusServer(t, tc.doc, "response.completed")
			gw := responsesStatusGateway(t, srv.URL)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
			rec := httptest.NewRecorder()
			gw.HandleOpenAIChat(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); !strings.Contains(got, "hello") {
				t.Fatalf("the answer did not reach the client, got:\n%s", got)
			}
		})
	}
}

// responsesIncompleteDoc builds a Responses answer with status=incomplete and
// the given incomplete_details.reason, around whatever the model managed to
// emit first. It is the incomplete counterpart of responsesStatusDoc, which
// covers the statuses that carry no output at all.
func responsesIncompleteDoc(reason string, output string) string {
	return fmt.Sprintf(`{
		"id": "resp_1",
		"object": "response",
		"status": "incomplete",
		"model": "gpt-5",
		"incomplete_details": {"reason": %q},
		"output": [%s],
		"usage": {"input_tokens": 10, "output_tokens": 3, "total_tokens": 13}
	}`, reason, output)
}

func TestCrossProtocolOpenAIResponsesIncompleteReasonReachesTheClient(t *testing.T) {
	// A Responses answer says why it is incomplete in incomplete_details.
	// content_filter is a policy stop, not a budget one: reading it as a
	// truncation tells a client to retry with a larger budget for an answer
	// that will be refused again. Every other reason is a cut-off answer.
	for _, tc := range []struct {
		reason string
		want   string
	}{
		{reason: "content_filter", want: "content_filter"},
		{reason: "max_output_tokens", want: "length"},
		{reason: "max_messages", want: "length"},
		{reason: "steered", want: "length"},
		{reason: "a_reason_from_a_later_api", want: "length"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			srv := responsesStatusServer(t, responsesIncompleteDoc(tc.reason,
				`{"id":"msg_1","type":"message","status":"incomplete","role":"assistant","content":[{"type":"output_text","text":"partial","annotations":[]}]}`),
				"response.incomplete")
			gw := responsesStatusGateway(t, srv.URL)

			for _, mode := range []struct {
				name string
				body string
			}{
				{name: "non_streaming", body: `{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`},
				{name: "streaming", body: `{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
			} {
				t.Run(mode.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(mode.body))
					rec := httptest.NewRecorder()
					gw.HandleOpenAIChat(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
					}
					want := fmt.Sprintf(`"finish_reason":%q`, tc.want)
					if got := rec.Body.String(); !strings.Contains(got, want) {
						t.Fatalf("incomplete_details.reason=%s reached the client without %s, got:\n%s", tc.reason, want, got)
					}
				})
			}
		})
	}
}

func TestCrossProtocolOpenAIResponsesIncompleteOutranksAToolCall(t *testing.T) {
	// A cut-off answer is cut off whatever it managed to emit first, so a
	// function call in the output must not rename the stop. Streaming and
	// non-streaming have to agree: the same upstream answer cannot reach a
	// client as two different stop reasons depending on how it was read.
	for _, tc := range []struct {
		reason string
		want   string
	}{
		{reason: "max_output_tokens", want: "length"},
		{reason: "content_filter", want: "content_filter"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			srv := responsesStatusServer(t, responsesIncompleteDoc(tc.reason,
				`{"id":"fc_1","type":"function_call","status":"incomplete","call_id":"call_1","name":"lookup","arguments":"{}"}`),
				"response.incomplete")
			gw := responsesStatusGateway(t, srv.URL)

			for _, mode := range []struct {
				name string
				body string
			}{
				{name: "non_streaming", body: `{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`},
				{name: "streaming", body: `{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`},
			} {
				t.Run(mode.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(mode.body))
					rec := httptest.NewRecorder()
					gw.HandleOpenAIChat(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
					}
					want := fmt.Sprintf(`"finish_reason":%q`, tc.want)
					if got := rec.Body.String(); !strings.Contains(got, want) {
						t.Fatalf("an incomplete answer (%s) carrying a tool call reached the client without %s, got:\n%s", tc.reason, want, got)
					}
				})
			}
		})
	}
}
