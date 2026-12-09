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

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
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
