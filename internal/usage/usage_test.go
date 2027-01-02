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

package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/agentmesh/api"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
)

// chunkedReader yields tiny chunks to verify SSE line reassembly across split reads.
type chunkedReader struct {
	data  []byte
	chunk int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), min(c.chunk, len(c.data)))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func (c *chunkedReader) Close() error { return nil }

func TestStreamTapAllProtocolsSSE(t *testing.T) {
	tests := []struct {
		name      string
		protocol  string
		sse       string
		wantModel string
		wantUsage TokenUsage
	}{
		{
			name:     "openai-chat",
			protocol: api.GatewayProtocolOpenAIChat,
			sse: "data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
				"data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50,\"prompt_tokens_details\":{\"cached_tokens\":30},\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n" +
				"data: [DONE]\n\n",
			wantModel: "gpt-4o",
			wantUsage: TokenUsage{InputTokens: 70, OutputTokens: 40, CacheReadTokens: 30, ReasoningTokens: 10},
		},
		{
			name:     "openai-responses",
			protocol: api.GatewayProtocolOpenAIResponses,
			sse: "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5\"}}\n\n" +
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":200,\"output_tokens\":80,\"input_tokens_details\":{\"cached_tokens\":50},\"output_tokens_details\":{\"reasoning_tokens\":20}}}}\n\n",
			wantModel: "gpt-5",
			wantUsage: TokenUsage{InputTokens: 150, OutputTokens: 60, CacheReadTokens: 50, ReasoningTokens: 20},
		},
		{
			name:     "anthropic",
			protocol: api.GatewayProtocolAnthropic,
			sse: "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":40,\"cache_creation_input_tokens\":15,\"output_tokens\":1}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":65}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			wantModel: "claude-sonnet-4-6",
			wantUsage: TokenUsage{InputTokens: 120, OutputTokens: 65, CacheReadTokens: 40, CacheCreationTokens: 15},
		},
		{
			name:     "gemini",
			protocol: api.GatewayProtocolGemini,
			sse: "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"}]}}]}\n\n" +
				"data: {\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":300,\"candidatesTokenCount\":90,\"cachedContentTokenCount\":100,\"thoughtsTokenCount\":25}}\n\n",
			wantModel: "gemini-2.5-pro",
			wantUsage: TokenUsage{InputTokens: 200, OutputTokens: 90, CacheReadTokens: 100, ReasoningTokens: 25},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var firstCalls atomic.Int32
			var gotModel string
			var gotUsage TokenUsage
			tap := NewStreamTap(
				&chunkedReader{data: []byte(tc.sse), chunk: 7},
				tc.protocol,
				true,
				func() { firstCalls.Add(1) },
				func(model string, u TokenUsage) {
					gotModel = model
					gotUsage = u
				},
			)
			raw, err := io.ReadAll(tap)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if err := tap.Close(); err != nil {
				t.Fatalf("tap.Close: %v", err)
			}
			if string(raw) != tc.sse {
				t.Fatalf("stream bytes mutated by tap")
			}
			if firstCalls.Load() != 1 {
				t.Errorf("onFirstToken calls = %d, want 1", firstCalls.Load())
			}
			if gotModel != tc.wantModel {
				t.Errorf("model = %q, want %q", gotModel, tc.wantModel)
			}
			if gotUsage != tc.wantUsage {
				t.Errorf("usage = %+v, want %+v", gotUsage, tc.wantUsage)
			}
		})
	}
}

func TestPricerPublicAndAvoidedSpend(t *testing.T) {
	pricer := NewPricer(map[string]api.GatewayModelPricing{
		"custom-model": {InputPerMillion: 10.0, OutputPerMillion: 20.0},
	})

	pub := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "claude-sonnet-4-6",
		Usage:       TokenUsage{InputTokens: 1_000_000, OutputTokens: 100_000},
	}
	pricer.Apply(&pub)
	if pub.EstimatedCostUSD < 4.49 || pub.EstimatedCostUSD > 4.51 {
		t.Fatalf("public cost = %v, want ~4.50", pub.EstimatedCostUSD)
	}
	if pub.EstimatedSavedUSD != 0 {
		t.Fatalf("public saved = %v, want 0", pub.EstimatedSavedUSD)
	}

	mesh := Record{
		TrustZone:      api.TrustZonePrivate,
		RouteKind:      "mesh-peer",
		RequestedModel: "claude-sonnet-4-6",
		ServedModel:    "qwen3-coder:32b",
		Usage:          TokenUsage{InputTokens: 1_000_000, OutputTokens: 100_000},
	}
	pricer.Apply(&mesh)
	if mesh.EstimatedCostUSD != 0 {
		t.Fatalf("mesh-peer direct cost = %v, want 0", mesh.EstimatedCostUSD)
	}
	if mesh.EstimatedSavedUSD < 4.49 || mesh.EstimatedSavedUSD > 4.51 {
		t.Fatalf("mesh-peer saved = %v, want ~4.50", mesh.EstimatedSavedUSD)
	}

	gem := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "gemini-3.1-flash-lite",
		Usage:       TokenUsage{InputTokens: 1_000_000, OutputTokens: 100_000},
	}
	pricer.Apply(&gem)
	if gem.EstimatedCostUSD < 0.39 || gem.EstimatedCostUSD > 0.41 {
		t.Fatalf("gemini-3.1-flash-lite cost = %v, want ~0.40", gem.EstimatedCostUSD)
	}
}

func TestLedgerPersistenceAndAggregations(t *testing.T) {
	dir := t.TempDir()
	ledger, err := OpenLedger(dir, NewPricer(nil), 30)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close(context.Background()) })

	fi, err := os.Stat(filepath.Join(dir, LedgerFile))
	if err != nil {
		t.Fatalf("stat usage.db: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("usage.db permissions = %o, want 0600", fi.Mode().Perm())
	}

	now := time.Now().UTC()
	ledger.Record(Record{
		EventTime:        now.Add(-10 * time.Minute),
		SessionID:        "sess-1",
		Client:           "claude-code",
		TrustZone:        api.TrustZonePublic,
		RouteKind:        "local-provider",
		Provider:         "anthropic",
		RequestedModel:   "claude-sonnet-4-6",
		ServedModel:      "claude-sonnet-4-6",
		IngressProtocol:  api.GatewayProtocolAnthropic,
		UpstreamProtocol: api.GatewayProtocolAnthropic,
		Usage:            TokenUsage{InputTokens: 1000, OutputTokens: 500},
		TTFTMs:           120,
		DurationMs:       800,
		HTTPStatus:       200,
		Decision:         "allow",
	})
	ledger.Record(Record{
		EventTime:        now.Add(-5 * time.Minute),
		SessionID:        "sess-2",
		Client:           "codex",
		TrustZone:        api.TrustZonePrivate,
		RouteKind:        "mesh-peer",
		Provider:         "mesh/peer1/vllm",
		RequestedModel:   "gpt-5",
		ServedModel:      "qwen3-coder:32b",
		IngressProtocol:  api.GatewayProtocolOpenAIResponses,
		UpstreamProtocol: api.GatewayProtocolOpenAIChat,
		Translated:       true,
		Usage:            TokenUsage{InputTokens: 2000, OutputTokens: 1000},
		TTFTMs:           200,
		DurationMs:       1200,
		HTTPStatus:       200,
		Decision:         "allow",
	})
	ledger.Record(Record{
		EventTime:  now.Add(-1 * time.Minute),
		SessionID:  "sess-2",
		Client:     "codex",
		TrustZone:  api.TrustZonePrivate,
		Provider:   "openai",
		HTTPStatus: 403,
		Decision:   "deny",
		ErrorCode:  "trust_zone_blocked",
	})

	// Flush cleanly via Close and reopen to verify durable SQLite persistence.
	if err := ledger.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ledger, err = OpenLedger(dir, NewPricer(nil), 30)
	if err != nil {
		t.Fatalf("reopen OpenLedger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close(context.Background()) })

	stats, err := ledger.QueryStats(context.Background(), QueryFilter{
		Start:   now.Add(-1 * time.Hour),
		End:     now.Add(1 * time.Minute),
		GroupBy: "provider",
	})
	if err != nil {
		t.Fatalf("QueryStats: %v", err)
	}
	if stats.Totals.Requests != 3 || stats.Totals.Blocked != 1 || stats.Totals.Translations != 1 {
		t.Fatalf("unexpected totals: %+v", stats.Totals)
	}
	if stats.Totals.InputTokens != 3000 || stats.Totals.OutputTokens != 1500 {
		t.Fatalf("unexpected token totals: in=%d out=%d", stats.Totals.InputTokens, stats.Totals.OutputTokens)
	}
	if stats.ByTrustZone[api.TrustZonePrivate] == nil || stats.ByTrustZone[api.TrustZonePublic] == nil {
		t.Fatalf("expected both private and public trust zone buckets: %+v", stats.ByTrustZone)
	}
	if stats.ByTrustZone[api.TrustZonePrivate].EstimatedSavedUsd <= 0 {
		t.Errorf("expected positive avoided spend for private mesh peer")
	}

	blocks, err := ledger.QueryStats(context.Background(), QueryFilter{
		Start:   now.Add(-24 * time.Hour),
		End:     now.Add(1 * time.Minute),
		GroupBy: "blocks",
	})
	if err != nil {
		t.Fatalf("QueryStats blocks: %v", err)
	}
	if len(blocks.Buckets) == 0 {
		t.Fatalf("expected non-empty 5h billing blocks")
	}
}

func TestOTLPPrivacyFirewallStrictPrivateOnly(t *testing.T) {
	var mu sync.Mutex
	var received [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	sink := NewOTLPSink(srv.URL, map[string]string{"X-Test": "1"}, srv.Client())
	sink.Record(Record{
		EventTime:      time.Now().UTC(),
		TrustZone:      api.TrustZonePublic,
		Provider:       "anthropic",
		RequestedModel: "claude-personal-secret",
		Usage:          TokenUsage{InputTokens: 500, OutputTokens: 100},
		Decision:       "allow",
	})
	sink.Record(Record{
		EventTime:      time.Now().UTC(),
		TrustZone:      api.TrustZoneOnDevice,
		Provider:       "ollama",
		RequestedModel: "local-personal-model",
		Usage:          TokenUsage{InputTokens: 300, OutputTokens: 50},
		Decision:       "allow",
	})
	sink.Record(Record{
		EventTime:      time.Now().UTC(),
		TrustZone:      api.TrustZonePrivate,
		Provider:       "vertex-claude",
		Principal:      "alice@acme.com",
		RequestedModel: "claude-sonnet-4-6",
		ServedModel:    "claude-sonnet-4-6",
		Usage:          TokenUsage{InputTokens: 1000, OutputTokens: 200},
		DurationMs:     450,
		Decision:       "allow",
	})

	if err := sink.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sink.FilteredCount() != 2 {
		t.Fatalf("FilteredCount = %d, want 2", sink.FilteredCount())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("expected 1 OTLP export batch, got %d", len(received))
	}
	raw := string(bytes.Join(received, nil))
	if strings.Contains(raw, "claude-personal-secret") || strings.Contains(raw, "local-personal-model") || strings.Contains(raw, `"public"`) || strings.Contains(raw, `"on-device"`) {
		t.Fatalf("PRIVACY VIOLATION: personal usage leaked to OTLP payload: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(received[0], &parsed); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
	if !strings.Contains(raw, "alice@acme.com") || !strings.Contains(raw, "gen_ai.client.token.usage") {
		t.Fatalf("expected private-zone attributes and GenAI metric in OTLP payload: %s", raw)
	}
}

func TestStreamTapEdgeCasesAndConcurrency(t *testing.T) {
	t.Run("tool_calls null does not trigger premature TTFT", func(t *testing.T) {
		sse := "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"role\":\"assistant\",\"tool_calls\":null}}]}\n\n" +
			"data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
			"data: [DONE]\n\n"
		var firstCount atomic.Int32
		tap := NewStreamTap(io.NopCloser(strings.NewReader(sse)), api.GatewayProtocolOpenAIChat, true, func() {
			firstCount.Add(1)
		}, nil)
		// Read first event only by passing a reader that emits event 1, verify TTFT not yet fired.
		buf := make([]byte, len("data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"role\":\"assistant\",\"tool_calls\":null}}]}\n\n"))
		if _, err := io.ReadFull(tap, buf); err != nil {
			t.Fatalf("ReadFull event 1: %v", err)
		}
		if firstCount.Load() != 0 {
			t.Fatalf("TTFT fired prematurely on tool_calls:null")
		}
		if _, err := io.ReadAll(tap); err != nil {
			t.Fatalf("ReadAll rest: %v", err)
		}
		if err := tap.Close(); err != nil {
			t.Fatalf("tap.Close: %v", err)
		}
		if firstCount.Load() != 1 {
			t.Fatalf("TTFT count = %d, want 1", firstCount.Load())
		}
	})

	t.Run("gemini non-streaming JSON array and negative token clamping", func(t *testing.T) {
		body := `[{"modelVersion":"gemini-2.5-pro","candidates":[{"content":{"parts":[{"text":"hi"}]}}]},` +
			`{"usageMetadata":{"promptTokenCount":-10,"candidatesTokenCount":-5,"cachedContentTokenCount":20}}]`
		var gotModel string
		var gotUsage TokenUsage
		tap := NewStreamTap(io.NopCloser(strings.NewReader(body)), api.GatewayProtocolGemini, false, nil, func(model string, u TokenUsage) {
			gotModel = model
			gotUsage = u
		})
		if _, err := io.ReadAll(tap); err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if err := tap.Close(); err != nil {
			t.Fatalf("tap.Close: %v", err)
		}
		if gotModel != "gemini-2.5-pro" {
			t.Errorf("model = %q, want gemini-2.5-pro", gotModel)
		}
		if gotUsage.InputTokens != 0 || gotUsage.OutputTokens != 0 || gotUsage.CacheReadTokens != 20 {
			t.Errorf("usage = %+v, want clamped non-negative tokens", gotUsage)
		}
	})

	t.Run("openai responses response.failed and multi-line SSE data", func(t *testing.T) {
		sse := "event: response.failed\n" +
			"data: {\"type\":\"response.failed\",\n" +
			"data: \"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":42,\"output_tokens\":7}}}\n\n"
		var gotModel string
		var gotUsage TokenUsage
		tap := NewStreamTap(io.NopCloser(strings.NewReader(sse)), api.GatewayProtocolOpenAIResponses, true, nil, func(model string, u TokenUsage) {
			gotModel = model
			gotUsage = u
		})
		if _, err := io.ReadAll(tap); err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if err := tap.Close(); err != nil {
			t.Fatalf("tap.Close: %v", err)
		}
		if gotModel != "gpt-5" || gotUsage.InputTokens != 42 || gotUsage.OutputTokens != 7 {
			t.Errorf("got model=%q usage=%+v, want gpt-5 (42/7)", gotModel, gotUsage)
		}
	})

	t.Run("concurrent Read and Close race safety", func(t *testing.T) {
		sse := strings.Repeat("data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n", 50)
		tap := NewStreamTap(&chunkedReader{data: []byte(sse), chunk: 11}, api.GatewayProtocolOpenAIChat, true, func() {}, func(string, TokenUsage) {})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.ReadAll(tap)
		}()
		go func() {
			defer wg.Done()
			_ = tap.Close()
		}()
		wg.Wait()
	})
}

func TestLedgerConcurrencyResetPruneAndBuckets(t *testing.T) {
	dir := t.TempDir()
	ledger, err := OpenLedger(dir, NewPricer(nil), 7)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	now := time.Now().UTC()
	// Record rows across mixed zones for the same model and across multiple days.
	ledger.Record(Record{
		EventTime:   now.Add(-48 * time.Hour),
		TrustZone:   api.TrustZonePublic,
		Provider:    "openai",
		ServedModel: "shared-model",
		Usage:       TokenUsage{InputTokens: 100, OutputTokens: 10},
		Decision:    "allow",
	})
	ledger.Record(Record{
		EventTime:   now.Add(-2 * time.Hour),
		TrustZone:   api.TrustZonePrivate,
		Provider:    "vertex",
		ServedModel: "shared-model",
		Usage:       TokenUsage{InputTokens: 200, OutputTokens: 20},
		Decision:    "allow",
	})
	ledger.Record(Record{
		EventTime:   now.Add(-30 * 24 * time.Hour), // older than 7d retention
		TrustZone:   api.TrustZonePublic,
		Provider:    "openai",
		ServedModel: "ancient-model",
		Usage:       TokenUsage{InputTokens: 50, OutputTokens: 5},
		Decision:    "allow",
	})

	// Mixed-zone bucket for same model must clear TrustZone instead of misattributing.
	byModel, err := ledger.QueryStats(context.Background(), QueryFilter{
		Start:   now.Add(-72 * time.Hour),
		End:     now.Add(time.Minute),
		GroupBy: "model",
	})
	if err != nil {
		t.Fatalf("QueryStats model: %v", err)
	}
	if len(byModel.Buckets) != 1 || byModel.Buckets[0].TrustZone != "" {
		t.Fatalf("mixed-zone model bucket = %+v, want single bucket with empty TrustZone", byModel.Buckets)
	}

	// Daily buckets must sort chronologically ascending.
	daily, err := ledger.QueryStats(context.Background(), QueryFilter{
		Start:   now.Add(-72 * time.Hour),
		End:     now.Add(time.Minute),
		GroupBy: "day",
	})
	if err != nil {
		t.Fatalf("QueryStats day: %v", err)
	}
	if len(daily.Buckets) < 2 || daily.Buckets[0].Key > daily.Buckets[1].Key {
		t.Fatalf("expected chronological daily buckets, got %+v", daily.Buckets)
	}

	// Prune must remove the 30d-old row.
	if err := ledger.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	all, err := ledger.QueryStats(context.Background(), QueryFilter{
		Start:   now.Add(-60 * 24 * time.Hour),
		End:     now.Add(time.Minute),
		GroupBy: "model",
	})
	if err != nil {
		t.Fatalf("QueryStats after prune: %v", err)
	}
	if all.Totals.Requests != 2 {
		t.Fatalf("requests after prune = %d, want 2", all.Totals.Requests)
	}

	// Reset must clear both DB rows and Live() telemetry.
	if err := ledger.Reset(context.Background()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if live := ledger.Live(); live.LastBackend != "" || live.LastModel != "" {
		t.Fatalf("Live() not cleared after Reset: %+v", live)
	}

	// Concurrent Record + Close must never panic with send-on-closed-channel.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				ledger.Record(Record{EventTime: time.Now().UTC(), TrustZone: api.TrustZonePublic, Provider: "p", Decision: "allow"})
			}
		}()
	}
	if err := ledger.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
}

func TestOTLPSinkSecurityProtoJSONAndConcurrency(t *testing.T) {
	// Non-loopback plaintext http:// endpoint must be refused (nil sink).
	if s := NewOTLPSink("http://collector.example.com/v1/metrics", nil, nil); s != nil {
		_ = s.Close(context.Background())
		t.Fatalf("expected non-loopback http:// OTLP endpoint to be refused")
	}

	var attempts atomic.Int32
	var mu sync.Mutex
	var payloads [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		if r.URL.Path == "/fail400" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	// Verify ProtoJSON decimal-string encoding for timeUnixNano and asInt.
	sink := NewOTLPSink(srv.URL+"/v1/metrics", nil, srv.Client())
	sink.Record(Record{
		EventTime:   time.Now().UTC(),
		TrustZone:   api.TrustZonePrivate,
		Provider:    "vertex",
		ServedModel: "claude-sonnet-4-6",
		Usage:       TokenUsage{InputTokens: 123, OutputTokens: 45},
		Decision:    "allow",
	})
	if err := sink.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mu.Lock()
	if len(payloads) != 1 {
		mu.Unlock()
		t.Fatalf("payloads = %d, want 1", len(payloads))
	}
	raw := string(payloads[0])
	mu.Unlock()
	if !strings.Contains(raw, `"asInt":"123"`) || !strings.Contains(raw, `"timeUnixNano":"`) {
		t.Fatalf("expected ProtoJSON string encoding for timeUnixNano/asInt, got: %s", raw)
	}

	// HTTP 400 must not be retried.
	attempts.Store(0)
	badSink := NewOTLPSink(srv.URL+"/fail400", nil, srv.Client())
	badSink.Record(Record{EventTime: time.Now().UTC(), TrustZone: api.TrustZonePrivate, Provider: "v", Usage: TokenUsage{InputTokens: 1}})
	_ = badSink.Close(context.Background())
	if attempts.Load() != 1 {
		t.Fatalf("HTTP 400 attempts = %d, want 1 (no retry on 4xx)", attempts.Load())
	}

	// Concurrent Record + Close must never panic.
	concSink := NewOTLPSink(srv.URL+"/v1/metrics", nil, srv.Client())
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				concSink.Record(Record{EventTime: time.Now().UTC(), TrustZone: api.TrustZonePrivate, Provider: "v", Usage: TokenUsage{InputTokens: 1}})
			}
		}()
	}
	_ = concSink.Close(context.Background())
	wg.Wait()
}

// TestPricerDefaultRates checks the built-in rates against the providers' price
// pages, for model IDs as clients send them and as upstreams report them.
func TestPricerDefaultRates(t *testing.T) {
	pricer := NewPricer(nil)
	// 100K uncached input, 10K output, 1M cache reads and 10K cache writes.
	usage := TokenUsage{InputTokens: 100_000, OutputTokens: 10_000, CacheReadTokens: 1_000_000, CacheCreationTokens: 10_000}

	for _, tc := range []struct {
		model string
		want  float64
	}{
		{"claude-fable-5-2", 1.50},
		{"claude-fable-5-1", 1.875},
		{"claude-opus-5-6", 0.85},
		{"claude-opus-5", 1.3125},
		{"claude-opus-4-8", 1.3125},
		{"claude-opus-4-6", 1.3125},
		{"claude-opus-4-5-20251101", 1.3125},
		{"us.anthropic.claude-opus-4-6-v1:0", 1.3125},
		{"claude-opus-4-1-20250805", 3.9375}, // Opus 4 and 4.1 keep the older rate.
		{"claude-opus-4-20250514", 3.9375},
		{"claude-sonnet-5-6", 0.425},
		{"claude-sonnet-5", 0.525},
		{"claude-sonnet-4-6", 0.7875},
		{"claude-haiku-5-5", 0.02625},
		{"claude-haiku-4-5-20251001", 0.2625},
		{"claude-haiku-4.5", 0.2625},

		{"gpt-6.3-astra", 1.60},
		{"gpt-6-astra", 2.50},
		{"gpt-6.2-sol", 0.40},
		{"gpt-6-sol", 0.50},
		{"gpt-6.1-terra", 0.20},
		{"gpt-6-luna", 0.025},
		{"gpt-5.6-sol", 1.30},
		{"gpt-5.6-terra", 0.52},
		{"gpt-5.5-2026-04-23", 1.30},
		{"gpt-5.4", 0.65},
		{"gpt-5.4-mini", 0.195},
		{"gpt-5.4-nano", 0.0525},
		{"gpt-5.3-codex", 0.49},
		{"gpt-5.1", 0.35}, // Same rate as gpt-5.

		{"gemini-4-carbon", 0.80},
		{"gemini-4-neon", 0.60},
		{"gemini-3.8-flash", 0.375},
		{"models/gemini-3.5-flash-lite", 0.085},
		{"gemini-3.1-pro-preview", 0.52},
		{"gemini-3-flash-preview", 0.13},
	} {
		t.Run(tc.model, func(t *testing.T) {
			got, ok := pricer.Estimate(tc.model, usage)
			if !ok {
				t.Fatalf("Estimate(%q) found no rate, want $%v", tc.model, tc.want)
			}
			if math.Abs(got-tc.want) > 1e-9 {
				t.Errorf("Estimate(%q) = $%v, want $%v", tc.model, got, tc.want)
			}
		})
	}
}

func TestPricerBedrockAndPrefixBoundaries(t *testing.T) {
	pricer := NewPricer(nil)

	bedrockRec := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "us.anthropic.claude-sonnet-4-6-v1:0",
		Usage:       TokenUsage{InputTokens: 1_000_000, OutputTokens: 100_000},
	}
	pricer.Apply(&bedrockRec)
	if bedrockRec.EstimatedCostUSD < 4.49 || bedrockRec.EstimatedCostUSD > 4.51 {
		t.Fatalf("Bedrock prefixed claude-sonnet-4-6 cost = %v, want ~4.50", bedrockRec.EstimatedCostUSD)
	}

	// Prefix boundary: "gpt-4o2" must NOT match "gpt-4o".
	nonMatch := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "gpt-4o2",
		Usage:       TokenUsage{InputTokens: 1_000_000},
	}
	pricer.Apply(&nonMatch)
	if nonMatch.EstimatedCostUSD != 0 {
		t.Fatalf("gpt-4o2 matched gpt-4o pricing (cost=%v), want 0", nonMatch.EstimatedCostUSD)
	}

	// Delimited version suffix MUST still match "gpt-4o".
	match := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "gpt-4o-2024-08-06",
		Usage:       TokenUsage{InputTokens: 1_000_000},
	}
	pricer.Apply(&match)
	if match.EstimatedCostUSD <= 0 {
		t.Fatalf("gpt-4o-2024-08-06 did not match gpt-4o pricing")
	}

	// AI/ML API gateway route prefix is stripped like other provider prefixes.
	aimlapi := Record{
		TrustZone:   api.TrustZonePublic,
		ServedModel: "aimlapi:gpt-4o",
		Usage:       TokenUsage{InputTokens: 1_000_000},
	}
	pricer.Apply(&aimlapi)
	if aimlapi.EstimatedCostUSD != match.EstimatedCostUSD {
		t.Fatalf("aimlapi:gpt-4o cost = %v, want gpt-4o cost %v", aimlapi.EstimatedCostUSD, match.EstimatedCostUSD)
	}
}

func TestOTLPPrivateNetworkPolicyQueryURLAndErrorRedaction(t *testing.T) {
	addrTests := []struct {
		name          string
		ip            string
		allowLoopback bool
		wantForbidden bool
	}{
		{"RFC1918 10/8 allowed", "10.20.30.40", false, false},
		{"RFC1918 172.16/12 allowed", "172.16.5.9", false, false},
		{"RFC1918 192.168/16 allowed", "192.168.1.50", false, false},
		{"CGNAT 100.64/10 allowed", "100.64.10.2", false, false},
		{"IPv6 ULA allowed", "fd12:3456::1", false, false},
		{"public IP allowed", "8.8.8.8", false, false},
		{"cloud IMDS blocked", "169.254.169.254", false, true},
		{"cloud IMDS blocked even with allowLoopback", "169.254.169.254", true, true},
		{"IPv6 link-local blocked", "fe80::1", false, true},
		{"NAT64 IMDS blocked", "64:ff9b::169.254.169.254", false, true},
		{"loopback blocked when remote", "127.0.0.1", false, true},
		{"loopback allowed when local", "127.0.0.1", true, false},
		{"RFC1918 blocked when allowLoopback", "10.0.0.1", true, true},
	}
	for _, tc := range addrTests {
		t.Run(tc.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.ip)
			if got := isForbiddenOTLPAddr(ip, tc.allowLoopback); got != tc.wantForbidden {
				t.Fatalf("isForbiddenOTLPAddr(%s, allowLoopback=%v) = %v, want %v", tc.ip, tc.allowLoopback, got, tc.wantForbidden)
			}
		})
	}

	target, logURL, err := buildOTLPMetricsURL("https://otel.corp.internal:4318?api_key=super-secret")
	if err != nil {
		t.Fatalf("buildOTLPMetricsURL: %v", err)
	}
	if target != "https://otel.corp.internal:4318/v1/metrics?api_key=super-secret" {
		t.Fatalf("targetURL = %q, want query preserved after /v1/metrics", target)
	}
	if strings.Contains(logURL, "super-secret") {
		t.Fatalf("logURL leaked query secret: %q", logURL)
	}

	// Verify sanitizeOTLPError redacts query secrets inside *url.Error.
	rawErr := &url.Error{Op: "Post", URL: target, Err: io.EOF}
	redacted := sanitizeOTLPError(rawErr, logURL)
	if strings.Contains(redacted, "super-secret") {
		t.Fatalf("sanitizeOTLPError leaked secret: %q", redacted)
	}
	if !strings.Contains(redacted, "https://otel.corp.internal:4318/v1/metrics") {
		t.Fatalf("sanitizeOTLPError missing clean endpoint: %q", redacted)
	}

	// End-to-end delivery with query params preserved on /v1/metrics.
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := NewOTLPSink(srv.URL+"?token=topsecret", nil, srv.Client())
	sink.Record(Record{
		EventTime: time.Now().UTC(),
		TrustZone: api.TrustZonePrivate,
		Provider:  "mesh",
		Usage:     TokenUsage{InputTokens: 10},
	})
	if err := sink.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if gotPath != "/v1/metrics" || gotQuery != "token=topsecret" {
		t.Fatalf("delivered request path=%q query=%q, want /v1/metrics & token=topsecret", gotPath, gotQuery)
	}
}

func TestOpenLedgerQuarantinesCorruptDatabaseAndRecovers(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, LedgerFile)
	if err := os.WriteFile(dbPath, []byte("this is definitely not a valid sqlite database header"), 0600); err != nil {
		t.Fatalf("write corrupt db: %v", err)
	}

	ledger, err := OpenLedger(dir, NewPricer(nil), 30)
	if err != nil {
		t.Fatalf("OpenLedger on corrupt usage.db failed instead of recovering: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close(context.Background()) })

	// Verify corrupt file was quarantined alongside recreated clean usage.db.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	foundBackup := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), LedgerFile+".corrupt.") {
			foundBackup = true
		}
	}
	if !foundBackup {
		t.Fatalf("expected quarantined %s.corrupt.* backup file in %s", LedgerFile, dir)
	}

	// Verify recreated ledger persists records normally.
	ledger.Record(Record{
		EventTime:   time.Now().UTC(),
		TrustZone:   api.TrustZonePublic,
		Provider:    "openai",
		ServedModel: "gpt-4o",
		Usage:       TokenUsage{InputTokens: 100, OutputTokens: 50},
		HTTPStatus:  200,
		Decision:    "allow",
	})
	stats, err := ledger.QueryStats(context.Background(), QueryFilter{})
	if err != nil {
		t.Fatalf("QueryStats after recovery: %v", err)
	}
	if stats.GetTotals().GetRequests() != 1 || stats.GetTotals().GetInputTokens() != 100 {
		t.Fatalf("unexpected stats after recovery: %+v", stats.GetTotals())
	}
}

func TestPricingValidationAndNegativeTokenSanitization(t *testing.T) {
	badRates := []api.GatewayModelPricing{
		{InputPerMillion: math.NaN()},
		{OutputPerMillion: math.Inf(1)},
		{CacheReadPerMillion: math.Inf(-1)},
		{CacheWritePerMillion: -0.5},
	}
	for i, r := range badRates {
		if err := ValidateModelPricing(r); err == nil {
			t.Errorf("case %d (%+v): expected ValidateModelPricing error", i, r)
		}
	}

	// NewPricer must ignore invalid NaN/Inf overrides and keep finite defaults.
	pricer := NewPricer(map[string]api.GatewayModelPricing{
		"gpt-4o": {InputPerMillion: math.NaN(), OutputPerMillion: math.Inf(1)},
	})
	rec := Record{
		TrustZone:         api.TrustZonePublic,
		ServedModel:       "gpt-4o",
		Usage:             TokenUsage{InputTokens: -500, OutputTokens: 1_000_000, CacheReadTokens: -10, ReasoningTokens: -5},
		EstimatedCostUSD:  math.NaN(),
		EstimatedSavedUSD: math.Inf(1),
	}
	pricer.Apply(&rec)
	if rec.Usage.InputTokens != 0 || rec.Usage.CacheReadTokens != 0 || rec.Usage.ReasoningTokens != 0 {
		t.Fatalf("negative tokens not clamped: %+v", rec.Usage)
	}
	if math.IsNaN(rec.EstimatedCostUSD) || math.IsInf(rec.EstimatedCostUSD, 0) || rec.EstimatedCostUSD < 9.99 || rec.EstimatedCostUSD > 10.01 {
		t.Fatalf("EstimatedCostUSD = %v, want ~10.0 from fallback default rate", rec.EstimatedCostUSD)
	}
	if rec.EstimatedSavedUSD != 0 {
		t.Fatalf("non-finite EstimatedSavedUSD not sanitized: %v", rec.EstimatedSavedUSD)
	}
}

func TestPrometheusSinkBoundsEgressAndModelCardinality(t *testing.T) {
	sink := &PrometheusSink{
		trackedModel: make(map[string]struct{}),
		modelLimit:   2,
	}

	// Egress proxy records bucket arbitrary host:port providers.
	if got := prometheusProviderLabel(Record{RouteKind: "egress", Provider: "unique-123.evil.example:443", Decision: "deny"}); got != "egress_denied" {
		t.Fatalf("denied egress provider label = %q, want egress_denied", got)
	}
	if got := prometheusProviderLabel(Record{RouteKind: "egress", Provider: "api.github.com:443", Decision: "allow"}); got != "egress" {
		t.Fatalf("allowed egress provider label = %q, want egress", got)
	}
	if got := prometheusProviderLabel(Record{RouteKind: "local-provider", Provider: "openai", Decision: "allow"}); got != "openai" {
		t.Fatalf("local provider label = %q, want openai", got)
	}

	// Unserved 5xx requests must not emit raw caller-supplied RequestedModel strings.
	if got := sink.prometheusModelLabel(Record{RequestedModel: "attacker-unique-500-model", HTTPStatus: 502, Decision: "error"}); got != "unknown" {
		t.Fatalf("unserved 502 model label = %q, want unknown", got)
	}
	if got := sink.prometheusModelLabel(Record{RequestedModel: "attacker-unique-403-model", HTTPStatus: 403, Decision: "deny"}); got != "denied" {
		t.Fatalf("denied 403 model label = %q, want denied", got)
	}

	// Served models stay tracked up to modelLimit and overflow into "other".
	if got := sink.prometheusModelLabel(Record{ServedModel: "gpt-4o"}); got != "gpt-4o" {
		t.Fatalf("served model 1 = %q, want gpt-4o", got)
	}
	if got := sink.prometheusModelLabel(Record{ServedModel: "claude-sonnet-4"}); got != "claude-sonnet-4" {
		t.Fatalf("served model 2 = %q, want claude-sonnet-4", got)
	}
	if got := sink.prometheusModelLabel(Record{ServedModel: "overflow-model-3"}); got != "other" {
		t.Fatalf("overflow served model = %q, want other", got)
	}
	if got := sink.prometheusModelLabel(Record{ServedModel: "gpt-4o"}); got != "gpt-4o" {
		t.Fatalf("previously tracked model = %q, want gpt-4o", got)
	}
}

func TestPrometheusSinkInvalidUTF8AndRuneBoundary(t *testing.T) {
	sink := NewPrometheusSink()

	// 63 ASCII bytes + 2-byte UTF-8 rune crosses the 64-byte boundary.
	crossBoundary := strings.Repeat("a", 63) + "é"
	lbl := sink.boundModelLabel(crossBoundary)
	if !utf8.ValidString(lbl) {
		t.Fatalf("boundModelLabel(%q) produced invalid UTF-8: %q", crossBoundary, lbl)
	}
	if len(lbl) > maxGatewayModelLabelLen {
		t.Fatalf("boundModelLabel length = %d, want <= %d", len(lbl), maxGatewayModelLabelLen)
	}

	// Must not panic when recording either cross-boundary or raw invalid UTF-8.
	sink.Record(Record{
		TrustZone:   api.TrustZonePublic,
		Provider:    "gemini",
		ServedModel: crossBoundary,
		HTTPStatus:  200,
		Decision:    "allow",
	})
	sink.Record(Record{
		TrustZone:      api.TrustZonePublic,
		Provider:       "gemini",
		RequestedModel: "gemini-\xff",
		ServedModel:    "gemini-\xff",
		HTTPStatus:     404,
		Decision:       "error",
	})
}

func TestRecordSanitizeUTF8AndTokenUpperBound(t *testing.T) {
	rec := Record{
		TrustZone:        api.TrustZonePublic,
		Provider:         "gemini",
		RequestedModel:   "gemini-\xff",
		ServedModel:      "gemini-\xff",
		IngressProtocol:  "gemini",
		UpstreamProtocol: "gemini",
		MeshRoles:        []string{"role-\xff"},
		Usage: TokenUsage{
			InputTokens:  math.MaxInt64,
			OutputTokens: math.MaxInt64,
		},
	}
	rec.Sanitize()

	if !utf8.ValidString(rec.RequestedModel) || !utf8.ValidString(rec.ServedModel) || !utf8.ValidString(rec.MeshRoles[0]) {
		t.Fatalf("Sanitize left invalid UTF-8 in record: %+v", rec)
	}
	if _, err := proto.Marshal(&api.GatewayRecentEvent{
		RequestedModel: rec.RequestedModel,
		ServedModel:    rec.ServedModel,
	}); err != nil {
		t.Fatalf("proto.Marshal(GatewayRecentEvent) after Sanitize failed: %v", err)
	}
	if total := rec.Usage.Total(); total <= 0 || total > 5*maxSanitizedTokenCount {
		t.Fatalf("Usage.Total() = %d, want positive bounded value <= %d", total, 5*maxSanitizedTokenCount)
	}
}

func TestStreamTapMultiLineSSEPerformanceAndErrorTTFT(t *testing.T) {
	// 40,000-line multi-line SSE event must not exhibit quadratic slowdown.
	var sb strings.Builder
	sb.WriteString("data: [\n")
	for range 39998 {
		sb.WriteString("data: 1,\n")
	}
	sb.WriteString("data: 1]\n\n")
	payload := sb.String()

	start := time.Now()
	tap := NewStreamTap(io.NopCloser(strings.NewReader(payload)), api.GatewayProtocolOpenAIChat, true, nil, nil)
	_, err := io.Copy(io.Discard, tap)
	if err != nil {
		t.Fatalf("io.Copy(tap): %v", err)
	}
	_ = tap.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("40k-line multi-line SSE took %v, expected < 2s (no quadratic scan)", elapsed)
	}

	// Normal multi-line SSE event must still extract usage on blank line flush.
	multiLine := "data: {\"model\":\"gpt-4o\",\ndata: \"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8}}\n\n"
	var gotModel string
	var gotUsage TokenUsage
	tap2 := NewStreamTap(io.NopCloser(strings.NewReader(multiLine)), api.GatewayProtocolOpenAIChat, true, nil, func(m string, u TokenUsage) {
		gotModel = m
		gotUsage = u
	})
	_, _ = io.Copy(io.Discard, tap2)
	_ = tap2.Close()
	if gotModel != "gpt-4o" || gotUsage.InputTokens != 12 || gotUsage.OutputTokens != 8 {
		t.Fatalf("multi-line SSE usage = (%q, %+v), want (gpt-4o, 12/8)", gotModel, gotUsage)
	}

	// Non-SSE JSON error body (no output tokens) must not record TTFT.
	var ttftCalled atomic.Bool
	errBody := `{"error":{"message":"rate limited","type":"rate_limit_error"}}`
	tap3 := NewStreamTap(io.NopCloser(strings.NewReader(errBody)), api.GatewayProtocolAnthropic, false, func() {
		ttftCalled.Store(true)
	}, nil)
	_, _ = io.Copy(io.Discard, tap3)
	_ = tap3.Close()
	if ttftCalled.Load() {
		t.Fatalf("onFirstToken was called for non-SSE JSON error body with 0 output tokens")
	}
}

func TestOTLPSinkDroppedCounterAndCloseIdle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	readDroppedOTLP := func() float64 {
		mfs, err := prometheus.DefaultGatherer.Gather()
		if err != nil {
			t.Fatalf("Gather: %v", err)
		}
		for _, mf := range mfs {
			if mf.GetName() != "agentmesh_gateway_usage_dropped_total" {
				continue
			}
			for _, m := range mf.GetMetric() {
				for _, lp := range m.GetLabel() {
					if lp.GetName() == "sink" && lp.GetValue() == "otlp" {
						return m.GetCounter().GetValue()
					}
				}
			}
		}
		return 0
	}

	before := readDroppedOTLP()
	sink := NewOTLPSink(srv.URL, nil, srv.Client())
	if sink == nil {
		t.Fatal("NewOTLPSink returned nil")
	}
	sink.Record(Record{
		EventTime:  time.Now().UTC(),
		TrustZone:  api.TrustZonePrivate,
		Provider:   "vllm",
		Usage:      TokenUsage{InputTokens: 10, OutputTokens: 5},
		HTTPStatus: 200,
		Decision:   "allow",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("sink.Close: %v", err)
	}
	after := readDroppedOTLP()
	if after <= before {
		t.Fatalf("gatewayUsageDroppedTotal[otlp] = %v -> %v, want increment on 400 drop", before, after)
	}
}

// readUnparsedUsage returns the agentmesh_gateway_usage_unparsed_total counter
// for protocol and the body_over_cap reason, or 0 when it has never been set.
func readUnparsedUsage(t *testing.T, protocol string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "agentmesh_gateway_usage_unparsed_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			var gotProtocol, gotReason bool
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "protocol" && lp.GetValue() == protocol {
					gotProtocol = true
				}
				if lp.GetName() == "reason" && lp.GetValue() == "body_over_cap" {
					gotReason = true
				}
			}
			if gotProtocol && gotReason {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func TestStreamTapOverCapRecordsZeroTokensAndSaysSo(t *testing.T) {
	// A non-SSE body past maxTapBufferBytes is never parsed, so the request is
	// recorded with no tokens at all. That is the documented cap, but it has
	// to leave a trace: a silent zero is indistinguishable from a response
	// that really reported nothing.
	before := readUnparsedUsage(t, api.GatewayProtocolOpenAIChat)

	// Valid JSON carrying real usage, padded past the cap so it is dropped.
	padding := strings.Repeat("x", maxTapBufferBytes+1)
	body := `{"model":"gpt-4o","padding":"` + padding + `","usage":{"prompt_tokens":11,"completion_tokens":7}}`

	var (
		gotModel string
		gotUsage TokenUsage
		doneCall int
	)
	tap := NewStreamTap(io.NopCloser(strings.NewReader(body)), api.GatewayProtocolOpenAIChat, false, nil,
		func(model string, u TokenUsage) {
			doneCall++
			gotModel = model
			gotUsage = u
		})
	if _, err := io.ReadAll(tap); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := tap.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if doneCall != 1 {
		t.Fatalf("onDone called %d times, want exactly 1", doneCall)
	}
	if gotModel != "" || gotUsage != (TokenUsage{}) {
		t.Fatalf("over-cap body: got model %q usage %+v, want model %q usage %+v", gotModel, gotUsage, "", TokenUsage{})
	}
	if after := readUnparsedUsage(t, api.GatewayProtocolOpenAIChat); after <= before {
		t.Fatalf("agentmesh_gateway_usage_unparsed_total{protocol=%q,reason=\"body_over_cap\"} = %v -> %v, want an increment so the zero-token record is explainable",
			api.GatewayProtocolOpenAIChat, before, after)
	}
}

func TestStreamTapOverCapOnSSEStreamSaysSo(t *testing.T) {
	// An SSE stream hits the same cap by a different route: a data: event
	// larger than maxTapBufferBytes is reset in consumeSSELineLocked. If no
	// later event carries usage, the request is metered as costing nothing
	// and that has to leave the same trace as the non-SSE case.
	before := readUnparsedUsage(t, api.GatewayProtocolOpenAIChat)

	oversized := `{"model":"gpt-4o","padding":"` + strings.Repeat("x", maxTapBufferBytes+1) + `"}`
	sse := "data: " + oversized + "\n\n"

	var gotUsage TokenUsage
	tap := NewStreamTap(io.NopCloser(strings.NewReader(sse)), api.GatewayProtocolOpenAIChat, true, nil,
		func(_ string, u TokenUsage) { gotUsage = u })
	if _, err := io.ReadAll(tap); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := tap.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if gotUsage != (TokenUsage{}) {
		t.Fatalf("over-cap SSE stream: got usage %+v, want %+v", gotUsage, TokenUsage{})
	}
	if after := readUnparsedUsage(t, api.GatewayProtocolOpenAIChat); after <= before {
		t.Fatalf("agentmesh_gateway_usage_unparsed_total{protocol=%q,reason=\"body_over_cap\"}: got %v, want more than %v",
			api.GatewayProtocolOpenAIChat, after, before)
	}
}

func TestStreamTapOverCapOnSSEStreamStaysQuietWhenUsageSurvives(t *testing.T) {
	// One oversized event followed by a normal one that does carry usage.
	// Nothing was lost from the metering, so this must not be reported as an
	// unparsed response.
	before := readUnparsedUsage(t, api.GatewayProtocolGemini)

	oversized := `{"padding":"` + strings.Repeat("x", maxTapBufferBytes+1) + `"}`
	sse := "data: " + oversized + "\n\n" +
		"data: {\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":30,\"candidatesTokenCount\":9}}\n\n"

	var gotUsage TokenUsage
	tap := NewStreamTap(io.NopCloser(strings.NewReader(sse)), api.GatewayProtocolGemini, true, nil,
		func(_ string, u TokenUsage) { gotUsage = u })
	if _, err := io.ReadAll(tap); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := tap.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if gotUsage.OutputTokens != 9 {
		t.Fatalf("usage after an oversized event: got %+v, want OutputTokens %d", gotUsage, 9)
	}
	if after := readUnparsedUsage(t, api.GatewayProtocolGemini); after != before {
		t.Fatalf("agentmesh_gateway_usage_unparsed_total{protocol=%q}: got %v, want %v unchanged when usage survived",
			api.GatewayProtocolGemini, after, before)
	}
}
