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
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
)

func TestCrossProtocolUsageIncludesCacheCreationTokens(t *testing.T) {
	// Anthropic reports cache writes apart from input_tokens. The other
	// dialects have no cache-write category, so their prompt/input total is
	// every input token: the uncached ones plus both cache categories. The
	// gateway's own Total() and pricing already include the cache writes, so a
	// client-visible usage block that omits them under-reports the prompt and
	// disagrees with total_tokens.
	u := usage.TokenUsage{
		InputTokens:         10,
		OutputTokens:        20,
		CacheReadTokens:     5,
		CacheCreationTokens: 7,
		ReasoningTokens:     3,
	}
	const wantPrompt = int64(22)
	const wantCompletion = int64(23)

	chat := encodeOpenAIChatUsage(u)
	if got := chat["prompt_tokens"]; got != wantPrompt {
		t.Errorf("openai-chat prompt_tokens = %v, want %d", got, wantPrompt)
	}
	if got := chat["total_tokens"]; got != wantPrompt+wantCompletion {
		t.Errorf("openai-chat total_tokens = %v, want %d", got, wantPrompt+wantCompletion)
	}

	responses := encodeOpenAIResponsesUsage(u)
	if got := responses["input_tokens"]; got != wantPrompt {
		t.Errorf("openai-responses input_tokens = %v, want %d", got, wantPrompt)
	}
	if got := responses["total_tokens"]; got != wantPrompt+wantCompletion {
		t.Errorf("openai-responses total_tokens = %v, want %d", got, wantPrompt+wantCompletion)
	}

	gem := encodeGeminiResponse(&CanonicalResponse{Model: "gemini-2.5-pro", Usage: u})
	if gem.UsageMetadata.PromptTokenCount != int32(wantPrompt) {
		t.Errorf("gemini promptTokenCount = %d, want %d", gem.UsageMetadata.PromptTokenCount, wantPrompt)
	}
	if gem.UsageMetadata.TotalTokenCount != int32(u.Total()) {
		t.Errorf("gemini totalTokenCount = %d, want %d", gem.UsageMetadata.TotalTokenCount, u.Total())
	}

	rec := httptest.NewRecorder()
	enc := NewStreamEncoder(rec, api.GatewayProtocolGemini, "gemini-2.5-pro")
	if err := enc.WriteEvent(StreamEvent{Type: EventUsage, Usage: &u}); err != nil {
		t.Fatalf("WriteEvent: %v", err)
	}
	if err := enc.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	var lastPrompt, lastTotal int64
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var chunk struct {
			UsageMetadata struct {
				PromptTokenCount int64 `json:"promptTokenCount"`
				TotalTokenCount  int64 `json:"totalTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			t.Fatalf("decoding Gemini SSE chunk %q: %v", data, err)
		}
		if chunk.UsageMetadata.PromptTokenCount > 0 {
			lastPrompt = chunk.UsageMetadata.PromptTokenCount
			lastTotal = chunk.UsageMetadata.TotalTokenCount
		}
	}
	if lastPrompt != wantPrompt {
		t.Errorf("gemini streaming promptTokenCount = %d, want %d", lastPrompt, wantPrompt)
	}
	if lastTotal != u.Total() {
		t.Errorf("gemini streaming totalTokenCount = %d, want %d", lastTotal, u.Total())
	}
}
