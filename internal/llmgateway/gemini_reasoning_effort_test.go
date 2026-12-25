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
	"testing"

	"github.com/google/agentmesh/api"
)

func TestBuildGeminiContentsAndConfigMapsReasoningEffort(t *testing.T) {
	tests := []struct {
		name         string
		effort       string
		budgetToken  int
		wantBudget   int32
		wantThinking bool
	}{
		{name: "low effort", effort: "low", wantBudget: 1024, wantThinking: true},
		{name: "medium effort", effort: "medium", wantBudget: 4096, wantThinking: true},
		{name: "high effort", effort: "high", wantBudget: 16384, wantThinking: true},
		{name: "explicit budget wins over effort", effort: "low", budgetToken: 2048, wantBudget: 2048, wantThinking: true},
		{name: "unknown effort stays unset", effort: "none", wantThinking: false},
		{name: "no reasoning stays unset", wantThinking: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &CanonicalRequest{
				Model:     "gemini-2.5-pro",
				Reasoning: &ReasoningConfig{Effort: tc.effort, BudgetToken: tc.budgetToken},
			}
			_, cfg := buildGeminiContentsAndConfig(req, nil, "", "")
			if !tc.wantThinking {
				if cfg.ThinkingConfig != nil {
					t.Fatalf("ThinkingConfig = %+v, want nil", cfg.ThinkingConfig)
				}
				return
			}
			if cfg.ThinkingConfig == nil || cfg.ThinkingConfig.ThinkingBudget == nil {
				t.Fatalf("ThinkingConfig = %+v, want enabled", cfg.ThinkingConfig)
			}
			if got := *cfg.ThinkingConfig.ThinkingBudget; got != tc.wantBudget {
				t.Errorf("ThinkingBudget = %d, want %d", got, tc.wantBudget)
			}
			if !cfg.ThinkingConfig.IncludeThoughts {
				t.Error("IncludeThoughts = false, want true")
			}
		})
	}

	t.Run("openai reasoning_effort reaches gemini", func(t *testing.T) {
		body := `{"model":"gemini-2.5-pro","reasoning_effort":"high","messages":[{"role":"user","content":"hi"}]}`
		req, err := DecodeRequest(api.GatewayProtocolOpenAIChat, "", []byte(body))
		if err != nil {
			t.Fatalf("DecodeRequest: %v", err)
		}
		if req.Reasoning == nil || req.Reasoning.Effort != "high" {
			t.Fatalf("Reasoning = %+v, want effort high", req.Reasoning)
		}
		_, cfg := buildGeminiContentsAndConfig(req, nil, "", "")
		if cfg.ThinkingConfig == nil || cfg.ThinkingConfig.ThinkingBudget == nil {
			t.Fatalf("ThinkingConfig = %+v, want enabled", cfg.ThinkingConfig)
		}
		if got := *cfg.ThinkingConfig.ThinkingBudget; got != 16384 {
			t.Errorf("ThinkingBudget = %d, want %d", got, int32(16384))
		}
	})
}
