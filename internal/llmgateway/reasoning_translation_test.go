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

// A Gemini client turns thinking off by asking for a budget of zero. The
// gateway translates whenever ingress and upstream differ, and Gemini ingress
// to a Vertex backend is forced down that path (handler.go), so this request
// is translated in an ordinary config. Carried as a plain int, the zero was
// indistinguishable from "no budget named" and the thinking config was left
// unset -- which does not mean "off" to Gemini. The model then applies its own
// default, which on 2.5 Flash is to think, and bills the caller for thoughts
// they declined. These assert on the config actually built.

// thinkingBudgetOf builds the Gemini request for req and reports its thinking
// config: the budget, whether thoughts were asked for, and whether any config
// was set at all. An unset config is the model's own default, which is a
// different request from a budget of zero.
func thinkingBudgetOf(t *testing.T, req *CanonicalRequest) (budget int32, includeThoughts, set bool) {
	t.Helper()
	_, cfg := buildGeminiContentsAndConfig(req, nil, "", "")
	if cfg == nil || cfg.ThinkingConfig == nil {
		return 0, false, false
	}
	if cfg.ThinkingConfig.ThinkingBudget == nil {
		t.Fatalf("thinking config: got one with no budget, want either no config or a budget")
	}
	return *cfg.ThinkingConfig.ThinkingBudget, cfg.ThinkingConfig.IncludeThoughts, true
}

func TestGeminiThinkingOffSurvivesTranslation(t *testing.T) {
	// A real Gemini body rather than a hand-built IR, so the decoder is in
	// the path: the zero has to survive decode as well as the builder.
	const body = `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],` +
		`"generationConfig":{"thinkingConfig":{"thinkingBudget":0}}}`
	req, err := DecodeRequest(api.GatewayProtocolGemini, "mesh:g", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.Reasoning == nil || req.Reasoning.BudgetToken == nil {
		t.Fatalf("decoded reasoning budget: got %+v, want a budget of 0 carried through", req.Reasoning)
	}
	if got := *req.Reasoning.BudgetToken; got != 0 {
		t.Fatalf("decoded reasoning budget: got %d, want 0", got)
	}

	budget, includeThoughts, set := thinkingBudgetOf(t, req)
	if !set {
		t.Fatalf("thinking config: got none, want one asking for a budget of 0, so the request to stop thinking never left the gateway")
	}
	if budget != 0 {
		t.Errorf("thinking budget: got %d, want 0", budget)
	}
	if includeThoughts {
		t.Errorf("include thoughts: got true, want false for a caller who asked for no thinking")
	}
}

func TestGeminiThinkingBudgetIsPreserved(t *testing.T) {
	budget := 8000
	got, includeThoughts, set := thinkingBudgetOf(t, &CanonicalRequest{
		Model:     "mesh:g",
		Reasoning: &ReasoningConfig{BudgetToken: &budget},
	})
	if !set {
		t.Fatalf("thinking config: got none, want a budget of %d", budget)
	}
	if got != int32(budget) {
		t.Errorf("thinking budget: got %d, want %d", got, budget)
	}
	if !includeThoughts {
		t.Errorf("include thoughts: got false, want true for a caller who asked to think")
	}
}

func TestGeminiDynamicThinkingIsLeftToTheModel(t *testing.T) {
	// Gemini spells "you decide how long to think" as -1, which is what an
	// unset config already asks for.
	budget := -1
	if _, _, set := thinkingBudgetOf(t, &CanonicalRequest{
		Model:     "mesh:g",
		Reasoning: &ReasoningConfig{BudgetToken: &budget},
	}); set {
		t.Errorf("thinking config: got one, want none, so the model picks the size")
	}
}

func TestGeminiBudgetlessReasoningLeavesTheConfigAlone(t *testing.T) {
	// An OpenAI client says how hard to think, not for how long, so it names
	// no budget. Carrying that as a zero would read as "do not think" and
	// turn thinking off for a caller who asked for the opposite.
	if _, _, set := thinkingBudgetOf(t, &CanonicalRequest{
		Model:     "mesh:g",
		Reasoning: &ReasoningConfig{Effort: "high"},
	}); set {
		t.Errorf("thinking config: got one, want none for a request that named no budget")
	}
}

func TestAnthropicThinkingWithoutABudgetIsNotOff(t *testing.T) {
	// Anthropic enables thinking without naming a budget. Read as a zero,
	// that request turns thinking off the moment it is translated.
	const body = `{"model":"claude-x","max_tokens":64,"thinking":{"type":"enabled"},` +
		`"messages":[{"role":"user","content":"hi"}]}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.Reasoning == nil {
		t.Fatalf("decoded reasoning: got none, want thinking enabled")
	}
	if req.Reasoning.BudgetToken != nil {
		t.Fatalf("decoded reasoning budget: got %d, want none named", *req.Reasoning.BudgetToken)
	}
	if _, _, set := thinkingBudgetOf(t, req); set {
		t.Errorf("thinking config: got one, want none, so a thinking request is not translated into a request to stop")
	}
}
