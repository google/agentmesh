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
	"strings"
	"testing"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/logging"
	golog "github.com/ipfs/go-log/v2"
)

// thinkingBudgetOf reports the budget a Gemini config asks for, and whether it
// asks for anything at all.
func thinkingBudgetOf(t *testing.T, req *CanonicalRequest) (budget int32, includeThoughts, set bool) {
	t.Helper()
	_, cfg := buildGeminiContentsAndConfig(req, nil, "", "")
	if cfg == nil || cfg.ThinkingConfig == nil {
		return 0, false, false
	}
	if cfg.ThinkingConfig.ThinkingBudget == nil {
		t.Fatalf("gemini ThinkingConfig: got one with no budget, want a budget; a config that names no budget says nothing the model can act on")
	}
	return *cfg.ThinkingConfig.ThinkingBudget, cfg.ThinkingConfig.IncludeThoughts, true
}

// TestReasoningEffortReachesTheGeminiUpstream covers an OpenAI client, which
// asks for an effort, routed to Gemini, which takes a token budget.
func TestReasoningEffortReachesTheGeminiUpstream(t *testing.T) {
	for _, tc := range []struct {
		effort string
		want   int32
	}{
		{"low", lowThinkingBudget},
		{"medium", mediumThinkingBudget},
		{"high", highThinkingBudget},
		{"HIGH", highThinkingBudget},
	} {
		t.Run(tc.effort, func(t *testing.T) {
			req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{Effort: tc.effort}}
			budget, includeThoughts, set := thinkingBudgetOf(t, req)
			if !set {
				t.Fatalf("gemini ThinkingConfig for effort %q: got none, want a budget of %d; the caller asked to think and the request leaves without saying so", tc.effort, tc.want)
			}
			if budget != tc.want {
				t.Errorf("gemini thinking budget for effort %q: got %d, want %d", tc.effort, budget, tc.want)
			}
			if !includeThoughts {
				t.Errorf("gemini IncludeThoughts for effort %q: got false, want true; a caller that asked to think gets no summary of it back", tc.effort)
			}
		})
	}
}

// TestExplicitThinkingBudgetWinsOverAnEffort keeps the budget authoritative:
// only a request carrying no budget of its own is resolved from its effort.
func TestExplicitThinkingBudgetWinsOverAnEffort(t *testing.T) {
	req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{Effort: "low", BudgetToken: 9000}}
	budget, _, set := thinkingBudgetOf(t, req)
	if !set || budget != 9000 {
		t.Errorf("gemini thinking budget: got %d (set=%t), want 9000; an explicit budget is what the caller asked for and an effort only stands in for a missing one", budget, set)
	}
}

// TestGeminiThinkingOffReachesTheGeminiUpstream covers the one request that
// says something by naming zero: a Gemini client turning thinking off.
func TestGeminiThinkingOffReachesTheGeminiUpstream(t *testing.T) {
	body := `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"thinkingConfig":{"thinkingBudget":0}}}`
	req, err := DecodeRequest(api.GatewayProtocolGemini, "mesh:g", []byte(body))
	if err != nil {
		t.Fatalf("decoding the Gemini request: %v", err)
	}
	budget, includeThoughts, set := thinkingBudgetOf(t, req)
	if !set {
		t.Fatalf("gemini ThinkingConfig for thinkingBudget 0: got none, want a budget of 0; an unset config is the model's own default, which is to think, so the caller pays for thoughts it declined")
	}
	if budget != 0 {
		t.Errorf("gemini thinking budget for thinkingBudget 0: got %d, want 0", budget)
	}
	if includeThoughts {
		t.Errorf("gemini IncludeThoughts for thinkingBudget 0: got true, want false; nothing is thought, so there is nothing to summarize")
	}
}

// TestGeminiDynamicThinkingIsLeftToTheModel covers thinkingBudget -1, which
// asks the model to size its own thinking: the same thing an unset config asks
// for, so the gateway sends no config rather than a negative budget.
func TestGeminiDynamicThinkingIsLeftToTheModel(t *testing.T) {
	req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{BudgetToken: -1}}
	_, _, set := thinkingBudgetOf(t, req)
	if set {
		t.Errorf("gemini ThinkingConfig for a dynamic budget: got one, want none; the model already sizes its own thinking when the config is unset")
	}
}

// TestUnknownEffortIsLeftToTheGeminiModel keeps an effort the gateway's table
// does not name from reading as a request for no thinking.
func TestUnknownEffortIsLeftToTheGeminiModel(t *testing.T) {
	req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{Effort: "minimal"}}
	budget, _, set := thinkingBudgetOf(t, req)
	if set {
		t.Errorf("gemini ThinkingConfig for effort \"minimal\": got a budget of %d, want none; an effort the table does not name is not a request to stop thinking", budget)
	}
}

// openAIEfforts reports the reasoning effort each OpenAI upstream puts on the
// wire for req, read from the marshalled body because the SDK elides a field
// it was never given.
func openAIEfforts(t *testing.T, req *CanonicalRequest) (chat, responses string) {
	t.Helper()
	var chatDoc struct {
		ReasoningEffort string `json:"reasoning_effort"`
	}
	b, err := json.Marshal(buildOpenAIChatParams(req))
	if err != nil {
		t.Fatalf("marshalling the OpenAI Chat request: %v", err)
	}
	if err := json.Unmarshal(b, &chatDoc); err != nil {
		t.Fatalf("reading the OpenAI Chat request body %s: %v", b, err)
	}
	var respDoc struct {
		Reasoning struct {
			Effort string `json:"effort"`
		} `json:"reasoning"`
	}
	b2, err := json.Marshal(buildOpenAIResponsesParams(req, false))
	if err != nil {
		t.Fatalf("marshalling the OpenAI Responses request: %v", err)
	}
	if err := json.Unmarshal(b2, &respDoc); err != nil {
		t.Fatalf("reading the OpenAI Responses request body %s: %v", b2, err)
	}
	return chatDoc.ReasoningEffort, respDoc.Reasoning.Effort
}

// TestThinkingBudgetReachesTheOpenAIUpstreams covers an Anthropic or Gemini
// client, which asks for a token budget, routed to OpenAI, which takes an
// effort.
func TestThinkingBudgetReachesTheOpenAIUpstreams(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget int
		want   string
	}{
		{"below the smallest budget still asks to think", 500, "low"},
		{"low", lowThinkingBudget, "low"},
		{"between low and medium", 2048, "low"},
		{"medium", mediumThinkingBudget, "medium"},
		{"high", highThinkingBudget, "high"},
		{"above the largest budget", 100000, "high"},
		{"no thinking at all", 0, ""},
		{"dynamic", -1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{BudgetToken: tc.budget}}
			chat, responses := openAIEfforts(t, req)
			if chat != tc.want {
				t.Errorf("OpenAI Chat reasoning_effort for a budget of %d: got %q, want %q", tc.budget, chat, tc.want)
			}
			if responses != tc.want {
				t.Errorf("OpenAI Responses reasoning.effort for a budget of %d: got %q, want %q", tc.budget, responses, tc.want)
			}
		})
	}
}

// TestExplicitEffortWinsOverABudgetOnOpenAI keeps an effort the caller named
// authoritative, including one the gateway's own table does not know.
func TestExplicitEffortWinsOverABudgetOnOpenAI(t *testing.T) {
	for _, tc := range []struct{ effort, want string }{
		{"low", "low"},
		{"minimal", "minimal"},
	} {
		t.Run(tc.effort, func(t *testing.T) {
			req := &CanonicalRequest{Model: "m", Reasoning: &ReasoningConfig{Effort: tc.effort, BudgetToken: highThinkingBudget}}
			chat, responses := openAIEfforts(t, req)
			if chat != tc.want || responses != tc.want {
				t.Errorf("OpenAI effort for %q alongside a budget of %d: got chat %q and responses %q, want %q for both; the effort the caller named is the one it asked for", tc.effort, highThinkingBudget, chat, responses, tc.want)
			}
		})
	}
}

// TestBudgetAndEffortRoundTrip is the point of one shared table: a request
// that crosses two protocols asks for what it set out asking for.
func TestBudgetAndEffortRoundTrip(t *testing.T) {
	for _, effort := range []string{"low", "medium", "high"} {
		if got := effortForBudget(budgetForEffort(effort)); got != effort {
			t.Errorf("effort %q resolved to a budget and back: got %q, want %q", effort, got, effort)
		}
	}
	for _, budget := range []int{lowThinkingBudget, mediumThinkingBudget, highThinkingBudget} {
		if got := budgetForEffort(effortForBudget(budget)); got != budget {
			t.Errorf("budget %d resolved to an effort and back: got %d, want %d", budget, got, budget)
		}
	}
}

// TestNoThinkingOnOpenAIIsTraced covers the one ask the OpenAI effort enum
// cannot carry: it goes at the model's own effort, and says so.
func TestNoThinkingOnOpenAIIsTraced(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	const marker = "no equivalent on the OpenAI upstream"
	// A sentinel, so a line naming it can only be this test's request.
	const model = "model-under-test-7f3a"
	lines := func() []string {
		var out []string
		for _, line := range logging.RecentLogs() {
			if strings.Contains(line, marker) {
				out = append(out, line)
			}
		}
		return out
	}
	before := len(lines())
	// A request that carries reasoning the upstream can express is not traced.
	_, _ = openAIEfforts(t, &CanonicalRequest{Model: model, Reasoning: &ReasoningConfig{BudgetToken: highThinkingBudget}})
	if got := len(lines()) - before; got != 0 {
		t.Fatalf("lines matching %q after a request with a budget the effort enum can carry: got %d, want 0", marker, got)
	}
	_, _ = openAIEfforts(t, &CanonicalRequest{Model: model, Reasoning: &ReasoningConfig{BudgetToken: 0}})
	got := lines()[before:]
	if len(got) == 0 {
		t.Fatalf("lines matching %q after a request asking for no thinking: got 0, want at least one; the ask is dropped and nothing says so", marker)
	}
	// Styleguide 6.4: a line says what happened to whom. Without the model,
	// an operator reading this cannot tell which request lost its ask.
	for _, line := range got {
		if !strings.Contains(line, model) {
			t.Errorf("the traced line: got %q, want it to name the model %q it is about", line, model)
		}
	}
}
