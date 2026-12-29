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

import "strings"

// The token budgets each reasoning effort asks for. buildAnthropicParams has
// mapped effort this way since the gateway could translate at all; the table
// lives here because the Gemini upstream now reads it too, and the OpenAI
// upstreams read it backwards. A request means the same thing whichever pair
// of protocols it crosses only if one table serves both directions.
const (
	lowThinkingBudget    = 1024
	mediumThinkingBudget = 4096
	highThinkingBudget   = 16384
)

// budgetForEffort is the token budget an effort asks for. An effort the table
// does not name, including none at all, asks for no particular budget and
// returns 0.
func budgetForEffort(effort string) int {
	switch strings.ToLower(effort) {
	case "low":
		return lowThinkingBudget
	case "medium":
		return mediumThinkingBudget
	case "high":
		return highThinkingBudget
	}
	return 0
}

// effortForBudget is the effort a token budget asks for: the largest effort
// whose budget the caller's reaches. Each budget in the table maps back to
// its own effort, so a request that crosses two protocols and comes home asks
// for what it set out asking for. A budget below the smallest still asks to
// think, so it reads as the smallest effort rather than as none.
//
// Zero or less names no effort. Zero is a caller asking for no thinking at
// all and a negative budget is one leaving the size to the model; the OpenAI
// effort enum can say neither, so both leave the field unset and the model
// decides.
func effortForBudget(budget int) string {
	switch {
	case budget >= highThinkingBudget:
		return "high"
	case budget >= mediumThinkingBudget:
		return "medium"
	case budget > 0:
		return "low"
	}
	return ""
}

// openAIReasoningEffort is the effort to send to an OpenAI upstream for a
// request bound for model. An Anthropic or Gemini client says how many tokens
// to think for instead, so a budget resolves to the effort whose budget it
// reaches. An empty result leaves the field unset and the model applies its
// own effort.
func openAIReasoningEffort(r *ReasoningConfig, model string) string {
	if r == nil {
		return ""
	}
	if r.Effort != "" {
		// An effort the gateway's own table does not name is still one the
		// upstream may know, so it is forwarded as the caller wrote it.
		return r.Effort
	}
	effort := effortForBudget(r.BudgetToken)
	if effort == "" && r.BudgetToken == 0 {
		// A Gemini client asking for no thinking at all. The OpenAI effort
		// enum has no portable way to say that, so the model decides; say
		// so here rather than leave it to be read off the bill.
		logger.Warnw("[Gateway] a request for no thinking has no equivalent on the OpenAI upstream; sending it at the model's own effort", "model", model)
	}
	return effort
}
