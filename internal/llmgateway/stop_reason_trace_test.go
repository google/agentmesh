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
	"strings"
	"testing"

	"github.com/google/agentmesh/internal/logging"
	golog "github.com/ipfs/go-log/v2"
	"google.golang.org/genai"
)

// Each mapper's default arm calls an unrecognized stop reason a finished turn.
// That is the right default, but a provider adding a value the gateway does
// not map is how a cut-off answer reaches a client as a complete one: the
// three found so far (#1021, #1059 and #1118) were each found by reading an
// SDK, not from anything the gateway said at runtime. So the default arm has
// to leave a trace.
//
// Two kinds of value must stay quiet, or the trace is worthless. An empty
// reason, which the streaming paths pass on every chunk that is not the last.
// And the reasons for a turn that simply finished, which every normal
// response carries: those are named in their own case arms, and the cases
// below pin them there, since left in the default arm they would warn on
// every completed turn.
func TestUnmappedStopReasonsLeaveATrace(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	tests := []struct {
		name string
		// value is a sentinel, so a line can only be this case's.
		value   string
		mapFn   func(string) StopReason
		wantLog bool
	}{
		{"anthropic unmapped", "anthropic_sentinel_reason", mapAnthropicStopReason, true},
		{"anthropic empty", "", mapAnthropicStopReason, false},
		{"anthropic mapped", "max_tokens", mapAnthropicStopReason, false},
		{"anthropic normal end_turn", "end_turn", mapAnthropicStopReason, false},
		{"anthropic normal stop_sequence", "stop_sequence", mapAnthropicStopReason, false},
		{"openai unmapped", "openai_sentinel_reason", mapOpenAIFinishReason, true},
		{"openai empty", "", mapOpenAIFinishReason, false},
		{"openai mapped", "length", mapOpenAIFinishReason, false},
		{"openai normal stop", "stop", mapOpenAIFinishReason, false},
		{"gemini unmapped", "GEMINI_SENTINEL_REASON", func(r string) StopReason {
			return mapGeminiFinishReason(genai.FinishReason(r))
		}, true},
		{"gemini empty", "", func(r string) StopReason {
			return mapGeminiFinishReason(genai.FinishReason(r))
		}, false},
		{"gemini unspecified", string(genai.FinishReasonUnspecified), func(r string) StopReason {
			return mapGeminiFinishReason(genai.FinishReason(r))
		}, false},
		{"gemini normal stop", string(genai.FinishReasonStop), func(r string) StopReason {
			return mapGeminiFinishReason(genai.FinishReason(r))
		}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Counting the marker before and after is what makes the
			// negative cases bite: looking for the reason itself would pass
			// for an empty one however the mapper behaved.
			before := len(traceLines(logging.RecentLogs()))
			got := tc.mapFn(tc.value)
			lines := logging.RecentLogs()

			// An unmapped reason still defaults to a finished turn; the trace
			// is the change, not the mapping.
			if tc.wantLog && got != StopEndTurn {
				t.Errorf("mapping %q = %q, want %q", tc.value, got, StopEndTurn)
			}

			want := 0
			if tc.wantLog {
				want = 1
			}
			if traced := len(traceLines(lines)) - before; traced != want {
				t.Errorf("traces emitted for %q: got %d, want %d (%d lines captured)",
					tc.value, traced, want, len(lines))
			}
			if !tc.wantLog {
				return
			}
			var named bool
			traces := traceLines(lines)
			for _, line := range traces {
				if strings.Contains(line, tc.value) {
					named = true
					break
				}
			}
			if !named {
				t.Errorf("no trace names the unmapped reason: got %q, want one naming %q, so an operator can tell which value it was",
					traces, tc.value)
			}
		})
	}
}

// traceMarker is the part of the message the three mappers share.
const traceMarker = "; treating the turn as finished"

// traceLines returns only the lines a default arm wrote, so a failure reports
// those and not everything else the ring buffer happens to hold.
func traceLines(lines []string) []string {
	var out []string
	for _, line := range lines {
		if strings.Contains(line, traceMarker) {
			out = append(out, line)
		}
	}
	return out
}
