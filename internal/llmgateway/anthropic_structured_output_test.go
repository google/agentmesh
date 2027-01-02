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

	"github.com/google/agentmesh/internal/logging"
	golog "github.com/ipfs/go-log/v2"
)

// A client that asks for a schema and is routed to Anthropic used to get prose
// back: buildAnthropicParams never read ResponseFormat, while the OpenAI and
// Gemini legs both forward it. The failure was silent -- a 200 whose body only
// fails in the caller's JSON parser -- so these assert on the request actually
// built, not on the mapping in isolation.
func TestAnthropicParamsCarryTheJSONSchema(t *testing.T) {
	schema := `{"type":"object","properties":{"total":{"type":"number"}},"required":["total"]}`
	req := &CanonicalRequest{
		Model:     "claude-x",
		MaxTokens: new(64),
		Messages:  []Message{{Role: "user", Content: []ContentBlock{{Type: ContentText, Text: "hi"}}}},
		ResponseFormat: &ResponseFormat{
			Type:       "json_schema",
			SchemaName: "invoice",
			Schema:     json.RawMessage(schema),
		},
	}

	body, err := json.Marshal(buildAnthropicParams(req))
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}

	// Asserting on the wire body rather than on the struct: the SDK elides a
	// zero OutputConfig, so a value set but not marshalled would still leave
	// the upstream unconstrained.
	var got struct {
		OutputConfig *struct {
			Format *struct {
				Type   string         `json:"type"`
				Schema map[string]any `json:"schema"`
			} `json:"format"`
		} `json:"output_config"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if got.OutputConfig == nil || got.OutputConfig.Format == nil {
		t.Fatalf("output_config.format: got none, want the requested schema, so the schema never left the gateway; request body:\n%s", body)
	}
	// Anthropic names this format json_schema; the SDK fills it in on marshal
	// rather than at assignment, which is why it is checked here.
	if got.OutputConfig.Format.Type != "json_schema" {
		t.Errorf("output_config.format.type = %q, want %q", got.OutputConfig.Format.Type, "json_schema")
	}
	props, ok := got.OutputConfig.Format.Schema["properties"].(map[string]any)
	if !ok || props["total"] == nil {
		t.Errorf("output_config.format.schema properties: got %v (ok=%t), want one holding %q; request body:\n%s", props, ok, "total", body)
	}
}

// Every format Anthropic cannot be given has to say so. Left quiet, each is
// indistinguishable from a constrained answer that the model ignored.
func TestAnthropicUnsendableResponseFormatsAreTraced(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	for _, tc := range []struct {
		name    string
		format  *ResponseFormat
		wantLog bool
		// wantInLine is text the trace must carry, for a case where the line
		// alone does not tell an operator what to fix.
		wantInLine string
	}{
		{name: "schema sent", format: &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`{"type":"object"}`)}},
		{name: "no response format"},
		{name: "plain text", format: &ResponseFormat{Type: "text"}},
		{name: "json_object has no Anthropic equivalent", format: &ResponseFormat{Type: "json_object"}, wantLog: true},
		{name: "json_schema with no schema", format: &ResponseFormat{Type: "json_schema"}, wantLog: true},
		{
			// null parses without error into a nil map, which the SDK then
			// drops from the request entirely. Unreported, this is the silent
			// unconstrained request the fix is for.
			name:       "json_schema whose schema is null",
			format:     &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`null`)},
			wantLog:    true,
			wantInLine: "empty schema",
		},
		{
			// {} parses to an empty map, which does reach the upstream and
			// constrains nothing once it arrives.
			name:       "json_schema whose schema is empty",
			format:     &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`{}`)},
			wantLog:    true,
			wantInLine: "empty schema",
		},
		{
			// A bare array is valid JSON, so the line has to fault it for not
			// being an object rather than for not parsing.
			name:       "json_schema that is a JSON array",
			format:     &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`[]`)},
			wantLog:    true,
			wantInLine: "not a JSON object",
		},
		{
			name:   "json_schema that is not JSON",
			format: &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`{"type":`)},
			// The parse error is the only part that says where the schema is
			// malformed, so it has to reach the line rather than be dropped
			// at the branch that detected it.
			wantLog:    true,
			wantInLine: "unexpected end of JSON input",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(unconstrainedLines(logging.RecentLogs()))
			buildAnthropicParams(&CanonicalRequest{Model: "claude-x", ResponseFormat: tc.format})

			want := 0
			if tc.wantLog {
				want = 1
			}
			lines := unconstrainedLines(logging.RecentLogs())
			if traced := len(lines) - before; traced != want {
				t.Errorf("traces emitted: got %d, want %d", traced, want)
			}
			if len(lines) == before {
				return
			}
			last := lines[len(lines)-1]
			// Styleguide 6.4: a line says what happened to whom. Without the
			// model, an operator cannot tell which request went unconstrained.
			if !strings.Contains(last, "claude-x") {
				t.Errorf("trace line: got %q, want it to name the model %q it is about", last, "claude-x")
			}
			if tc.wantInLine == "" {
				return
			}
			if !strings.Contains(last, tc.wantInLine) {
				t.Errorf("trace line: got %q, want one containing %q", last, tc.wantInLine)
			}
		})
	}
}

// unconstrainedMarker is the part every "could not send the format" line
// shares, so a count is of those lines and not of whatever else was logged.
const unconstrainedMarker = "request unconstrained"

func unconstrainedLines(lines []string) []string {
	var out []string
	for _, l := range lines {
		if strings.Contains(l, unconstrainedMarker) {
			out = append(out, l)
		}
	}
	return out
}
