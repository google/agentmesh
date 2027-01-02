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

// The Responses API carries a structured-output request in text.format, which
// neither side of this gateway read: decodeOpenAIResponsesRequest dropped it
// on the way in and buildOpenAIResponsesParams never sent one on the way out,
// while the Chat decoder and builder have always handled their own spelling.
// A client asking for a schema therefore kept working until routing picked the
// Responses protocol, and then got prose back with a 200 -- a failure that
// surfaces in the caller's own JSON parser, not at the gateway.
//
// These assert on the marshalled request body rather than the params struct,
// since the SDK elides a zero Text config: a value assigned but not marshalled
// would leave the upstream unconstrained and a struct assertion would pass.

// responsesTextFormat builds the Responses request for req and reports the
// format it would send.
func responsesTextFormat(t *testing.T, req *CanonicalRequest) (kind, name string, schema map[string]any, set bool) {
	t.Helper()
	body, err := json.Marshal(buildOpenAIResponsesParams(req, false))
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	var got struct {
		Text *struct {
			Format *struct {
				Type   string         `json:"type"`
				Name   string         `json:"name"`
				Schema map[string]any `json:"schema"`
			} `json:"format"`
		} `json:"text"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if got.Text == nil || got.Text.Format == nil {
		return "", "", nil, false
	}
	return got.Text.Format.Type, got.Text.Format.Name, got.Text.Format.Schema, true
}

func TestResponsesIngressCarriesTextFormat(t *testing.T) {
	const body = `{"model":"gpt-x","input":"give me an invoice","text":{"format":{` +
		`"type":"json_schema","name":"invoice","strict":true,` +
		`"schema":{"type":"object","properties":{"total":{"type":"number"}},"required":["total"]}}}}`
	req, err := DecodeRequest(api.GatewayProtocolOpenAIResponses, "gpt-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat == nil {
		t.Fatalf("decoded response format: got none, want the requested json_schema, so the schema never entered the gateway")
	}
	if req.ResponseFormat.Type != "json_schema" {
		t.Errorf("decoded format type: got %q, want %q", req.ResponseFormat.Type, "json_schema")
	}
	if req.ResponseFormat.SchemaName != "invoice" {
		t.Errorf("decoded schema name: got %q, want %q", req.ResponseFormat.SchemaName, "invoice")
	}
	var schema map[string]any
	if err := json.Unmarshal(req.ResponseFormat.Schema, &schema); err != nil {
		t.Fatalf("decoded schema is not an object: %v", err)
	}
	if schema["type"] != "object" {
		t.Errorf("decoded schema: got %v, want one of type object", schema)
	}
}

func TestResponsesUpstreamSendsTheSchema(t *testing.T) {
	kind, name, schema, set := responsesTextFormat(t, &CanonicalRequest{
		Model: "gpt-x",
		ResponseFormat: &ResponseFormat{
			Type:       "json_schema",
			SchemaName: "invoice",
			Schema:     json.RawMessage(`{"type":"object","properties":{"total":{"type":"number"}}}`),
		},
	})
	if !set {
		t.Fatalf("text.format: got none, want the requested schema, so the schema never left the gateway")
	}
	if kind != "json_schema" {
		t.Errorf("text.format.type: got %q, want %q", kind, "json_schema")
	}
	if name != "invoice" {
		t.Errorf("text.format.name: got %q, want %q", name, "invoice")
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || props["total"] == nil {
		t.Errorf("text.format.schema properties: got %v (ok=%t), want one holding %q", props, ok, "total")
	}
}

// A schema that crosses from one OpenAI dialect to the other has to arrive as
// the same request, since this is the pair a caller is least likely to expect
// a difference from.
func TestChatSchemaReachesTheResponsesUpstream(t *testing.T) {
	const body = `{"model":"gpt-x","messages":[{"role":"user","content":"hi"}],` +
		`"response_format":{"type":"json_schema","json_schema":{"name":"invoice",` +
		`"schema":{"type":"object","properties":{"total":{"type":"number"}}}}}}`
	req, err := DecodeRequest(api.GatewayProtocolOpenAIChat, "gpt-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	kind, name, _, set := responsesTextFormat(t, req)
	if !set {
		t.Fatalf("text.format: got none, want the schema the Chat client asked for")
	}
	if kind != "json_schema" || name != "invoice" {
		t.Errorf("text.format: got type %q name %q, want %q and %q", kind, name, "json_schema", "invoice")
	}
}

func TestResponsesUpstreamSendsJSONObject(t *testing.T) {
	kind, _, _, set := responsesTextFormat(t, &CanonicalRequest{
		Model:          "gpt-x",
		ResponseFormat: &ResponseFormat{Type: "json_object"},
	})
	if !set {
		t.Fatalf("text.format: got none, want json_object")
	}
	if kind != "json_object" {
		t.Errorf("text.format.type: got %q, want %q", kind, "json_object")
	}
}

// The API requires a name. A dialect that carries no name for its schema --
// Anthropic has none, and Gemini none either -- must not produce a request
// the upstream rejects.
func TestResponsesUpstreamNamesAnUnnamedSchema(t *testing.T) {
	_, name, _, set := responsesTextFormat(t, &CanonicalRequest{
		Model:          "gpt-x",
		ResponseFormat: &ResponseFormat{Type: "json_schema", Schema: json.RawMessage(`{"type":"object"}`)},
	})
	if !set {
		t.Fatalf("text.format: got none, want a named json_schema")
	}
	if name != "response" {
		t.Errorf("text.format.name: got %q, want the default %q, which the API requires to be non-empty", name, "response")
	}
}

// A request that asked for nothing must not gain a format on the way through.
func TestResponsesUpstreamLeavesFormatAloneWhenUnasked(t *testing.T) {
	if _, _, _, set := responsesTextFormat(t, &CanonicalRequest{Model: "gpt-x"}); set {
		t.Errorf("text.format: got one, want none for a request that asked for no format")
	}
}

// A json_schema format needs the schema the API requires. Built without one
// it is a 400 the gateway wrote itself, so each shape that cannot produce one
// has to report and leave the request unconstrained instead.
func TestResponsesUnsendableSchemasAreTraced(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	const marker = "sending the Responses request unconstrained"
	lines := func() []string {
		var out []string
		for _, l := range logging.RecentLogs() {
			if strings.Contains(l, marker) {
				out = append(out, l)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name       string
		schema     string
		wantLog    bool
		wantInLine string
	}{
		{name: "a usable schema is sent", schema: `{"type":"object"}`},
		{name: "no schema", wantLog: true, wantInLine: "carries no schema"},
		{name: "a schema that is not JSON", schema: `{"type":`, wantLog: true, wantInLine: "not a JSON object"},
		{name: "a schema that is a JSON array", schema: `[]`, wantLog: true, wantInLine: "not a JSON object"},
		{name: "a null schema", schema: `null`, wantLog: true, wantInLine: "empty schema"},
		{name: "an empty schema", schema: `{}`, wantLog: true, wantInLine: "empty schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(lines())
			_, _, _, set := responsesTextFormat(t, &CanonicalRequest{
				Model: "gpt-under-test-4c1b",
				ResponseFormat: &ResponseFormat{
					Type:       "json_schema",
					SchemaName: "invoice",
					Schema:     json.RawMessage(tc.schema),
				},
			})
			if set == tc.wantLog {
				t.Fatalf("text.format sent: got %t, want %t -- a format without a schema is a request the API rejects", set, !tc.wantLog)
			}

			got := lines()
			want := 0
			if tc.wantLog {
				want = 1
			}
			if traced := len(got) - before; traced != want {
				t.Fatalf("traces emitted: got %d, want %d", traced, want)
			}
			if !tc.wantLog {
				return
			}
			last := got[len(got)-1]
			// Styleguide 6.4: a line says what happened to whom.
			if !strings.Contains(last, "gpt-under-test-4c1b") {
				t.Errorf("trace line: got %q, want it to name the model %q it is about", last, "gpt-under-test-4c1b")
			}
			if !strings.Contains(last, tc.wantInLine) {
				t.Errorf("trace line: got %q, want one containing %q", last, tc.wantInLine)
			}
		})
	}
}
