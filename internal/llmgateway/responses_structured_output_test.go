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
	"testing"

	"github.com/google/agentmesh/api"
)

func TestDecodeOpenAIResponsesRequestTextFormat(t *testing.T) {
	tests := []struct {
		name       string
		format     string
		wantType   string
		wantName   string
		wantSchema string
	}{
		{
			name:       "json schema maps name and schema",
			format:     `{"type":"json_schema","name":"bug_list","schema":{"type":"object","properties":{"bugs":{"type":"array","items":{"type":"string"}}},"required":["bugs"]}}`,
			wantType:   "json_schema",
			wantName:   "bug_list",
			wantSchema: "object",
		},
		{
			name:     "json object maps type",
			format:   `{"type":"json_object"}`,
			wantType: "json_object",
		},
		{
			name:     "text maps type",
			format:   `{"type":"text"}`,
			wantType: "text",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"model":"gpt-5","input":"list bugs","text":{"format":` + tc.format + `}}`
			req, err := DecodeRequest(api.GatewayProtocolOpenAIResponses, "", []byte(body))
			if err != nil {
				t.Fatalf("DecodeRequest: %v", err)
			}
			rf := req.ResponseFormat
			if rf == nil {
				t.Fatal("ResponseFormat is nil; text.format was dropped")
			}
			if rf.Type != tc.wantType {
				t.Errorf("ResponseFormat.Type = %q, want %q", rf.Type, tc.wantType)
			}
			if rf.SchemaName != tc.wantName {
				t.Errorf("ResponseFormat.SchemaName = %q, want %q", rf.SchemaName, tc.wantName)
			}
			if tc.wantSchema != "" {
				var schema struct {
					Type string `json:"type"`
				}
				if err := json.Unmarshal(rf.Schema, &schema); err != nil {
					t.Fatalf("unmarshal ResponseFormat.Schema: %v", err)
				}
				if schema.Type != tc.wantSchema {
					t.Errorf("ResponseFormat.Schema.type = %q, want %q", schema.Type, tc.wantSchema)
				}
			}
		})
	}
}

func TestBuildOpenAIResponsesParamsCarriesResponseFormat(t *testing.T) {
	tests := []struct {
		name       string
		format     *ResponseFormat
		wantType   string
		wantName   string
		wantSchema string
	}{
		{
			name:     "json object",
			format:   &ResponseFormat{Type: "json_object"},
			wantType: "json_object",
		},
		{
			name: "json schema",
			format: &ResponseFormat{
				Type:       "json_schema",
				SchemaName: "bug_list",
				Schema:     json.RawMessage(`{"type":"object","properties":{"bugs":{"type":"array","items":{"type":"string"}}},"required":["bugs"]}`),
			},
			wantType:   "json_schema",
			wantName:   "bug_list",
			wantSchema: "object",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			params := buildOpenAIResponsesParams(&CanonicalRequest{Model: "gpt-5", ResponseFormat: tc.format}, false)
			raw, err := json.Marshal(params)
			if err != nil {
				t.Fatalf("json.Marshal(params): %v", err)
			}
			var doc struct {
				Text struct {
					Format struct {
						Type   string         `json:"type"`
						Name   string         `json:"name"`
						Schema map[string]any `json:"schema"`
					} `json:"format"`
				} `json:"text"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("unmarshal params JSON: %v", err)
			}
			if doc.Text.Format.Type != tc.wantType {
				t.Errorf("text.format.type = %q, want %q (params=%s)", doc.Text.Format.Type, tc.wantType, raw)
			}
			if doc.Text.Format.Name != tc.wantName {
				t.Errorf("text.format.name = %q, want %q", doc.Text.Format.Name, tc.wantName)
			}
			if tc.wantSchema != "" {
				if got := doc.Text.Format.Schema["type"]; got != tc.wantSchema {
					t.Errorf("text.format.schema.type = %v, want %q", got, tc.wantSchema)
				}
			}
		})
	}
}
