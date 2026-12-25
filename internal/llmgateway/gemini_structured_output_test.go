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

func TestDecodeGeminiRequestProtoJSONResponseSchema(t *testing.T) {
	// ProtoJSON clients encode int64 responseSchema bounds as JSON strings.
	// Decoding generationConfig through genai.GenerationConfig rejected the
	// whole request, and the schema never reached the canonical IR.
	body := `{
		"contents": [{"role": "user", "parts": [{"text": "list bugs"}]}],
		"generationConfig": {
			"responseMimeType": "application/json",
			"responseSchema": {
				"type": "OBJECT",
				"properties": {
					"bugs": {
						"type": "ARRAY",
						"maxItems": "5",
						"items": {"type": "STRING", "maxLength": "80"}
					}
				},
				"required": ["bugs"]
			}
		}
	}`
	req, err := DecodeRequest(api.GatewayProtocolGemini, "mesh:gemini-2.5-pro", []byte(body))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	rf := req.ResponseFormat
	if rf == nil || rf.Type != "json_schema" {
		t.Fatalf("ResponseFormat = %+v, want json_schema", rf)
	}
	var schema struct {
		Type       string `json:"type"`
		Properties struct {
			Bugs struct {
				Type     string `json:"type"`
				MaxItems any    `json:"maxItems"`
				Items    struct {
					Type      string `json:"type"`
					MaxLength any    `json:"maxLength"`
				} `json:"items"`
			} `json:"bugs"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(rf.Schema, &schema); err != nil {
		t.Fatalf("unmarshal ResponseFormat.Schema: %v", err)
	}
	if schema.Type != "object" || schema.Properties.Bugs.Type != "array" || schema.Properties.Bugs.Items.Type != "string" {
		t.Errorf("types = %q/%q/%q, want object/array/string", schema.Type, schema.Properties.Bugs.Type, schema.Properties.Bugs.Items.Type)
	}
	if n, ok := schema.Properties.Bugs.MaxItems.(float64); !ok || n != 5 {
		t.Errorf("bugs.maxItems = %#v (%T), want number 5", schema.Properties.Bugs.MaxItems, schema.Properties.Bugs.MaxItems)
	}
	if n, ok := schema.Properties.Bugs.Items.MaxLength.(float64); !ok || n != 80 {
		t.Errorf("bugs.items.maxLength = %#v (%T), want number 80", schema.Properties.Bugs.Items.MaxLength, schema.Properties.Bugs.Items.MaxLength)
	}
}

func TestDecodeGeminiRequestJSONMimeWithoutSchema(t *testing.T) {
	body := `{"contents":[{"role":"user","parts":[{"text":"hello"}]}],"generationConfig":{"responseMimeType":"application/json; charset=utf-8"}}`
	req, err := DecodeRequest(api.GatewayProtocolGemini, "mesh:gemini-2.5-pro", []byte(body))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if req.ResponseFormat == nil || req.ResponseFormat.Type != "json_object" {
		t.Fatalf("ResponseFormat = %+v, want json_object", req.ResponseFormat)
	}
}
