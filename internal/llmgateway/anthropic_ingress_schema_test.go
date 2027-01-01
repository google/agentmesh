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

// An Anthropic client asks for structured output with output_config.format.
// decodeAnthropicRequest read ten sibling fields off the same body and not
// that one, so the request was dropped at the door, before any upstream could
// have sent it on. The same client keeps working against an Anthropic backend,
// where the gateway passes the body through untouched, and silently stops the
// moment routing picks another protocol.

func TestAnthropicIngressCarriesOutputConfig(t *testing.T) {
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"give me an invoice"}],` +
		`"output_config":{"effort":"high","format":{"type":"json_schema",` +
		`"schema":{"type":"object","properties":{"total":{"type":"number"}},"required":["total"]}}}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat == nil {
		t.Fatalf("decoded response format: got none, want the requested json_schema, so the schema never entered the gateway")
	}
	if req.ResponseFormat.Type != "json_schema" {
		t.Errorf("decoded format type: got %q, want %q", req.ResponseFormat.Type, "json_schema")
	}
	var schema map[string]any
	if err := json.Unmarshal(req.ResponseFormat.Schema, &schema); err != nil {
		t.Fatalf("decoded schema is not an object: %v", err)
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || props["total"] == nil {
		t.Errorf("decoded schema properties: got %v (ok=%t), want one holding %q", props, ok, "total")
	}
}

// The point of carrying it: the request has to arrive at an upstream of a
// different protocol, which is the only case where anything was lost.
func TestAnthropicSchemaReachesAnOpenAIUpstream(t *testing.T) {
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"hi"}],` +
		`"output_config":{"format":{"type":"json_schema","schema":{"type":"object"}}}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	wire, err := json.Marshal(buildOpenAIChatParams(req))
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	var got struct {
		ResponseFormat *struct {
			Type       string `json:"type"`
			JSONSchema *struct {
				Name   string         `json:"name"`
				Schema map[string]any `json:"schema"`
			} `json:"json_schema"`
		} `json:"response_format"`
	}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if got.ResponseFormat == nil || got.ResponseFormat.JSONSchema == nil {
		t.Fatalf("response_format: got none, want the schema the Anthropic client asked for; request body:\n%s", wire)
	}
	if got.ResponseFormat.JSONSchema.Schema["type"] != "object" {
		t.Errorf("response_format schema: got %v, want one of type object", got.ResponseFormat.JSONSchema.Schema)
	}
	// Anthropic carries no name for the schema, and the OpenAI format
	// requires one, so the builder's default has to fill it.
	if got.ResponseFormat.JSONSchema.Name == "" {
		t.Errorf("response_format schema name: got empty, want the builder's default, which the API requires to be non-empty")
	}
}

func TestAnthropicIngressDefaultsTheFormatType(t *testing.T) {
	// json_schema is the only format Anthropic has and the API treats the
	// field as defaulting to it, so a client that omitted it still asked.
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"hi"}],` +
		`"output_config":{"format":{"schema":{"type":"object"}}}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat == nil {
		t.Fatalf("decoded response format: got none, want a json_schema")
	}
	if req.ResponseFormat.Type != "json_schema" {
		t.Errorf("decoded format type: got %q, want %q", req.ResponseFormat.Type, "json_schema")
	}
}

// output_config also carries effort, which is not a response format. A body
// that sets only that must not look like a schema request.
func TestAnthropicIngressIgnoresEffortAlone(t *testing.T) {
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"hi"}],` +
		`"output_config":{"effort":"high"}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat != nil {
		t.Errorf("decoded response format: got %+v, want none for a request that asked for no format", req.ResponseFormat)
	}
}

// An empty format object says nothing: no type, no schema. Carried anyway it
// becomes a schema format with no schema, which the OpenAI builders send and
// the upstream rejects -- a 400 this gateway would have invented for a client
// that asked for nothing.
func TestAnthropicIngressIgnoresAnEmptyFormat(t *testing.T) {
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"hi"}],` +
		`"output_config":{"format":{}}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat != nil {
		t.Errorf("decoded response format: got %+v, want none for a format that names nothing", req.ResponseFormat)
	}
}

// A client that named the type but sent no schema did ask for something, so
// the ask is carried and the builders report that they cannot honour it. That
// is a different case from the empty object above, which asked for nothing.
func TestAnthropicIngressCarriesATypeWithoutASchema(t *testing.T) {
	const body = `{"model":"claude-x","max_tokens":64,` +
		`"messages":[{"role":"user","content":"hi"}],` +
		`"output_config":{"format":{"type":"json_schema"}}}`
	req, err := DecodeRequest(api.GatewayProtocolAnthropic, "claude-x", []byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.ResponseFormat == nil {
		t.Fatalf("decoded response format: got none, want the json_schema the client named")
	}
	if req.ResponseFormat.Type != "json_schema" {
		t.Errorf("decoded format type: got %q, want %q", req.ResponseFormat.Type, "json_schema")
	}
	if len(req.ResponseFormat.Schema) != 0 {
		t.Errorf("decoded schema: got %s, want none, since the client sent none", req.ResponseFormat.Schema)
	}
}
