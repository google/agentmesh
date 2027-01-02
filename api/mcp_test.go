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

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInspectJSONRPCMCPBody(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantTool  string
		wantAllow bool
	}{
		{
			name:      "tools/call bare tool",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}`,
			wantTool:  "read_file",
			wantAllow: false,
		},
		// The backend receives the name as the body states it. A name that
		// only resembles a tool of allowed_tools is not that tool.
		{
			name:      "tools/call with a service prefix keeps the name of the body",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp://github/get_pr"}}`,
			wantTool:  "mcp://github/get_pr",
			wantAllow: false,
		},
		{
			name:      "tools/call with spaces around the name keeps the name of the body",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":" read_file "}}`,
			wantTool:  " read_file ",
			wantAllow: false,
		},
		{
			name:      "initialize",
			body:      `{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
			wantTool:  "",
			wantAllow: true,
		},
		{
			name:      "notifications/initialized",
			body:      `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantTool:  "",
			wantAllow: true,
		},
		{
			name:      "notifications/cancelled",
			body:      `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
			wantTool:  "",
			wantAllow: true,
		},
		{
			name:      "custom notifications method is not allowed",
			body:      `{"jsonrpc":"2.0","method":"notifications/admin/delete-all","params":{}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "server/discover",
			body:      `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`,
			wantTool:  "",
			wantAllow: true,
		},
		{
			name:      "tools/list",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			wantTool:  "",
			wantAllow: true,
		},
		// allowed_tools grants tools. A list of the resources or of the
		// prompts is not a session method, as on a /mesh/mcp stream.
		{
			name:      "resources/list is not a session method",
			body:      `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "prompts/list is not a session method",
			body:      `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "resources/read is not auth-free",
			body:      `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///secret"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "empty body",
			body:      "   ",
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "invalid json",
			body:      "{not-json",
			wantTool:  "",
			wantAllow: false,
		},
		// The body goes to the backend as the same bytes. A member that two
		// parsers read differently names no tool and no handshake method.
		{
			name:      "method again in upper case",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"},"METHOD":"ping"}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "params again in upper case",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"},"PARAMS":{"name":"read_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "tool name again in upper case",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file","NAME":"read_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "params again with a letter that folds to s",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"},"paramſ":{"name":"read_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "method twice",
			body:      `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"read_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "method twice, one escaped",
			body:      `{"jsonrpc":"2.0","id":1,"\u006dethod":"ping","method":"tools/call","params":{"name":"read_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "tool name twice",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","name":"delete_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "second message after the first",
			body:      `{"jsonrpc":"2.0","id":1,"method":"ping"} {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file"}}`,
			wantTool:  "",
			wantAllow: false,
		},
		{
			name:      "arguments may repeat the member names",
			body:      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"name":"a","NAME":"b","method":"ping","params":{}}}}`,
			wantTool:  "read_file",
			wantAllow: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotTool, gotAllow := InspectJSONRPCMCPBody([]byte(tc.body))
			if gotTool != tc.wantTool || gotAllow != tc.wantAllow {
				t.Fatalf("InspectJSONRPCMCPBody(%q) = (%q, %v), want (%q, %v)", tc.body, gotTool, gotAllow, tc.wantTool, tc.wantAllow)
			}
		})
	}
}

func TestMCPClientNotification(t *testing.T) {
	tests := []struct {
		name   string
		method string
		want   bool
	}{
		{name: "initialized", method: "notifications/initialized", want: true},
		{name: "cancelled", method: "notifications/cancelled", want: true},
		{name: "custom notification", method: "notifications/admin/delete-all", want: false},
		{name: "progress notification", method: "notifications/progress", want: false},
		{name: "roots list changed", method: "notifications/roots/list_changed", want: false},
		{name: "server tools list changed", method: "notifications/tools/list_changed", want: false},
		{name: "tools/call", method: "tools/call", want: false},
		{name: "empty", method: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MCPClientNotification(tt.method); got != tt.want {
				t.Fatalf("MCPClientNotification(%q) = %v, want %v", tt.method, got, tt.want)
			}
		})
	}
}

// A task rule checks the tool that the backend receives. A name with a
// service prefix, or with spaces around it, is not the tool of allowed_tools
// that it resembles: the backend gets the name with the prefix and the
// spaces, and the service of the prefix is not the service that was checked.
func TestTaskRuleChecksTheToolNameAsTheBodyStatesIt(t *testing.T) {
	rules := []*TaskAuthorizationRule{{Rules: []*TaskRule{{
		AllowedServices: []string{"mcp://github"},
		Operation:       &TaskOperation{AllowedTools: []string{"get_pr"}},
	}}}}
	for _, tc := range []struct {
		name       string
		tool       string
		wantDenied bool
	}{
		{name: "the allowed tool", tool: "get_pr"},
		{name: "prefix of the same service", tool: "mcp://github/get_pr", wantDenied: true},
		{name: "prefix of another service", tool: "mcp://gitlab/get_pr", wantDenied: true},
		{name: "space before", tool: " get_pr", wantDenied: true},
		{name: "line feed after", tool: "get_pr\n", wantDenied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, err := json.Marshal(tc.tool)
			if err != nil {
				t.Fatalf("encode tool name %q: %v", tc.tool, err)
			}
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + string(name) + `}}`
			tool, allowInit := InspectJSONRPCMCPBody([]byte(body))
			err = EvaluateTaskRules(rules, TaskRequestContext{
				ServiceType:        "mcp",
				ServiceName:        "github",
				MCPTool:            tool,
				AllowMCPStreamInit: allowInit,
			}, time.Now())
			if denied := err != nil; denied != tc.wantDenied {
				t.Fatalf("tools/call of %q, checked as %q: denied = %v (%v), want %v", tc.tool, tool, denied, err, tc.wantDenied)
			}
		})
	}
}

func TestInspectMCPHTTPRequestBody(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp/git", strings.NewReader(body))
	tool, allowInit, err := InspectMCPHTTPRequestBody(req, 1024)
	if err != nil {
		t.Fatalf("InspectMCPHTTPRequestBody: %v", err)
	}
	if tool != "status" || allowInit {
		t.Fatalf("got (%q, %v), want (\"status\", false)", tool, allowInit)
	}
	restored, err := io.ReadAll(req.Body)
	if err != nil || string(restored) != body {
		t.Fatalf("restored body = %q (err=%v), want %q", string(restored), err, body)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/mcp/git", nil)
	if tool, allowInit, err := InspectMCPHTTPRequestBody(getReq, 1024); err != nil || tool != "" || !allowInit {
		t.Fatalf("GET SSE stream: got (%q, %v, %v), want (\"\", true, nil)", tool, allowInit, err)
	}

	oversized := httptest.NewRequest(http.MethodPost, "/mcp/git", strings.NewReader(strings.Repeat("a", 65)))
	if _, _, err := InspectMCPHTTPRequestBody(oversized, 64); err == nil {
		t.Fatal("oversized MCP body succeeded, want error")
	}
}

func TestSanitizeExternalIngressHeaders(t *testing.T) {
	edgeHdr := http.Header{
		"Authorization":    {"Bearer caller-token"},
		"Cookie":           {"sid=123"},
		"X-Mesh-Principal": {"spoofed@evil.example"},
		"X-Mesh-Custom":    {"evil"},
		"X-Peer-Id":        {"spoofed-peer"},
		"Content-Type":     {"application/json"},
		"X-Hub-Signature":  {"sha256=ok"},
	}
	SanitizeExternalIngressHeaders(edgeHdr, true)
	for _, mustDrop := range []string{"Authorization", "Cookie", "X-Mesh-Principal", "X-Mesh-Custom", "X-Peer-Id"} {
		if got := edgeHdr.Get(mustDrop); got != "" {
			t.Errorf("stripAuth=true kept %s=%q", mustDrop, got)
		}
	}
	if edgeHdr.Get("Content-Type") != "application/json" || edgeHdr.Get("X-Hub-Signature") != "sha256=ok" {
		t.Errorf("stripAuth=true dropped benign headers: %v", edgeHdr)
	}

	passHdr := http.Header{
		"Authorization":    {"Bearer pair-token"},
		"Cookie":           {"sid=123"},
		"X-Mesh-Principal": {"spoofed@evil.example"},
		"X-Peer-Id":        {"spoofed-peer"},
	}
	SanitizeExternalIngressHeaders(passHdr, false)
	if got := passHdr.Get("Authorization"); got != "Bearer pair-token" {
		t.Errorf("stripAuth=false Authorization = %q, want Bearer pair-token", got)
	}
	for _, mustDrop := range []string{"Cookie", "X-Mesh-Principal", "X-Peer-Id"} {
		if got := passHdr.Get(mustDrop); got != "" {
			t.Errorf("stripAuth=false kept %s=%q", mustDrop, got)
		}
	}
}
