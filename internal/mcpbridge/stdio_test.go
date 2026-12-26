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

package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestResolveWrapSessionToken(t *testing.T) {
	tests := []struct {
		name string
		env  []string
		want string
	}{
		{
			name: "explicit wrap session token",
			env:  []string{"AGENTMESH_SESSION_TOKEN=amw_llm_abc123", "OPENAI_API_KEY=sk-live"},
			want: "amw_llm_abc123",
		},
		{
			name: "antigravity wrap token",
			env:  []string{"AGY_LLM_GATEWAY_API_KEY=amw_llm_agy999"},
			want: "amw_llm_agy999",
		},
		{
			name: "claude wrap token",
			env:  []string{"ANTHROPIC_AUTH_TOKEN=amw_llm_claude1"},
			want: "amw_llm_claude1",
		},
		{
			name: "ignores real provider API keys",
			env:  []string{"OPENAI_API_KEY=sk-real", "ANTHROPIC_AUTH_TOKEN=sk-ant-real", "GEMINI_API_KEY=AIzaReal"},
			want: "",
		},
		{
			name: "ignores proxy capability token",
			env:  []string{"AGENTMESH_SESSION_TOKEN=amw_proxy_nope"},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveWrapSessionToken(tc.env); got != tc.want {
				t.Errorf("ResolveWrapSessionToken() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBridgeRoundTripSSEAndHeaders(t *testing.T) {
	var seenAuth, seenSession, seenProto atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get(api.HeaderMeshAuthentication))
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			seenSession.Store(sid)
		}
		if pv := r.Header.Get("MCP-Protocol-Version"); pv != "" {
			seenProto.Store(pv)
		}

		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-42")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"get_gateway_status\"}]}}\n\n"))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	bridge, err := New(Options{
		Client:      srv.Client(),
		Endpoint:    srv.URL,
		BearerToken: "amw_llm_testtoken",
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"unknown/method","params":{}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := bridge.Run(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if got, _ := seenAuth.Load().(string); got != "Bearer amw_llm_testtoken" {
		t.Errorf("auth header = %q, want Bearer amw_llm_testtoken", got)
	}
	if got, _ := seenSession.Load().(string); got != "sess-42" {
		t.Errorf("Mcp-Session-Id = %q, want sess-42", got)
	}
	if got, _ := seenProto.Load().(string); got != "2025-06-18" {
		t.Errorf("MCP-Protocol-Version = %q, want 2025-06-18", got)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC response lines (notification produces none), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(out.String(), `"get_gateway_status"`) {
		t.Errorf("missing tools/list SSE payload in stdout:\n%s", out.String())
	}
	if !strings.Contains(out.String(), `"code":-32000`) {
		t.Errorf("expected synthesized JSON-RPC error for HTTP 500:\n%s", out.String())
	}
}

func TestBridgeEmitsToolsListChangedOnModeSwitch(t *testing.T) {
	var meshEnabled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`))
		case "tools/list":
			if meshEnabled.Load() {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"get_gateway_status"},{"name":"find_remote_tools"}]}}`))
			} else {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"get_gateway_status"}]}}`))
			}
		}
	}))
	defer srv.Close()

	bridge, err := New(Options{
		Client:        srv.Client(),
		Endpoint:      srv.URL,
		WatchInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- bridge.Run(ctx, inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)

	// 1. Initialize and verify listChanged capability is advertised.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	initLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("reading initialize reply: %v", err)
	}
	if !strings.Contains(initLine, `"listChanged":true`) {
		t.Fatalf("expected capabilities.tools.listChanged=true in initialize reply, got: %s", initLine)
	}

	// 2. Fetch initial public-mode tool list.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`+"\n")
	listLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("reading tools/list reply: %v", err)
	}
	if strings.Contains(listLine, "find_remote_tools") {
		t.Fatalf("unexpected mesh tool in public mode: %s", listLine)
	}

	// 3. Flip daemon into mesh mode; expect live notifications/tools/list_changed.
	meshEnabled.Store(true)

	notifCh := make(chan string, 1)
	go func() {
		line, rErr := reader.ReadString('\n')
		if rErr == nil {
			notifCh <- line
		}
	}()

	select {
	case notif := <-notifCh:
		if !strings.Contains(notif, `"notifications/tools/list_changed"`) {
			t.Fatalf("expected notifications/tools/list_changed, got: %s", notif)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed after mode flip")
	}

	_ = inW.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run() returned unexpected error: %v", err)
	}
}

func TestValidateEndpointURLAndNoRedirectTokenLeak(t *testing.T) {
	if err := ValidateEndpointURL("http://127.0.0.1:8080/mcp"); err != nil {
		t.Errorf("loopback http should be allowed: %v", err)
	}
	if err := ValidateEndpointURL("https://mcp.example.com/mcp"); err != nil {
		t.Errorf("remote https should be allowed: %v", err)
	}
	if err := ValidateEndpointURL("http://mcp.example.com/mcp"); err == nil {
		t.Errorf("remote plaintext http must be rejected")
	}
	if err := ValidateEndpointURL("https://user:pass@mcp.example.com/mcp"); err == nil {
		t.Errorf("inline URL credentials must be rejected")
	}
	if err := ValidateEndpointURL("file:///etc/passwd"); err == nil {
		t.Errorf("non-http(s) scheme must be rejected")
	}

	// Verify 307 redirect does NOT follow or leak X-Mesh-Authentication to target.
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	bridge, err := New(Options{
		Client:      redirector.Client(),
		Endpoint:    redirector.URL,
		BearerToken: "amw_llm_secret_must_not_leak",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var out bytes.Buffer
	if err := bridge.Run(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was contacted (%d hits), leaking bearer token", targetHits.Load())
	}
	if !strings.Contains(out.String(), "307") {
		t.Fatalf("expected 307 error in JSON-RPC reply, got: %s", out.String())
	}
}

func TestBridgeRun_ExitsOnContextCancelWithOpenStdin(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	bridge, err := New(Options{Endpoint: "http://127.0.0.1:1/mcp"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- bridge.Run(ctx, pr, io.Discard)
	}()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge.Run hung on ctx cancel while stdin pipe remained open")
	}
}

func TestBridgeRun_OversizedResponseReturnsJSONRPCError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"blob":"`))
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxStdioLineBytes+128))
		_, _ = w.Write([]byte(`"}}`))
	}))
	defer srv.Close()

	bridge, err := New(Options{
		Client:   srv.Client(),
		Endpoint: srv.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var out bytes.Buffer
	if err := bridge.Run(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var rpc struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &rpc); err != nil {
		t.Fatalf("stdout must be valid JSON-RPC error, got invalid JSON: %v", err)
	}
	if rpc.Error == nil || !strings.Contains(rpc.Error.Message, "exceeds") {
		t.Fatalf("expected oversized response JSON-RPC error, got %+v", rpc)
	}
}

func TestParseSSEPayloads_PropagatesScannerError(t *testing.T) {
	oversized := append([]byte("data: "), bytes.Repeat([]byte("x"), maxStdioLineBytes+10)...)
	if _, err := parseSSEPayloads(oversized); err == nil {
		t.Fatal("expected error for oversized SSE line")
	}
}

func TestToolListFingerprintCoversDefinitions(t *testing.T) {
	payload := func(tools string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":` + tools + `}}`)
	}
	base := `[{"name":"get_gateway_status","description":"Read gateway status","inputSchema":{"type":"object","properties":{"all":{"type":"boolean"}}}}]`
	changedDescription := `[{"name":"get_gateway_status","description":"Read status of the local gateway","inputSchema":{"type":"object","properties":{"all":{"type":"boolean"}}}}]`
	changedSchema := `[{"name":"get_gateway_status","description":"Read gateway status","inputSchema":{"type":"object","properties":{"all":{"type":"boolean"},"verbose":{"type":"boolean"}}}}]`

	fpBase, ok := extractToolListFingerprint(payload(base))
	if !ok {
		t.Fatal("valid tools/list payload reported no fingerprint")
	}
	if fpAgain, ok := extractToolListFingerprint(payload(base)); !ok || fpAgain != fpBase {
		t.Errorf("identical tool list fingerprints differ: %q vs %q", fpBase, fpAgain)
	}
	if fpDesc, ok := extractToolListFingerprint(payload(changedDescription)); !ok || fpDesc == fpBase {
		t.Errorf("description change kept fingerprint %q; want a new one", fpBase)
	}
	if fpSchema, ok := extractToolListFingerprint(payload(changedSchema)); !ok || fpSchema == fpBase {
		t.Errorf("inputSchema change kept fingerprint %q; want a new one", fpBase)
	}

	ordered := `[{"name":"a","description":"A"},{"name":"b","description":"B"}]`
	reordered := `[{"name":"b","description":"B"},{"name":"a","description":"A"}]`
	fpOrdered, ok := extractToolListFingerprint(payload(ordered))
	if !ok {
		t.Fatal("ordered payload reported no fingerprint")
	}
	if fpReordered, ok := extractToolListFingerprint(payload(reordered)); !ok || fpReordered != fpOrdered {
		t.Errorf("tool order changed fingerprint: %q vs %q", fpOrdered, fpReordered)
	}

	if _, ok := extractToolListFingerprint([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); !ok {
		t.Error("empty tool list must still produce a fingerprint")
	}
	if _, ok := extractToolListFingerprint([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601}}`)); ok {
		t.Error("error response must not produce a fingerprint")
	}
}

func TestBridgeEmitsToolsListChangedOnDefinitionChange(t *testing.T) {
	// The tool name stays the same throughout; only the description and input
	// schema change. A client caching the definition needs list_changed.
	var definitionVersion atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`))
		case "tools/list":
			list := `[{"name":"get_gateway_status","description":"Read gateway status","inputSchema":{"type":"object","properties":{"all":{"type":"boolean"}}}}]`
			if definitionVersion.Load() > 0 {
				list = `[{"name":"get_gateway_status","description":"Read gateway status in detail","inputSchema":{"type":"object","properties":{"all":{"type":"boolean"},"verbose":{"type":"boolean"}}}}]`
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":` + list + `}}`))
		}
	}))
	defer srv.Close()

	bridge, err := New(Options{
		Client:        srv.Client(),
		Endpoint:      srv.URL,
		WatchInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- bridge.Run(ctx, inR, outW)
		_ = outW.Close()
	}()
	reader := bufio.NewReader(outR)

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("reading initialize reply: %v", err)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`+"\n")
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("reading tools/list reply: %v", err)
	}

	definitionVersion.Store(1)
	notifCh := make(chan string, 1)
	go func() {
		line, rErr := reader.ReadString('\n')
		if rErr == nil {
			notifCh <- line
		}
	}()
	select {
	case notif := <-notifCh:
		if !strings.Contains(notif, `"notifications/tools/list_changed"`) {
			t.Fatalf("expected notifications/tools/list_changed, got: %s", notif)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed after a tool definition change")
	}

	_ = inW.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run() returned unexpected error: %v", err)
	}
}
