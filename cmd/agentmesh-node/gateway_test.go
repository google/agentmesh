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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
)

func envSliceToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestBuildWrapEnv(t *testing.T) {
	base := []string{"PATH=/usr/bin", "ANTHROPIC_API_KEY=sk-ant-secret", "GOOGLE_API_KEY=g-secret"}

	t.Run("claude default strips ANTHROPIC_API_KEY and sets ANTHROPIC_AUTH_TOKEN", func(t *testing.T) {
		got := envSliceToMap(buildWrapEnv(base, "claude", "http://127.0.0.1:8080", "ws_1", "amw_llm_abc", "", false))
		if _, exists := got["ANTHROPIC_API_KEY"]; exists {
			t.Errorf("ANTHROPIC_API_KEY must be removed for claude")
		}
		if got["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8080" {
			t.Errorf("ANTHROPIC_BASE_URL = %q", got["ANTHROPIC_BASE_URL"])
		}
		if got["ANTHROPIC_AUTH_TOKEN"] != "amw_llm_abc" {
			t.Errorf("ANTHROPIC_AUTH_TOKEN = %q", got["ANTHROPIC_AUTH_TOKEN"])
		}
		if got["HTTP_PROXY"] != "" {
			t.Errorf("HTTP_PROXY must not be set without proxy token")
		}
	})

	t.Run("claude oauth-passthrough uses ANTHROPIC_CUSTOM_HEADERS", func(t *testing.T) {
		got := envSliceToMap(buildWrapEnv(base, "claude", "http://127.0.0.1:8080", "ws_1", "amw_llm_abc", "", true))
		if got["ANTHROPIC_AUTH_TOKEN"] != "" {
			t.Errorf("ANTHROPIC_AUTH_TOKEN must be unset in oauth-passthrough mode")
		}
		if got["ANTHROPIC_CUSTOM_HEADERS"] != "X-Mesh-Authentication: Bearer amw_llm_abc" {
			t.Errorf("ANTHROPIC_CUSTOM_HEADERS = %q", got["ANTHROPIC_CUSTOM_HEADERS"])
		}
	})

	t.Run("codex with proxy-all uses distinct llm and proxy tokens", func(t *testing.T) {
		got := envSliceToMap(buildWrapEnv(base, "codex", "http://127.0.0.1:8080", "ws_2", "amw_llm_111", "amw_proxy_222", false))
		if got["OPENAI_BASE_URL"] != "http://127.0.0.1:8080/v1" {
			t.Errorf("OPENAI_BASE_URL = %q", got["OPENAI_BASE_URL"])
		}
		if got["OPENAI_API_KEY"] != "amw_llm_111" {
			t.Errorf("OPENAI_API_KEY = %q", got["OPENAI_API_KEY"])
		}
		if got["HTTPS_PROXY"] != "http://agentmesh:amw_proxy_222@127.0.0.1:8080" {
			t.Errorf("HTTPS_PROXY = %q", got["HTTPS_PROXY"])
		}
		if !strings.Contains(got["NO_PROXY"], "127.0.0.1") {
			t.Errorf("NO_PROXY = %q", got["NO_PROXY"])
		}
	})

	t.Run("gemini strips GOOGLE_API_KEY and sets GOOGLE_GEMINI_BASE_URL", func(t *testing.T) {
		got := envSliceToMap(buildWrapEnv(base, "gemini", "http://127.0.0.1:8080", "ws_3", "amw_llm_333", "", false))
		if _, exists := got["GOOGLE_API_KEY"]; exists {
			t.Errorf("GOOGLE_API_KEY must be removed for gemini")
		}
		if got["GOOGLE_GEMINI_BASE_URL"] != "http://127.0.0.1:8080" {
			t.Errorf("GOOGLE_GEMINI_BASE_URL = %q", got["GOOGLE_GEMINI_BASE_URL"])
		}
		if got["GEMINI_API_KEY"] != "amw_llm_333" {
			t.Errorf("GEMINI_API_KEY = %q", got["GEMINI_API_KEY"])
		}
	})

	t.Run("antigravity sets AGY_LLM_GATEWAY env vars and preserves custom wire protocol", func(t *testing.T) {
		got := envSliceToMap(buildWrapEnv(base, "antigravity", "http://127.0.0.1:8080", "ws_5", "amw_llm_555", "", false))
		if got["AGY_LLM_GATEWAY_URL"] != "http://127.0.0.1:8080" {
			t.Errorf("AGY_LLM_GATEWAY_URL = %q", got["AGY_LLM_GATEWAY_URL"])
		}
		if got["AGY_LLM_GATEWAY_API_KEY"] != "amw_llm_555" {
			t.Errorf("AGY_LLM_GATEWAY_API_KEY = %q", got["AGY_LLM_GATEWAY_API_KEY"])
		}
		if got["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] != "genai" {
			t.Errorf("AGY_LLM_GATEWAY_WIRE_PROTOCOL = %q, want genai", got["AGY_LLM_GATEWAY_WIRE_PROTOCOL"])
		}
		custom := envSliceToMap(buildWrapEnv(append([]string{"AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai"}, base...), "antigravity", "http://127.0.0.1:8080", "ws_6", "amw_llm_666", "", false))
		if custom["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] != "openai" {
			t.Errorf("custom AGY_LLM_GATEWAY_WIRE_PROTOCOL = %q, want openai", custom["AGY_LLM_GATEWAY_WIRE_PROTOCOL"])
		}
	})

	t.Run("extraScrubEnvFromConfig scrubs custom gateway provider api_key_env", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "agentmesh-node.yaml")
		cfgYAML := "gateway:\n  providers:\n    - name: deepseek\n      protocol: openai-chat\n      base_url: https://api.deepseek.com/v1\n      api_key_env: DEEPSEEK_CUSTOM_KEY\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		extra := extraScrubEnvFromConfig(cfgPath, nil)
		customBase := append([]string{"DEEPSEEK_CUSTOM_KEY=sk-deep-secret"}, base...)
		got := envSliceToMap(buildWrapEnvWithExtraScrub(customBase, "claude", "http://127.0.0.1:8080", "ws_7", "amw_llm_777", "", false, extra))
		if _, exists := got["DEEPSEEK_CUSTOM_KEY"]; exists {
			t.Fatalf("custom api_key_env DEEPSEEK_CUSTOM_KEY must be scrubbed")
		}
	})

	t.Run("preserves existing NO_PROXY and adds loopback hosts", func(t *testing.T) {
		corpBase := append([]string{"HTTP_PROXY=http://corp-proxy:3128", "NO_PROXY=.corp.example,10.0.0.0/8"}, base...)
		got := envSliceToMap(buildWrapEnv(corpBase, "claude", "http://127.0.0.1:8080", "ws_4", "amw_llm_444", "", false))
		for _, want := range []string{".corp.example", "10.0.0.0/8", "127.0.0.1", "localhost", "::1"} {
			if !strings.Contains(got["NO_PROXY"], want) {
				t.Errorf("NO_PROXY = %q, want %q", got["NO_PROXY"], want)
			}
		}
	})

	t.Run("scrubs sidecar tokens and cross-provider API keys and injects session token", func(t *testing.T) {
		dirty := []string{
			"PATH=/usr/bin",
			"AGENTMESH_API_TOKEN=static-daemon-secret",
			"AGENTMESH_BOOTSTRAP_TOKEN=boot-secret",
			"AGENTMESH_CLIENT_SECRET=oidc-secret",
			"AGENTMESH_JWT=jwt-secret",
			"OPENAI_API_KEY=sk-openai-ambient",
			"ANTHROPIC_API_KEY=sk-ant-ambient",
			"GEMINI_API_KEY=gem-ambient",
			"GOOGLE_API_KEY=goog-ambient",
			"AZURE_OPENAI_API_KEY=az-ambient",
		}
		got := envSliceToMap(buildWrapEnv(dirty, "claude", "http://127.0.0.1:8080", "ws_sec", "amw_llm_sec", "", false))
		for _, scrubbed := range []string{
			"AGENTMESH_API_TOKEN",
			"AGENTMESH_BOOTSTRAP_TOKEN",
			"AGENTMESH_CLIENT_SECRET",
			"AGENTMESH_JWT",
			"OPENAI_API_KEY",
			"ANTHROPIC_API_KEY",
			"GEMINI_API_KEY",
			"GOOGLE_API_KEY",
			"AZURE_OPENAI_API_KEY",
		} {
			if _, exists := got[scrubbed]; exists {
				t.Errorf("sensitive env var %q leaked into wrapped claude process", scrubbed)
			}
		}
		if got["AGENTMESH_SESSION_TOKEN"] != "amw_llm_sec" {
			t.Errorf("AGENTMESH_SESSION_TOKEN = %q, want amw_llm_sec", got["AGENTMESH_SESSION_TOKEN"])
		}
	})
}

func TestResolveWrapModeFlagsAndHelpers(t *testing.T) {
	m, err := resolveWrapModeFlags("", true, false, false, false)
	if err != nil || m != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("-m got (%v, %v)", m, err)
	}
	if _, err := resolveWrapModeFlags("public", true, false, false, false); err == nil {
		t.Fatalf("expected error for conflicting mode flags")
	}

	p, mod := splitProviderModel("gemini:gemini-2.5-pro")
	if p != "gemini" || mod != "gemini-2.5-pro" {
		t.Fatalf("splitProviderModel got (%q, %q)", p, mod)
	}
	p, mod = splitProviderModel("mesh/qwen3")
	if p != "mesh" || mod != "qwen3" {
		t.Fatalf("splitProviderModel slash got (%q, %q)", p, mod)
	}
	if got := detectClientName("/usr/local/bin/claude"); got != "claude" {
		t.Fatalf("detectClientName = %q", got)
	}
}

func TestEnsureClaudeStatusLinePreservesExistingSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, []byte(`{"theme":"dark","customFlag":true}`), 0600); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	updated, err := ensureClaudeStatusLine(path)
	if err != nil || !updated {
		t.Fatalf("ensureClaudeStatusLine = (%v, %v), want (true, nil)", updated, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if doc["theme"] != "dark" || doc["customFlag"] != true {
		t.Fatalf("existing settings were clobbered: %+v", doc)
	}
	if _, ok := doc["statusLine"]; !ok {
		t.Fatalf("statusLine missing: %+v", doc)
	}
	// Second run must be a no-op.
	updated, err = ensureClaudeStatusLine(path)
	if err != nil || updated {
		t.Fatalf("second ensureClaudeStatusLine = (%v, %v), want (false, nil)", updated, err)
	}
}

// TestCLIWrapEnvHelper acts as a portable wrapped child process when
// GO_CLI_WRAP_ENV_CHECK=1 is set, verifying gateway env injection on all OSes.
func TestCLIWrapEnvHelper(t *testing.T) {
	if os.Getenv("GO_CLI_WRAP_ENV_CHECK") != "1" {
		return
	}
	if os.Getenv("OPENAI_API_KEY") == "" || os.Getenv("AGENTMESH_GATEWAY_URL") == "" {
		t.Fatalf("missing injected gateway env vars: OPENAI_API_KEY=%q AGENTMESH_GATEWAY_URL=%q",
			os.Getenv("OPENAI_API_KEY"), os.Getenv("AGENTMESH_GATEWAY_URL"))
	}
}

func TestCLIGatewayCommandsAgainstLiveRuntime(t *testing.T) {
	t.Setenv("TEST_CLI_KEY", "cli-upstream-key")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-cli-1",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4.1-mini",
			"choices": []map[string]any{
				{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "ok"}},
			},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
		})
	}))
	t.Cleanup(upstream.Close)

	dir, err := os.MkdirTemp("", "amcli-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	rt, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{
		DataDir: dir,
		HomeDir: dir,
		NodeConfig: &node.NodeConfigComplete{
			Gateway: api.GatewayConfig{
				Mode: "public",
				Providers: []api.GatewayProviderConfig{
					{
						Name:         "openai",
						Protocol:     api.GatewayProtocolOpenAIChat,
						TrustZone:    api.TrustZonePublic,
						BaseURL:      upstream.URL + "/v1",
						APIKeyEnv:    "TEST_CLI_KEY",
						DefaultModel: "gpt-4.1-mini",
						Models:       []string{"gpt-4.1-mini"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	opSock := filepath.Join(dir, node.DefaultOperatorSocketName)
	agentSrv, opSrv, err := node.StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, "test-static-token", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = agentSrv.Shutdown(ctx)
		if opSrv != nil {
			_ = opSrv.Shutdown(ctx)
		}
	})

	origDataDir, origOpSock := dataDirFlag, operatorSocketPathFlag
	t.Cleanup(func() { dataDirFlag, operatorSocketPathFlag = origDataDir, origOpSock })
	dataDirFlag = dir
	operatorSocketPathFlag = opSock

	// 1. `mode` prints PUBLIC status.
	var out bytes.Buffer
	modeCmd := newModeCmd()
	modeCmd.SetOut(&out)
	modeCmd.SetArgs(nil)
	if err := modeCmd.Execute(); err != nil {
		t.Fatalf("mode status: %v", err)
	}
	if !strings.Contains(out.String(), "PUBLIC") {
		t.Fatalf("mode output = %q, want PUBLIC", out.String())
	}

	// 2. `mode offline` switches mode; `mode public` restores it.
	out.Reset()
	modeCmd = newModeCmd()
	modeCmd.SetOut(&out)
	modeCmd.SetArgs([]string{"airgap"})
	if err := modeCmd.Execute(); err != nil {
		t.Fatalf("mode airgap: %v", err)
	}
	if !strings.Contains(out.String(), "OFFLINE") {
		t.Fatalf("mode airgap output = %q, want OFFLINE", out.String())
	}

	out.Reset()
	modeCmd = newModeCmd()
	modeCmd.SetOut(&out)
	modeCmd.SetArgs([]string{"public"})
	if err := modeCmd.Execute(); err != nil {
		t.Fatalf("mode public: %v", err)
	}

	// 3. `use openai:gpt-4.1-mini` pins provider, `use auto` clears.
	out.Reset()
	useCmd := newUseCmd()
	useCmd.SetOut(&out)
	useCmd.SetArgs([]string{"openai:gpt-4.1-mini"})
	if err := useCmd.Execute(); err != nil {
		t.Fatalf("use pin: %v", err)
	}
	if !strings.Contains(out.String(), "openai:gpt-4.1-mini") {
		t.Fatalf("use output = %q, want openai:gpt-4.1-mini", out.String())
	}

	out.Reset()
	useCmd = newUseCmd()
	useCmd.SetOut(&out)
	useCmd.SetArgs([]string{"auto"})
	if err := useCmd.Execute(); err != nil {
		t.Fatalf("use auto: %v", err)
	}

	// 4. `wrap -- <child>` launches child with amw_llm_ token and injected gateway env vars.
	var wrapErrBuf bytes.Buffer
	wrapCmd := newWrapCmd()
	wrapCmd.SetErr(&wrapErrBuf)
	t.Setenv("GO_CLI_WRAP_ENV_CHECK", "1")
	wrapCmd.SetArgs([]string{"-p", "--", os.Args[0], "-test.run=^TestCLIWrapEnvHelper$"})
	if err := wrapCmd.Execute(); err != nil {
		t.Fatalf("wrap child: %v (stderr=%s)", err, wrapErrBuf.String())
	}
	if !strings.Contains(wrapErrBuf.String(), "[Agent Mesh: PUBLIC]") {
		t.Fatalf("expected launch banner in stderr, got %q", wrapErrBuf.String())
	}

	// 5. `ui --no-open` mints authenticated dashboard URL.
	out.Reset()
	uiCmd := newUICmd()
	uiCmd.SetOut(&out)
	uiCmd.SetArgs([]string{"--no-open"})
	if err := uiCmd.Execute(); err != nil {
		t.Fatalf("ui --no-open: %v", err)
	}
	if !strings.Contains(out.String(), "?op_token=") {
		t.Fatalf("ui output = %q, want ?op_token=", out.String())
	}

	// 6. `statusline --prompt` outputs compact badge.
	out.Reset()
	slCmd := newStatuslineCmd()
	slCmd.SetOut(&out)
	slCmd.SetArgs([]string{"--prompt"})
	if err := slCmd.Execute(); err != nil {
		t.Fatalf("statusline --prompt: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[PUB]" {
		t.Fatalf("statusline --prompt = %q, want [PUB]", out.String())
	}

	// 6b. `statusline` inside a wrapped agent uses agent-plane session endpoint
	// (does NOT touch operator.sock, so Claude Code statusLine works on Linux).
	sessResp, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude",
		Mode:   api.GatewayMode_GATEWAY_MODE_PUBLIC,
	})
	if err != nil {
		t.Fatalf("CreateWrapSession: %v", err)
	}
	t.Setenv("AGENTMESH_GATEWAY_URL", "http://"+rt.BoundHTTPAddr)
	t.Setenv("AGENTMESH_SESSION_TOKEN", sessResp.GetLlmToken())
	t.Setenv("AGENTMESH_SESSION_ID", sessResp.GetSessionId())
	operatorSocketPathFlag = filepath.Join(dir, "nonexistent-operator.sock")
	out.Reset()
	slSessCmd := newStatuslineCmd()
	slSessCmd.SetOut(&out)
	slSessCmd.SetArgs([]string{"--prompt"})
	if err := slSessCmd.Execute(); err != nil {
		t.Fatalf("statusline via session endpoint: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[PUB]" {
		t.Fatalf("statusline via session endpoint = %q, want [PUB]", out.String())
	}
	operatorSocketPathFlag = opSock

	// 7. `usage` outputs summary cleanly.
	out.Reset()
	usageCmd := newUsageCmd()
	usageCmd.SetOut(&out)
	if err := usageCmd.Execute(); err != nil {
		t.Fatalf("usage: %v", err)
	}
	if !strings.Contains(out.String(), "Summary") {
		t.Fatalf("usage output = %q", out.String())
	}

	// 8. `shell-init` outputs wrapper functions.
	out.Reset()
	shCmd := newShellInitCmd()
	shCmd.SetOut(&out)
	if err := shCmd.Execute(); err != nil {
		t.Fatalf("shell-init: %v", err)
	}
	if !strings.Contains(out.String(), "claude() { agentmesh-node wrap") {
		t.Fatalf("shell-init output = %q", out.String())
	}
}

func TestManagedPolicyCLIGuards(t *testing.T) {
	mp := &api.ManagedPolicy{
		ControlPlaneURL:  "https://corp.example.com",
		ForbidMeshDetach: true,
	}
	if err := checkManagedControlPlane(mp, "https://corp.example.com:443/"); err != nil {
		t.Fatalf("expected mandated control plane to pass: %v", err)
	}
	if err := checkManagedControlPlane(mp, "https://rogue.example.com"); err == nil {
		t.Fatalf("expected rogue control plane to be rejected")
	}
	if err := checkManagedResetAllowed(mp); err == nil {
		t.Fatalf("expected reset to be rejected when forbid_mesh_detach is true")
	}
	if err := checkManagedMeshSwitchAllowed(mp, "https://corp.example.com", "https://other.example.com"); err == nil {
		t.Fatalf("expected mesh switch to be rejected")
	}
	if err := checkManagedMeshSwitchAllowed(&api.ManagedPolicy{ForbidMeshDetach: true}, "https://corp.example.com", "https://other.example.com"); err == nil {
		t.Fatalf("expected mesh switch to be rejected under forbid_mesh_detach alone")
	}
	if err := checkManagedResetAllowed(nil); err != nil {
		t.Fatalf("expected nil managed policy to allow reset: %v", err)
	}
	if err := checkManagedStateImportAllowed(mp, "", "https://corp.example.com"); err != nil {
		t.Fatalf("expected matching import control plane to pass: %v", err)
	}
	if err := checkManagedStateImportAllowed(mp, "", "https://rogue.example.com"); err == nil {
		t.Fatalf("expected rogue import control plane to be rejected")
	}
	if err := checkManagedStateImportAllowed(&api.ManagedPolicy{ForbidMeshDetach: true}, "https://corp.example.com", "https://other.example.com"); err == nil {
		t.Fatalf("expected import mesh switch to be rejected under forbid_mesh_detach")
	}
	if err := checkManagedStateImportAllowed(nil, "https://corp.example.com", "https://other.example.com"); err != nil {
		t.Fatalf("expected nil managed policy to allow import: %v", err)
	}
}

func TestBuildMCPBridgeTransportSecurity(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, daemonTokenFile), []byte("local-secret-token\n"), 0600); err != nil {
		t.Fatalf("write api-token: %v", err)
	}
	t.Setenv("AGENTMESH_API_TOKEN", "")
	t.Setenv("AGENTMESH_SESSION_TOKEN", "amw_llm_local_wrap_tok")

	// 1. Remote plaintext HTTP MUST fail closed.
	if _, _, _, err := buildMCPBridgeTransport("http://remote.example.com/mcp", "", dataDir, ""); err == nil {
		t.Fatalf("expected remote plaintext HTTP endpoint to fail")
	}

	// 2. Remote HTTPS MUST NOT auto-load local api-token or wrap token.
	_, ep, tok, err := buildMCPBridgeTransport("https://remote.example.com/mcp", "", dataDir, "")
	if err != nil {
		t.Fatalf("remote HTTPS failed: %v", err)
	}
	if ep != "https://remote.example.com/mcp" || tok != "" {
		t.Fatalf("remote HTTPS leaked local credential: ep=%q tok=%q", ep, tok)
	}

	// 3. Loopback target loads wrap token (or falls back to local api-token when unset).
	_, _, tokLoop, err := buildMCPBridgeTransport("http://127.0.0.1:8080/mcp", "", dataDir, "")
	if err != nil {
		t.Fatalf("loopback HTTP failed: %v", err)
	}
	if tokLoop != "amw_llm_local_wrap_tok" {
		t.Fatalf("loopback wrap token = %q, want amw_llm_local_wrap_tok", tokLoop)
	}
	t.Setenv("AGENTMESH_SESSION_TOKEN", "")
	_, _, tokFile, err := buildMCPBridgeTransport("http://127.0.0.1:8080/mcp", "", dataDir, "")
	if err != nil {
		t.Fatalf("loopback HTTP with file token failed: %v", err)
	}
	if tokFile != "local-secret-token" {
		t.Fatalf("loopback api-token = %q, want local-secret-token", tokFile)
	}
}

func TestValidateLocalDashboardURL(t *testing.T) {
	if _, err := validateLocalDashboardURL("http://127.0.0.1:8080/ui?op_token=abc"); err != nil {
		t.Fatalf("expected valid loopback URL: %v", err)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "https://attacker.example/ui", "http://127.0.0.1:8080/ui,evil"} {
		if _, err := validateLocalDashboardURL(bad); err == nil {
			t.Errorf("validateLocalDashboardURL(%q) succeeded, want error", bad)
		}
	}
}

func TestBuildServiceConfigPreservesSymlinkPath(t *testing.T) {
	root := t.TempDir()
	cellarBin := filepath.Join(root, "Cellar", "agentmesh", "0.4.0", "bin", "agentmesh-node")
	if err := os.MkdirAll(filepath.Dir(cellarBin), 0o755); err != nil {
		t.Fatalf("MkdirAll cellar: %v", err)
	}
	if err := os.WriteFile(cellarBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("WriteFile cellarBin: %v", err)
	}
	symlinkBin := filepath.Join(root, "bin", "agentmesh-node")
	if err := os.MkdirAll(filepath.Dir(symlinkBin), 0o755); err != nil {
		t.Fatalf("MkdirAll bin: %v", err)
	}
	if err := os.Symlink(cellarBin, symlinkBin); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	origExe := serviceExecutablePath
	origDataDir := dataDirFlag
	origConfigFile := configFile
	serviceExecutablePath = func() (string, error) { return symlinkBin, nil }
	dataDirFlag = filepath.Join(root, "data")
	configFile = ""
	t.Cleanup(func() {
		serviceExecutablePath = origExe
		dataDirFlag = origDataDir
		configFile = origConfigFile
	})

	cfg, err := buildServiceConfig("", "")
	if err != nil {
		t.Fatalf("buildServiceConfig: %v", err)
	}
	if cfg.BinaryPath != symlinkBin {
		t.Fatalf("BinaryPath = %q, want preserved symlink path %q", cfg.BinaryPath, symlinkBin)
	}
}

func TestGatewayBaseURLFromStatus(t *testing.T) {
	if _, err := gatewayBaseURLFromStatus(&api.GatewayStatusResponse{}); err == nil {
		t.Fatal("expected empty UiUrl to return error")
	}
	got, err := gatewayBaseURLFromStatus(&api.GatewayStatusResponse{UiUrl: "http://127.0.0.1:9999/ui"})
	if err != nil {
		t.Fatalf("gatewayBaseURLFromStatus: %v", err)
	}
	if got != "http://127.0.0.1:9999" {
		t.Fatalf("got %q, want http://127.0.0.1:9999", got)
	}
}

func TestSessionProtoJSONDoesNotFollowRedirects(t *testing.T) {
	leaked := false
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(api.HeaderMeshAuthentication) != "" {
			leaked = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer sinkSrv.Close()

	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sinkSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer gwSrv.Close()

	var st api.GatewayStatusResponse
	err := sessionProtoJSON(context.Background(), gwSrv.URL, "amw_llm_secret", "/gateway/session-status", &st, 2*time.Second)
	if err == nil {
		t.Fatal("expected 307 redirect to return an error")
	}
	if leaked {
		t.Fatal("sessionProtoJSON followed redirect and leaked X-Mesh-Authentication")
	}
}
