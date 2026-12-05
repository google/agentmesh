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

package node

import (
	"strings"
	"testing"
)

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestBuildWrapEnvWithExtraScrub(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"MALFORMED_ENTRY_WITHOUT_EQUALS",
		"AGENTMESH_API_TOKEN=secret-daemon",
		"AGENTMESH_CUSTOM_SECRET=secret-mesh",
		"OPENAI_API_KEY=sk-openai",
		"CODEX_API_KEY=sk-codex",
		"ANTHROPIC_API_KEY=sk-ant",
		"CLAUDE_CODE_OAUTH_TOKEN=oauth-claude",
		"GEMINI_API_KEY=sk-gem",
		"DEEPSEEK_API_KEY=sk-deepseek",
		"AWS_SECRET_ACCESS_KEY=aws-secret",
		"GITHUB_TOKEN=ghp_secret",
		"NO_PROXY=corp.internal",
	}

	t.Run("codex injects gateway, CODEX_API_KEY, NO_BROWSER and scrubs all secrets", func(t *testing.T) {
		got := envToMap(BuildWrapEnvWithExtraScrub(base, "codex", "http://127.0.0.1:9999", "ws_1", "amw_llm_tok", "amw_proxy_tok", false, []string{"DEEPSEEK_API_KEY"}))
		for _, stripped := range []string{"AGENTMESH_API_TOKEN", "AGENTMESH_CUSTOM_SECRET", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "GEMINI_API_KEY", "DEEPSEEK_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"} {
			if _, ok := got[stripped]; ok {
				t.Errorf("expected %s to be scrubbed, got %q", stripped, got[stripped])
			}
		}
		if got["OPENAI_BASE_URL"] != "http://127.0.0.1:9999/v1" || got["CODEX_API_KEY"] != "amw_llm_tok" || got["NO_BROWSER"] != "1" {
			t.Fatalf("unexpected codex env: %+v", got)
		}
		if !strings.Contains(got["HTTPS_PROXY"], "amw_proxy_tok@127.0.0.1:9999") {
			t.Fatalf("expected HTTPS_PROXY with proxy token, got %q", got["HTTPS_PROXY"])
		}
	})

	t.Run("empty gateway URL scrubs daemon/cloud secrets without wiping ambient provider keys", func(t *testing.T) {
		got := envToMap(BuildWrapEnvWithExtraScrub(base, "claude", "", "ws_1", "", "", false, nil))
		if _, ok := got["AGENTMESH_API_TOKEN"]; ok {
			t.Fatal("AGENTMESH_API_TOKEN must always be scrubbed")
		}
		if _, ok := got["AWS_SECRET_ACCESS_KEY"]; ok {
			t.Fatal("AWS_SECRET_ACCESS_KEY must always be scrubbed")
		}
		if got["ANTHROPIC_API_KEY"] != "sk-ant" {
			t.Fatalf("ambient ANTHROPIC_API_KEY should be preserved when gwURL is empty, got %q", got["ANTHROPIC_API_KEY"])
		}
		if !strings.Contains(got["NO_PROXY"], "corp.internal") || !strings.Contains(got["NO_PROXY"], "127.0.0.1") {
			t.Fatalf("unexpected merged NO_PROXY: %q", got["NO_PROXY"])
		}
	})

	t.Run("MergeLoopbackNoProxy deduplicates case-insensitively", func(t *testing.T) {
		got := MergeLoopbackNoProxy("LOCALHOST, example.com, 127.0.0.1, ")
		if got != "LOCALHOST,example.com,127.0.0.1,::1" {
			t.Fatalf("MergeLoopbackNoProxy = %q", got)
		}
	})
}
