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
	"fmt"
	"runtime"
	"strings"
)

// BuildWrapEnv constructs a scrubbed child environment for a coding agent
// routed through the local LLM gateway. Ambient sidecar/enrollment secrets and
// raw provider API keys are stripped so wrapped or ACP-supervised coding agents
// cannot exfiltrate static daemon tokens or bypass gateway trust-zone routing.
func BuildWrapEnv(baseEnv []string, client, gwURL, sessionID, llmTok, proxyTok string, oauthPassthrough bool) []string {
	return BuildWrapEnvWithExtraScrub(baseEnv, client, gwURL, sessionID, llmTok, proxyTok, oauthPassthrough, nil)
}

// BuildWrapEnvWithExtraScrub is BuildWrapEnv plus an optional list of additional
// operator-configured secret env var names (such as gateway.providers[].api_key_env)
// to scrub from child coding-agent environments.
func BuildWrapEnvWithExtraScrub(baseEnv []string, client, gwURL, sessionID, llmTok, proxyTok string, oauthPassthrough bool, extraScrub []string) []string {
	return buildWrapEnvWithCase(baseEnv, client, gwURL, sessionID, llmTok, proxyTok, oauthPassthrough, extraScrub, runtime.GOOS == "windows")
}

func buildWrapEnvWithCase(baseEnv []string, client, gwURL, sessionID, llmTok, proxyTok string, oauthPassthrough bool, extraScrub []string, caseInsensitive bool) []string {
	normKey := func(k string) string {
		if caseInsensitive {
			return strings.ToUpper(k)
		}
		return k
	}

	// Always scrub daemon/enrollment/cloud/VCS credentials even if gwURL is empty.
	alwaysRemove := map[string]bool{
		"AGENTMESH_API_TOKEN":            true,
		"AGENTMESH_BOOTSTRAP_TOKEN":      true,
		"AGENTMESH_CLIENT_SECRET":        true,
		"AGENTMESH_JWT":                  true,
		"AWS_SECRET_ACCESS_KEY":          true,
		"AWS_SESSION_TOKEN":              true,
		"GOOGLE_APPLICATION_CREDENTIALS": true,
		"GITHUB_TOKEN":                   true,
		"GH_TOKEN":                       true,
		"NPM_TOKEN":                      true,
	}
	for _, k := range extraScrub {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			alwaysRemove[normKey(trimmed)] = true
		}
	}

	// Only strip ambient LLM provider API keys when a local gateway URL + wrap
	// token are actually being injected; otherwise a Unix-socket-only daemon
	// would leave the child with neither ambient keys nor a gateway URL.
	providerRemove := map[string]bool{}
	if gwURL != "" && llmTok != "" {
		providerRemove = map[string]bool{
			"OPENAI_API_KEY":       true,
			"CODEX_API_KEY":        true,
			"ANTHROPIC_API_KEY":    true,
			"ANTHROPIC_AUTH_TOKEN": true,
			"GEMINI_API_KEY":       true,
			"GOOGLE_API_KEY":       true,
			"AZURE_OPENAI_API_KEY": true,
			"OPENROUTER_API_KEY":   true,
			"AIMLAPI_API_KEY":      true,
		}
		if client != "claude" || !oauthPassthrough {
			providerRemove["CLAUDE_CODE_OAUTH_TOKEN"] = true
		}
	}

	set := map[string]string{
		"AGENTMESH_SESSION_ID":    sessionID,
		"AGENTMESH_GATEWAY_URL":   gwURL,
		"AGENTMESH_SESSION_TOKEN": llmTok,
	}

	if gwURL != "" && llmTok != "" {
		switch client {
		case "antigravity":
			set["AGY_LLM_GATEWAY_URL"] = gwURL
			set["AGY_LLM_GATEWAY_API_KEY"] = llmTok
			if lookupEnvKeyWithCase(baseEnv, caseInsensitive, "AGY_LLM_GATEWAY_WIRE_PROTOCOL") == "" {
				set["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = "genai"
			}
		case "claude":
			set["ANTHROPIC_BASE_URL"] = gwURL
			if oauthPassthrough {
				set["ANTHROPIC_CUSTOM_HEADERS"] = "X-Mesh-Authentication: Bearer " + llmTok
			} else {
				set["ANTHROPIC_AUTH_TOKEN"] = llmTok
			}
		case "codex":
			set["OPENAI_BASE_URL"] = gwURL + "/v1"
			set["OPENAI_API_KEY"] = llmTok
			set["CODEX_API_KEY"] = llmTok
			set["NO_BROWSER"] = "1"
		case "gemini":
			set["GOOGLE_GEMINI_BASE_URL"] = gwURL
			set["GEMINI_API_KEY"] = llmTok
		default:
			set["OPENAI_BASE_URL"] = gwURL + "/v1"
			set["OPENAI_API_KEY"] = llmTok
			set["CODEX_API_KEY"] = llmTok
			set["ANTHROPIC_BASE_URL"] = gwURL
			set["ANTHROPIC_AUTH_TOKEN"] = llmTok
			set["GOOGLE_GEMINI_BASE_URL"] = gwURL
			set["GEMINI_API_KEY"] = llmTok
		}
	}

	if proxyTok != "" && gwURL != "" {
		proxyScheme := "http"
		var hostPort string
		if strings.HasPrefix(gwURL, "https://") {
			proxyScheme = "https"
			hostPort = strings.TrimPrefix(gwURL, "https://")
		} else {
			hostPort = strings.TrimPrefix(gwURL, "http://")
		}
		proxyURL := fmt.Sprintf("%s://agentmesh:%s@%s", proxyScheme, proxyTok, hostPort)
		set["HTTP_PROXY"] = proxyURL
		set["HTTPS_PROXY"] = proxyURL
		set["http_proxy"] = proxyURL
		set["https_proxy"] = proxyURL
		set["NO_PROXY"] = "127.0.0.1,localhost,::1"
		set["no_proxy"] = "127.0.0.1,localhost,::1"
	} else {
		existingNoProxy := lookupEnvKeyWithCase(baseEnv, caseInsensitive, "NO_PROXY", "no_proxy")
		mergedNoProxy := MergeLoopbackNoProxy(existingNoProxy)
		set["NO_PROXY"] = mergedNoProxy
		set["no_proxy"] = mergedNoProxy
	}

	replacedKeys := make(map[string]bool, len(set))
	for k := range set {
		replacedKeys[normKey(k)] = true
	}

	out := make([]string, 0, len(baseEnv)+len(set))
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		nk := normKey(k)
		if replacedKeys[nk] {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(k), "AGENTMESH_") {
			continue
		}
		if alwaysRemove[nk] || providerRemove[nk] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range set {
		if caseInsensitive && k != strings.ToUpper(k) {
			// On Windows, env keys are case-insensitive; avoid emitting duplicate
			// lowercase http_proxy/https_proxy/no_proxy entries alongside uppercase ones.
			if _, hasUpper := set[strings.ToUpper(k)]; hasUpper {
				continue
			}
		}
		out = append(out, k+"="+v)
	}
	return out
}

func lookupEnvKeyWithCase(env []string, caseInsensitive bool, keys ...string) string {
	for _, want := range keys {
		for _, kv := range env {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || strings.TrimSpace(v) == "" {
				continue
			}
			if (caseInsensitive && strings.EqualFold(k, want)) || k == want {
				return v
			}
		}
	}
	return ""
}

// MergeLoopbackNoProxy ensures loopback addresses bypass any ambient HTTP(S)_PROXY.
func MergeLoopbackNoProxy(existing string) string {
	required := []string{"127.0.0.1", "localhost", "::1"}
	seen := make(map[string]bool)
	var parts []string
	for _, item := range strings.Split(existing, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		lower := strings.ToLower(item)
		if !seen[lower] {
			seen[lower] = true
			parts = append(parts, item)
		}
	}
	for _, req := range required {
		if !seen[req] {
			parts = append(parts, req)
		}
	}
	return strings.Join(parts, ",")
}
