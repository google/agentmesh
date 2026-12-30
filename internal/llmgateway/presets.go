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
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
)

// BuiltinPresets returns zero-config provider definitions for the standard
// coding-agent LLM ecosystems. Environment keys are referenced by env-var name
// (never copied to disk). When no API key env var is set for Anthropic, OpenAI,
// or Gemini, a public OAuth/subscription passthrough preset is offered so
// Claude Max, ChatGPT Plus, and Google login users work out of the box.
func BuiltinPresets(ctx context.Context, includeOllamaProbe bool) []api.GatewayProviderConfig {
	var out []api.GatewayProviderConfig

	anthropicAuth := api.GatewayAuthPassthrough
	anthropicEnv := ""
	if strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")) != "" {
		anthropicAuth = api.GatewayAuthAPIKey
		anthropicEnv = "ANTHROPIC_API_KEY"
	}
	out = append(out, api.GatewayProviderConfig{
		Name:      "anthropic",
		Protocol:  api.GatewayProtocolAnthropic,
		Backend:   api.GatewayBackendDirect,
		TrustZone: api.TrustZonePublic,
		BaseURL:   "https://api.anthropic.com",
		Auth:      anthropicAuth,
		APIKeyEnv: anthropicEnv,
		Models:    []string{"claude-*"},
	})

	openaiAuth := api.GatewayAuthPassthrough
	openaiEnv := ""
	if strings.TrimSpace(os.Getenv("OPENAI_API_KEY")) != "" {
		openaiAuth = api.GatewayAuthAPIKey
		openaiEnv = "OPENAI_API_KEY"
	}
	out = append(out, api.GatewayProviderConfig{
		Name:      "openai",
		Protocol:  api.GatewayProtocolOpenAIResponses,
		Backend:   api.GatewayBackendDirect,
		TrustZone: api.TrustZonePublic,
		BaseURL:   "https://api.openai.com",
		Auth:      openaiAuth,
		APIKeyEnv: openaiEnv,
		Models:    []string{"gpt-*", "o1*", "o3*", "o4*", "codex-*"},
	})

	geminiAuth := api.GatewayAuthPassthrough
	geminiEnv := ""
	if strings.TrimSpace(os.Getenv("GEMINI_API_KEY")) != "" {
		geminiAuth = api.GatewayAuthAPIKey
		geminiEnv = "GEMINI_API_KEY"
	} else if strings.TrimSpace(os.Getenv("GOOGLE_API_KEY")) != "" {
		geminiAuth = api.GatewayAuthAPIKey
		geminiEnv = "GOOGLE_API_KEY"
	}
	out = append(out, api.GatewayProviderConfig{
		Name:      "gemini",
		Protocol:  api.GatewayProtocolGemini,
		Backend:   api.GatewayBackendDirect,
		TrustZone: api.TrustZonePublic,
		BaseURL:   "https://generativelanguage.googleapis.com",
		Auth:      geminiAuth,
		APIKeyEnv: geminiEnv,
		Models:    []string{"gemini-*", "gemma-*"},
	})

	if strings.TrimSpace(os.Getenv("OPENROUTER_API_KEY")) != "" {
		out = append(out, api.GatewayProviderConfig{
			Name:           "openrouter",
			Protocol:       api.GatewayProtocolOpenAIChat,
			Backend:        api.GatewayBackendDirect,
			TrustZone:      api.TrustZonePublic,
			BaseURL:        "https://openrouter.ai/api",
			Auth:           api.GatewayAuthAPIKey,
			APIKeyEnv:      "OPENROUTER_API_KEY",
			DiscoverModels: true,
		})
	}

	if strings.TrimSpace(os.Getenv("AIMLAPI_API_KEY")) != "" {
		out = append(out, api.GatewayProviderConfig{
			Name:           "aimlapi",
			Protocol:       api.GatewayProtocolOpenAIChat,
			Backend:        api.GatewayBackendDirect,
			TrustZone:      api.TrustZonePublic,
			BaseURL:        "https://api.aimlapi.com",
			Auth:           api.GatewayAuthAPIKey,
			APIKeyEnv:      "AIMLAPI_API_KEY",
			DiscoverModels: true,
		})
	}

	if includeOllamaProbe && probeLoopbackEndpoint(ctx, "http://127.0.0.1:11434/v1/models") {
		out = append(out, api.GatewayProviderConfig{
			Name:           "ollama",
			Protocol:       api.GatewayProtocolOpenAIChat,
			Backend:        api.GatewayBackendDirect,
			TrustZone:      api.TrustZoneOnDevice,
			BaseURL:        "http://127.0.0.1:11434",
			Auth:           api.GatewayAuthNone,
			DiscoverModels: true,
		})
	}

	return out
}

func probeLoopbackEndpoint(ctx context.Context, rawURL string) bool {
	pCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	resp, err := (&http.Client{Timeout: 400 * time.Millisecond}).Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
