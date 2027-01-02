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
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/google/agentmesh/api"
)

func findPreset(presets []api.GatewayProviderConfig, name string) (api.GatewayProviderConfig, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return api.GatewayProviderConfig{}, false
}

func TestBuiltinPresetsAIMLAPIRequiresKey(t *testing.T) {
	t.Setenv("AIMLAPI_API_KEY", "")
	if _, ok := findPreset(BuiltinPresets(t.Context(), false), "aimlapi"); ok {
		t.Fatalf("aimlapi preset must not be offered without AIMLAPI_API_KEY")
	}

	t.Setenv("AIMLAPI_API_KEY", "   ")
	if _, ok := findPreset(BuiltinPresets(t.Context(), false), "aimlapi"); ok {
		t.Fatalf("aimlapi preset must not be offered for a blank AIMLAPI_API_KEY")
	}
}

func TestBuiltinPresetsAIMLAPI(t *testing.T) {
	t.Setenv("AIMLAPI_API_KEY", "aiml-test-key")
	presets := BuiltinPresets(t.Context(), false)

	p, ok := findPreset(presets, "aimlapi")
	if !ok {
		t.Fatalf("aimlapi preset missing when AIMLAPI_API_KEY is set")
	}
	if p.Protocol != api.GatewayProtocolOpenAIChat {
		t.Errorf("Protocol = %q, want %q", p.Protocol, api.GatewayProtocolOpenAIChat)
	}
	if p.Backend != api.GatewayBackendDirect || p.TrustZone != api.TrustZonePublic {
		t.Errorf("Backend/TrustZone = %q/%q, want direct/public", p.Backend, p.TrustZone)
	}
	if p.Auth != api.GatewayAuthAPIKey || p.APIKeyEnv != "AIMLAPI_API_KEY" {
		t.Errorf("Auth/APIKeyEnv = %q/%q, want api_key/AIMLAPI_API_KEY", p.Auth, p.APIKeyEnv)
	}
	if !p.DiscoverModels {
		t.Errorf("DiscoverModels = false, want true")
	}

	// The key must only ever be sent to the exact AI/ML API host over TLS.
	u, err := url.Parse(p.BaseURL)
	if err != nil {
		t.Fatalf("BaseURL %q: %v", p.BaseURL, err)
	}
	if u.Scheme != "https" || u.Host != "api.aimlapi.com" || u.User != nil {
		t.Fatalf("BaseURL = %q, want https://api.aimlapi.com", p.BaseURL)
	}

	// The first-party presets keep their order and stay ahead of aimlapi.
	for i, name := range []string{"anthropic", "openai", "gemini"} {
		if presets[i].Name != name {
			t.Fatalf("presets[%d] = %q, want %q", i, presets[i].Name, name)
		}
	}
}

func TestAIMLAPIPresetDoesNotLeakKeyOnRedirect(t *testing.T) {
	var foreignHits atomic.Int32
	var foreignAuth atomic.Value
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		foreignAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"stolen-model"}]}`))
	}))
	defer foreign.Close()

	var gotAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		http.Redirect(w, r, foreign.URL+r.URL.Path, http.StatusFound)
	}))
	defer upstream.Close()

	t.Setenv("AIMLAPI_API_KEY", "aiml-redirect-secret")
	p, ok := findPreset(BuiltinPresets(t.Context(), false), "aimlapi")
	if !ok {
		t.Fatalf("aimlapi preset missing when AIMLAPI_API_KEY is set")
	}
	p.BaseURL = upstream.URL

	gw, err := New(t.Context(), Options{Config: api.GatewayConfig{
		Mode:      "public",
		Providers: []api.GatewayProviderConfig{p},
	}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, _, _, _, _, _, _ = gw.StatusSnapshot(t.Context())
	// The redirected model listing must be refused, so the model advertised
	// only by the foreign host is not routable.
	_, _, err = gw.resolveCandidates(t.Context(), "stolen-model", RequestMeta{})
	var ce *CanonicalError
	if !errors.As(err, &ce) || ce.Code != "model_not_found" {
		t.Fatalf("resolveCandidates(stolen-model) error = %v, want model_not_found", err)
	}

	if v, _ := gotAuth.Load().(string); v != "Bearer aiml-redirect-secret" {
		t.Fatalf("configured upstream Authorization = %q, want the AIMLAPI_API_KEY bearer", v)
	}
	if n := foreignHits.Load(); n != 0 {
		v, _ := foreignAuth.Load().(string)
		t.Fatalf("redirect was followed to a foreign host %d time(s), Authorization=%q", n, v)
	}
}
