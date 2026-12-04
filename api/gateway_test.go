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
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
)

func TestParseGatewayMode(t *testing.T) {
	tests := []struct {
		in      string
		want    GatewayMode
		wantErr bool
	}{
		{"", GatewayMode_GATEWAY_MODE_UNSPECIFIED, false},
		{"enterprise", GatewayMode_GATEWAY_MODE_ENTERPRISE, false},
		{"mesh", GatewayMode_GATEWAY_MODE_ENTERPRISE, false},
		{"work", GatewayMode_GATEWAY_MODE_ENTERPRISE, false},
		{"public", GatewayMode_GATEWAY_MODE_PUBLIC, false},
		{"personal", GatewayMode_GATEWAY_MODE_PUBLIC, false},
		{"both", GatewayMode_GATEWAY_MODE_BOTH, false},
		{"hybrid", GatewayMode_GATEWAY_MODE_BOTH, false},
		{"offline", GatewayMode_GATEWAY_MODE_OFFLINE, false},
		{"on-device", GatewayMode_GATEWAY_MODE_OFFLINE, false},
		{"bogus", GatewayMode_GATEWAY_MODE_UNSPECIFIED, true},
	}
	for _, tc := range tests {
		got, err := ParseGatewayMode(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseGatewayMode(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseGatewayMode(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestModeAllowedByLock(t *testing.T) {
	tests := []struct {
		req    GatewayMode
		locked GatewayMode
		want   bool
	}{
		{GatewayMode_GATEWAY_MODE_PUBLIC, GatewayMode_GATEWAY_MODE_ENTERPRISE, false},
		{GatewayMode_GATEWAY_MODE_BOTH, GatewayMode_GATEWAY_MODE_ENTERPRISE, false},
		{GatewayMode_GATEWAY_MODE_ENTERPRISE, GatewayMode_GATEWAY_MODE_ENTERPRISE, true},
		{GatewayMode_GATEWAY_MODE_OFFLINE, GatewayMode_GATEWAY_MODE_ENTERPRISE, true},
		{GatewayMode_GATEWAY_MODE_ENTERPRISE, GatewayMode_GATEWAY_MODE_OFFLINE, false},
		{GatewayMode_GATEWAY_MODE_OFFLINE, GatewayMode_GATEWAY_MODE_OFFLINE, true},
		{GatewayMode_GATEWAY_MODE_PUBLIC, GatewayMode_GATEWAY_MODE_UNSPECIFIED, true},
	}
	for _, tc := range tests {
		if got := ModeAllowedByLock(tc.req, tc.locked); got != tc.want {
			t.Errorf("ModeAllowedByLock(%v, %v) = %v, want %v", tc.req, tc.locked, got, tc.want)
		}
	}
}

func TestValidateGatewayProviderConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     GatewayProviderConfig
		wantErr bool
	}{
		{
			name: "valid direct anthropic",
			cfg: GatewayProviderConfig{
				Name:      "anthropic",
				Protocol:  GatewayProtocolAnthropic,
				BaseURL:   "https://api.anthropic.com",
				APIKeyEnv: "ANTHROPIC_API_KEY",
				TrustZone: TrustZonePublic,
			},
		},
		{
			name: "valid vertex gemini",
			cfg: GatewayProviderConfig{
				Name:     "vertex-gemini",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "my-proj",
				Location: "us-central1",
				Auth:     GatewayAuthADC,
			},
		},
		{
			name: "reject inline credential in base_url",
			cfg: GatewayProviderConfig{
				Name:     "bad",
				Protocol: GatewayProtocolOpenAIChat,
				BaseURL:  "https://user:secret@api.openai.com",
			},
			wantErr: true,
		},
		{
			name: "reject reserved name mesh",
			cfg: GatewayProviderConfig{
				Name:     "mesh",
				Protocol: GatewayProtocolOpenAIChat,
				BaseURL:  "http://127.0.0.1:11434",
			},
			wantErr: true,
		},
		{
			name: "reject passthrough in enterprise trust zone",
			cfg: GatewayProviderConfig{
				Name:      "ent-pass",
				Protocol:  GatewayProtocolAnthropic,
				BaseURL:   "https://api.anthropic.com",
				Auth:      GatewayAuthPassthrough,
				TrustZone: TrustZoneEnterprise,
			},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateGatewayProviderConfig(tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateGatewayProviderConfig err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestMatchWorkspaceRule(t *testing.T) {
	rules := []WorkspaceRule{
		{Path: "~/work/**", Mode: "enterprise"},
		{Path: "~/work/oss-mirror/**", Mode: "both"},
		{Path: "~/personal/**", Mode: "public"},
	}
	r, ok := MatchWorkspaceRule("/home/alice/work/payments/api", "/home/alice", rules)
	if !ok || r.Mode != "enterprise" {
		t.Fatalf("got (%+v, %v), want enterprise", r, ok)
	}
	r, ok = MatchWorkspaceRule("/home/alice/work/oss-mirror/k8s", "/home/alice", rules)
	if !ok || r.Mode != "both" {
		t.Fatalf("expected more specific rule: got (%+v, %v), want both", r, ok)
	}
	if _, ok := MatchWorkspaceRule("/tmp/other", "/home/alice", rules); ok {
		t.Fatalf("unexpected match for /tmp/other")
	}
}

func TestEffectiveGatewayPolicyStrictestWins(t *testing.T) {
	managed := &ManagedPolicy{
		AllowedModes:             []string{"enterprise"},
		ForbidStaticLocalAPIKeys: true,
		MandatoryEgressFloor:     map[string]string{"residency": "eu"},
	}
	cp := &GatewayPolicy{
		LockedMode:           GatewayMode_GATEWAY_MODE_BOTH,
		ForbidMeshDetach:     true,
		MandatoryEgressFloor: map[string]string{"tier": "prod"},
		MaxSessionTtl:        durationpb.New(4 * time.Hour),
	}
	eff := EffectiveGatewayPolicy(managed, cp)
	if eff.GetLockedMode() != GatewayMode_GATEWAY_MODE_ENTERPRISE {
		t.Fatalf("locked_mode = %v, want ENTERPRISE", eff.GetLockedMode())
	}
	if !eff.GetForbidMeshDetach() || !eff.GetForbidStaticLocalApiKeys() {
		t.Fatalf("expected both boolean locks enabled: %+v", eff)
	}
	if eff.GetMandatoryEgressFloor()["residency"] != "eu" || eff.GetMandatoryEgressFloor()["tier"] != "prod" {
		t.Fatalf("expected merged floor, got %v", eff.GetMandatoryEgressFloor())
	}
}
