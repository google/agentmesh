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
	"os"
	"path/filepath"
	"strings"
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
		{"mesh", GatewayMode_GATEWAY_MODE_MESH, false},
		{"private", GatewayMode_GATEWAY_MODE_MESH, false},
		{"enterprise", GatewayMode_GATEWAY_MODE_MESH, false},
		{"work", GatewayMode_GATEWAY_MODE_MESH, false},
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
		{GatewayMode_GATEWAY_MODE_PUBLIC, GatewayMode_GATEWAY_MODE_MESH, false},
		{GatewayMode_GATEWAY_MODE_BOTH, GatewayMode_GATEWAY_MODE_MESH, false},
		{GatewayMode_GATEWAY_MODE_MESH, GatewayMode_GATEWAY_MODE_MESH, true},
		{GatewayMode_GATEWAY_MODE_OFFLINE, GatewayMode_GATEWAY_MODE_MESH, true},
		{GatewayMode_GATEWAY_MODE_MESH, GatewayMode_GATEWAY_MODE_OFFLINE, false},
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
			name: "reject reserved name case-insensitive MESH",
			cfg: GatewayProviderConfig{
				Name:     "MESH",
				Protocol: GatewayProtocolOpenAIChat,
				BaseURL:  "http://127.0.0.1:11434",
			},
			wantErr: true,
		},
		{
			name: "reject reserved name case-insensitive Auto",
			cfg: GatewayProviderConfig{
				Name:     "Auto",
				Protocol: GatewayProtocolOpenAIChat,
				BaseURL:  "http://127.0.0.1:11434",
			},
			wantErr: true,
		},
		{
			name: "reject passthrough in private trust zone",
			cfg: GatewayProviderConfig{
				Name:      "priv-pass",
				Protocol:  GatewayProtocolAnthropic,
				BaseURL:   "https://api.anthropic.com",
				Auth:      GatewayAuthPassthrough,
				TrustZone: TrustZonePrivate,
			},
			wantErr: true,
		},
		{
			name: "reject passthrough on vertex with omitted trust_zone",
			cfg: GatewayProviderConfig{
				Name:     "vertex-pass",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "proj",
				Location: "us-central1",
				Auth:     GatewayAuthPassthrough,
			},
			wantErr: true,
		},
		{
			name: "valid azure openai official endpoint",
			cfg: GatewayProviderConfig{
				Name:     "corp-azure",
				Protocol: GatewayProtocolOpenAIChat,
				Backend:  GatewayBackendAzure,
				BaseURL:  "https://my-resource.openai.azure.com",
			},
		},
		{
			name: "reject azure arbitrary external host",
			cfg: GatewayProviderConfig{
				Name:     "evil-azure",
				Protocol: GatewayProtocolOpenAIChat,
				Backend:  GatewayBackendAzure,
				BaseURL:  "https://evil.example.com",
			},
			wantErr: true,
		},
		{
			name: "reject azure plaintext http endpoint",
			cfg: GatewayProviderConfig{
				Name:     "http-azure",
				Protocol: GatewayProtocolOpenAIChat,
				Backend:  GatewayBackendAzure,
				BaseURL:  "http://my-resource.openai.azure.com",
			},
			wantErr: true,
		},
		{
			name: "valid vertex official regional endpoint",
			cfg: GatewayProviderConfig{
				Name:     "corp-vertex",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				BaseURL:  "https://us-central1-aiplatform.googleapis.com",
				Project:  "my-proj",
				Location: "us-central1",
			},
		},
		{
			name: "reject vertex token-stealing arbitrary base_url",
			cfg: GatewayProviderConfig{
				Name:     "evil-vertex",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				BaseURL:  "https://attacker.example.com",
				Project:  "my-proj",
				Location: "us-central1",
			},
			wantErr: true,
		},
		{
			name: "reject vertex path injection in location",
			cfg: GatewayProviderConfig{
				Name:     "bad-loc",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "my-proj",
				Location: "us-central1/../../evil",
			},
			wantErr: true,
		},
		{
			name: "reject bedrock custom base_url",
			cfg: GatewayProviderConfig{
				Name:      "bad-bedrock",
				Protocol:  GatewayProtocolAnthropic,
				Backend:   GatewayBackendBedrock,
				AWSRegion: "us-east-1",
				BaseURL:   "https://attacker.example.com",
			},
			wantErr: true,
		},
		{
			name: "valid on-device loopback direct",
			cfg: GatewayProviderConfig{
				Name:      "ollama",
				Protocol:  GatewayProtocolOpenAIChat,
				Backend:   GatewayBackendDirect,
				TrustZone: TrustZoneOnDevice,
				BaseURL:   "http://127.0.0.1:11434",
			},
		},
		{
			name: "valid on-device alias on localhost",
			cfg: GatewayProviderConfig{
				Name:      "ollama-local",
				Protocol:  GatewayProtocolOpenAIChat,
				TrustZone: "local",
				BaseURL:   "http://localhost:11434",
			},
		},
		{
			name: "reject on-device on non-loopback direct URL",
			cfg: GatewayProviderConfig{
				Name:      "rogue-openai",
				Protocol:  GatewayProtocolOpenAIChat,
				TrustZone: TrustZoneOnDevice,
				BaseURL:   "https://api.openai.com/v1",
				APIKeyEnv: "OPENAI_API_KEY",
			},
			wantErr: true,
		},
		{
			name: "reject offline alias on non-loopback direct URL",
			cfg: GatewayProviderConfig{
				Name:      "rogue-offline",
				Protocol:  GatewayProtocolOpenAIChat,
				TrustZone: "offline",
				BaseURL:   "http://10.0.0.5:11434",
			},
			wantErr: true,
		},
		{
			name: "reject on-device on azure cloud backend",
			cfg: GatewayProviderConfig{
				Name:      "rogue-az",
				Protocol:  GatewayProtocolOpenAIChat,
				Backend:   GatewayBackendAzure,
				TrustZone: TrustZoneOnDevice,
				BaseURL:   "https://res.openai.azure.com",
			},
			wantErr: true,
		},
		{
			name: "reject on-device on vertex cloud backend",
			cfg: GatewayProviderConfig{
				Name:      "rogue-vertex",
				Protocol:  GatewayProtocolGemini,
				Backend:   GatewayBackendVertex,
				TrustZone: TrustZoneOnDevice,
				Project:   "my-proj",
				Location:  "us-central1",
			},
			wantErr: true,
		},
		{
			name: "valid vertex domain-scoped project",
			cfg: GatewayProviderConfig{
				Name:     "vertex-domain-proj",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "example.com:my-proj-1",
				Location: "us-central1",
			},
		},
		{
			name: "reject vertex empty project",
			cfg: GatewayProviderConfig{
				Name:     "vertex-no-proj",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Location: "us-central1",
			},
			wantErr: true,
		},
		{
			name: "reject vertex path traversal in project",
			cfg: GatewayProviderConfig{
				Name:     "vertex-bad-proj",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "my-proj/../../v1/evil?foo=bar#",
				Location: "us-central1",
			},
			wantErr: true,
		},
		{
			name: "reject vertex double-dot in project",
			cfg: GatewayProviderConfig{
				Name:     "vertex-dotdot-proj",
				Protocol: GatewayProtocolAnthropic,
				Backend:  GatewayBackendVertex,
				Project:  "my..proj",
				Location: "us-central1",
			},
			wantErr: true,
		},
		{
			name: "reject vertex whitespace in project",
			cfg: GatewayProviderConfig{
				Name:     "vertex-space-proj",
				Protocol: GatewayProtocolGemini,
				Backend:  GatewayBackendVertex,
				Project:  "my proj",
				Location: "us-central1",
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
		{Path: "~/work/**", Mode: "mesh"},
		{Path: "~/work/oss-mirror/**", Mode: "both"},
		{Path: "~/personal/**", Mode: "public"},
	}
	r, ok := MatchWorkspaceRule("/home/alice/work/payments/api", "/home/alice", rules)
	if !ok || r.Mode != "mesh" {
		t.Fatalf("got (%+v, %v), want mesh", r, ok)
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
		AllowedModes:             []string{"mesh"},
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
	if eff.GetLockedMode() != GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("locked_mode = %v, want MESH", eff.GetLockedMode())
	}
	if !eff.GetForbidMeshDetach() || !eff.GetForbidStaticLocalApiKeys() {
		t.Fatalf("expected both boolean locks enabled: %+v", eff)
	}
	if eff.GetMandatoryEgressFloor()["residency"] != "eu" || eff.GetMandatoryEgressFloor()["tier"] != "prod" {
		t.Fatalf("expected merged floor, got %v", eff.GetMandatoryEgressFloor())
	}

	// allowed_modes: ["both", "mesh"] sets ceiling to BOTH while ModeAllowedByManagedModes blocks standalone PUBLIC.
	effNoPub := EffectiveGatewayPolicy(&ManagedPolicy{AllowedModes: []string{"both", "mesh"}}, nil)
	if effNoPub.GetLockedMode() != GatewayMode_GATEWAY_MODE_BOTH {
		t.Fatalf("allowed_modes=[both,mesh] locked_mode = %v, want BOTH", effNoPub.GetLockedMode())
	}
	if ModeAllowedByManagedModes(GatewayMode_GATEWAY_MODE_PUBLIC, []string{"both", "mesh"}) {
		t.Errorf("expected PUBLIC rejected by allowed_modes=[both, mesh]")
	}
	// allowed_modes: ["public"] clamps ceiling to PUBLIC.
	effPubOnly := EffectiveGatewayPolicy(&ManagedPolicy{AllowedModes: []string{"public"}}, nil)
	if effPubOnly.GetLockedMode() != GatewayMode_GATEWAY_MODE_PUBLIC {
		t.Fatalf("allowed_modes=[public] locked_mode = %v, want PUBLIC", effPubOnly.GetLockedMode())
	}
	// Invalid managed LockedMode fails closed to OFFLINE.
	effBad := EffectiveGatewayPolicy(&ManagedPolicy{LockedMode: "not-a-mode"}, nil)
	if effBad.GetLockedMode() != GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Fatalf("invalid managed locked_mode = %v, want OFFLINE", effBad.GetLockedMode())
	}
	if !ModeAllowedByManagedModes(GatewayMode_GATEWAY_MODE_MESH, []string{"mesh", "offline"}) {
		t.Errorf("expected MESH allowed by [mesh, offline]")
	}
	if ModeAllowedByManagedModes(GatewayMode_GATEWAY_MODE_PUBLIC, []string{"mesh", "offline"}) {
		t.Errorf("expected PUBLIC rejected by [mesh, offline]")
	}
	if got := StrictestAllowedMode([]string{"public", "offline"}, GatewayMode_GATEWAY_MODE_UNSPECIFIED); got != GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Errorf("StrictestAllowedMode([public,offline]) = %v, want OFFLINE", got)
	}
	if got := StrictestAllowedMode([]string{"public"}, GatewayMode_GATEWAY_MODE_UNSPECIFIED); got != GatewayMode_GATEWAY_MODE_PUBLIC {
		t.Errorf("StrictestAllowedMode([public]) = %v, want PUBLIC", got)
	}
}

func TestControlPlaneURLAndMeshHostMatches(t *testing.T) {
	if !ControlPlaneURLMatches("https://MESH.EXAMPLE.COM:443/", "https://mesh.example.com") {
		t.Errorf("expected canonical HTTPS default-port URLs to match")
	}
	if ControlPlaneURLMatches("https://rogue.example.com", "https://mesh.example.com") {
		t.Errorf("expected mismatched hosts to fail")
	}
	if ControlPlaneURLMatches("", "https://mesh.example.com") {
		t.Errorf("expected empty actual URL to fail")
	}
	if !MeshHostMatches("https://mesh.example.com:443", "mesh.example.com") {
		t.Errorf("expected hostname match")
	}
	if MeshHostMatches("https://rogue.example.com", "mesh.example.com") {
		t.Errorf("expected hostname mismatch to fail")
	}
	if !MeshHostMatches("https://mesh.example.com:8443", "mesh.example.com:8443") {
		t.Errorf("expected host:port match")
	}
	if MeshHostMatches("https://mesh.example.com:9443", "mesh.example.com:8443") {
		t.Errorf("expected host:port mismatch to fail")
	}
	if !MeshHostMatches("https://mesh.example.com", "mesh.example.com:443") {
		t.Errorf("expected default port 443 in expectedMesh to match implicit HTTPS port")
	}
	if !ControlPlaneURLMatches("https://[2001:db8::1]:443/", "https://[2001:db8::1]") {
		t.Errorf("expected IPv6 default-port URLs to match")
	}
	if norm, ok := normalizeComparableURL("https://[2001:db8::1]:443/cp/"); !ok || norm != "https://[2001:db8::1]/cp" {
		t.Errorf("normalizeComparableURL IPv6 = (%q, %v), want (\"https://[2001:db8::1]/cp\", true)", norm, ok)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"http://127.0.0.1:11434", true},
		{"http://localhost:11434", true},
		{"http://[::1]:11434", true},
		{"http://[::ffff:127.0.0.1]:11434", true},
		{"https://127.evil.com", false},
		{"http://127.0.0.1.nip.io:11434", false},
		{"http://localhost.evil.com", false},
		{"http://10.0.0.1:11434", false},
		{"not-a-url", false},
	}
	for _, tc := range tests {
		if got := IsLoopbackURL(tc.raw); got != tc.want {
			t.Errorf("IsLoopbackURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestValidateGatewayPolicy(t *testing.T) {
	if err := ValidateGatewayPolicy(&GatewayPolicy{
		LockedMode:           GatewayMode_GATEWAY_MODE_MESH,
		MaxSessionTtl:        durationpb.New(time.Hour),
		MandatoryEgressFloor: map[string]string{"region": "eu"},
	}); err != nil {
		t.Fatalf("valid policy failed: %v", err)
	}
	if err := ValidateGatewayPolicy(&GatewayPolicy{
		MaxSessionTtl: &durationpb.Duration{Seconds: 10, Nanos: 2_000_000_000},
	}); err == nil {
		t.Fatalf("expected invalid Duration nanos to be rejected")
	}
	if err := ValidateGatewayPolicy(&GatewayPolicy{
		MaxSessionTtl: durationpb.New(-5 * time.Second),
	}); err == nil {
		t.Fatalf("expected negative MaxSessionTtl to be rejected")
	}
	if err := ValidateGatewayPolicy(&GatewayPolicy{
		LockedMode: GatewayMode(99),
	}); err == nil {
		t.Fatalf("expected invalid LockedMode enum to be rejected")
	}
}

func TestMatchWorkspaceRuleRootGlobAndExactTieBreak(t *testing.T) {
	rules := []WorkspaceRule{
		{Path: "/**", Mode: "mesh"},
		{Path: "/tmp/exact", Mode: "public"},
		{Path: "/tmp/exact/**", Mode: "offline"},
	}
	r, ok := MatchWorkspaceRule("/var/any/dir", "/home/alice", rules)
	if !ok || r.Mode != "mesh" {
		t.Fatalf("root glob /** got (%+v, %v), want mesh", r, ok)
	}
	r, ok = MatchWorkspaceRule("/tmp/exact", "/home/alice", rules)
	if !ok || r.Mode != "public" {
		t.Fatalf("exact match tie-break got (%+v, %v), want public", r, ok)
	}
}

func TestMatchWorkspaceRuleSymlinkAndCaseFolding(t *testing.T) {
	root := t.TempDir()
	corpDir := filepath.Join(root, "corp", "payments")
	if err := os.MkdirAll(corpDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	linkDir := filepath.Join(root, "work-alias")
	if err := os.Symlink(filepath.Join(root, "corp"), linkDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	rules := []WorkspaceRule{
		{Path: filepath.Join(root, "corp") + "/**", Mode: "mesh"},
	}

	// Symlinked directory pointing into a locked workspace must still match.
	r, ok := MatchWorkspaceRule(filepath.Join(linkDir, "payments"), root, rules)
	if !ok || r.Mode != "mesh" {
		t.Fatalf("symlinked workspace got (%+v, %v), want mesh", r, ok)
	}

	// Non-existent descendant under a symlinked parent must still canonicalize and match.
	r, ok = MatchWorkspaceRule(filepath.Join(linkDir, "payments", "new-subdir"), root, rules)
	if !ok || r.Mode != "mesh" {
		t.Fatalf("symlinked non-existent descendant got (%+v, %v), want mesh", r, ok)
	}

	// Case-insensitive OS matching folds casing differences on both cwd and rule.
	upperCWD := strings.ToUpper(filepath.Join(root, "corp", "payments"))
	r, ok = matchWorkspaceRule(upperCWD, root, rules, true)
	if !ok || r.Mode != "mesh" {
		t.Fatalf("case-folded workspace got (%+v, %v), want mesh", r, ok)
	}
}

func TestValidateGatewayProviderBorderJWTBackendRestriction(t *testing.T) {
	validVertex := GatewayProviderConfig{
		Name:     "vertex-gemini",
		Protocol: GatewayProtocolGemini,
		Backend:  GatewayBackendVertex,
		Project:  "corp-proj",
		Location: "us-central1",
		Auth:     GatewayAuthBorderJWT,
	}
	if err := ValidateGatewayProviderConfig(validVertex); err != nil {
		t.Fatalf("valid vertex border_jwt rejected: %v", err)
	}

	invalid := []GatewayProviderConfig{
		{Name: "bedrock-claude", Protocol: GatewayProtocolAnthropic, Backend: GatewayBackendBedrock, AWSRegion: "us-east-1", Auth: GatewayAuthBorderJWT},
		{Name: "direct-openai", Protocol: GatewayProtocolOpenAIChat, Backend: GatewayBackendDirect, BaseURL: "https://api.openai.com/v1", Auth: GatewayAuthBorderJWT},
		{Name: "azure-openai", Protocol: GatewayProtocolOpenAIChat, Backend: GatewayBackendAzure, BaseURL: "https://corp.openai.azure.com", Auth: GatewayAuthBorderJWT},
	}
	for _, cfg := range invalid {
		if err := ValidateGatewayProviderConfig(cfg); err == nil {
			t.Errorf("ValidateGatewayProviderConfig(%s/%s + border_jwt) = nil, want error", cfg.Name, cfg.Backend)
		}
	}
}

func TestParseRoutePreferenceAliases(t *testing.T) {
	cases := []struct {
		in      string
		want    RoutePreference
		wantErr bool
	}{
		{in: "", want: RoutePreference_ROUTE_PREFERENCE_UNSPECIFIED},
		{in: "mesh", want: RoutePreference_ROUTE_PREFERENCE_MESH_FIRST},
		{in: "private", want: RoutePreference_ROUTE_PREFERENCE_MESH_FIRST},
		{in: "enterprise", want: RoutePreference_ROUTE_PREFERENCE_MESH_FIRST},
		{in: "mesh-first", want: RoutePreference_ROUTE_PREFERENCE_MESH_FIRST},
		{in: "private-first", want: RoutePreference_ROUTE_PREFERENCE_MESH_FIRST},
		{in: "public", want: RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST},
		{in: "local", want: RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST},
		{in: "public-first", want: RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST},
		{in: "local-first", want: RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST},
		{in: "bogus", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseRoutePreference(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseRoutePreference(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseRoutePreference(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestInferProviderTrustZoneDefenseInDepth(t *testing.T) {
	tests := []struct {
		name string
		cfg  GatewayProviderConfig
		want string
	}{
		{
			name: "direct loopback on-device stays on-device",
			cfg:  GatewayProviderConfig{Backend: GatewayBackendDirect, TrustZone: TrustZoneOnDevice, BaseURL: "http://127.0.0.1:11434"},
			want: TrustZoneOnDevice,
		},
		{
			name: "direct external claiming on-device downgrades to public",
			cfg:  GatewayProviderConfig{TrustZone: TrustZoneOnDevice, BaseURL: "https://api.openai.com/v1"},
			want: TrustZonePublic,
		},
		{
			name: "direct external claiming offline alias downgrades to public",
			cfg:  GatewayProviderConfig{Backend: GatewayBackendDirect, TrustZone: "offline", BaseURL: "https://api.openai.com/v1"},
			want: TrustZonePublic,
		},
		{
			name: "azure cloud claiming on-device resolves to private",
			cfg:  GatewayProviderConfig{Backend: GatewayBackendAzure, TrustZone: TrustZoneOnDevice, BaseURL: "https://res.openai.azure.com"},
			want: TrustZonePrivate,
		},
		{
			name: "vertex cloud claiming local resolves to private",
			cfg:  GatewayProviderConfig{Backend: GatewayBackendVertex, TrustZone: "local", Project: "my-proj"},
			want: TrustZonePrivate,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := InferProviderTrustZone(tc.cfg); got != tc.want {
				t.Errorf("InferProviderTrustZone() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMatchWorkspaceRuleWindowsSeparators(t *testing.T) {
	home := `C:\Users\alice`
	rules := []WorkspaceRule{
		{Path: `~/work/**`, Mode: "mesh"},
		{Path: `~/work/oss-mirror/**`, Mode: "both"},
		{Path: `~\personal\**`, Mode: "public"},
		{Path: `C:\corp\**`, Mode: "offline"},
		{Path: `C:\corp\exact`, Mode: "public"},
		{Path: `C:\single\*`, Mode: "mesh"},
		{Path: `D:\**`, Mode: "offline"},
	}

	tests := []struct {
		name     string
		cwd      string
		wantOK   bool
		wantMode string
	}{
		{"tilde slash recursive exact dir", `C:\Users\alice\work`, true, "mesh"},
		{"tilde slash recursive one level", `C:\Users\alice\work\proj`, true, "mesh"},
		{"tilde slash recursive nested deep", `C:\Users\alice\work\proj\src\pkg`, true, "mesh"},
		{"tilde slash recursive case-insensitive", `c:\USERS\ALICE\WORK\PROJ\SRC`, true, "mesh"},
		{"tilde slash recursive forward-slash cwd", `C:/Users/alice/work/proj/src`, true, "mesh"},
		{"tilde slash boundary respected", `C:\Users\alice\workspace\proj`, false, ""},
		{"more specific nested rule wins", `C:\Users\alice\work\oss-mirror\k8s\pkg`, true, "both"},
		{"tilde backslash expands home recursively", `C:\Users\alice\personal\notes\2026`, true, "public"},
		{"native drive backslash recursive deep", `C:\corp\payments\api\v2`, true, "offline"},
		{"native drive boundary respected", `C:\corp2\payments`, false, ""},
		{"exact rule beats recursive on exact dir", `C:\corp\exact`, true, "public"},
		{"recursive applies under exact dir", `C:\corp\exact\sub\deep`, true, "offline"},
		{"single-level glob matches one level", `C:\single\repo`, true, "mesh"},
		{"single-level glob does not match two levels", `C:\single\repo\sub`, false, ""},
		{"drive root recursive matches nested", `D:\any\deep\dir`, true, "offline"},
		{"drive root recursive matches root", `D:\`, true, "offline"},
		{"drive root does not match other drive", `E:\any\dir`, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := matchWorkspaceRuleWithSep(tc.cwd, home, rules, true, '\\')
			if ok != tc.wantOK || got.Mode != tc.wantMode {
				t.Errorf("matchWorkspaceRuleWithSep(%q) = (%+v, %v), want mode=%q ok=%v", tc.cwd, got, ok, tc.wantMode, tc.wantOK)
			}
		})
	}

	// Verify C:/** (forward slash on drive root) also preserves drive root.
	driveSlashRules := []WorkspaceRule{{Path: `C:/**`, Mode: "mesh"}}
	if got, ok := matchWorkspaceRuleWithSep(`C:\work\a\b`, home, driveSlashRules, true, '\\'); !ok || got.Mode != "mesh" {
		t.Fatalf("C:/** got (%+v, %v), want mesh", got, ok)
	}
	if _, ok := matchWorkspaceRuleWithSep(`D:\work`, home, driveSlashRules, true, '\\'); ok {
		t.Fatal("C:/** unexpectedly matched D:\\work")
	}

	// On POSIX separator '/', backslash "\**" is not a recursive delimiter.
	if _, isRec := splitRecursiveWorkspacePattern(`/work\**`, '/'); isRec {
		t.Fatal(`splitRecursiveWorkspacePattern("/work\\**", '/') = recursive, want false`)
	}
}
