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

package fipsmode

import (
	"crypto/fips140"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestRuntimeIntrospection(t *testing.T) {
	if got, want := Enabled(), fips140.Enabled(); got != want {
		t.Fatalf("Enabled() = %t, want %t", got, want)
	}
	if got, want := Enforced(), fips140.Enforced(); got != want {
		t.Fatalf("Enforced() = %t, want %t", got, want)
	}
	if got, want := ModuleVersion(), fips140.Version(); got != want {
		t.Fatalf("ModuleVersion() = %q, want %q", got, want)
	}
	if got, want := Active(), Enforced() || BuildStrict(); got != want {
		t.Fatalf("Active() = %t, want %t", got, want)
	}
	if s := Summary(); !strings.Contains(s, "module=") || !strings.Contains(s, "enforced=") {
		t.Fatalf("Summary() = %q, want enabled/enforced/module fields", s)
	}
}

func TestFormatSummary(t *testing.T) {
	tests := []struct {
		name        string
		enabled     bool
		enforced    bool
		strictBuild bool
		version     string
		want        string
	}{
		{
			name:        "disabled",
			enabled:     false,
			enforced:    false,
			strictBuild: false,
			version:     "latest",
			want:        "enabled=false enforced=false build_fips=false module=latest",
		},
		{
			name:        "strict enforced v1.26.0",
			enabled:     true,
			enforced:    true,
			strictBuild: true,
			version:     "v1.26.0",
			want:        "enabled=true enforced=true build_fips=true module=v1.26.0",
		},
		{
			name:    "empty version normalized",
			version: "",
			want:    "enabled=false enforced=false build_fips=false module=unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatSummary(tc.enabled, tc.enforced, tc.strictBuild, tc.version); got != tc.want {
				t.Fatalf("formatSummary() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveFlag(t *testing.T) {
	tests := []struct {
		name        string
		flagVal     bool
		envVal      string
		strictBuild bool
		want        bool
		wantErr     bool
	}{
		{name: "all off", flagVal: false, envVal: "", strictBuild: false, want: false},
		{name: "flag true", flagVal: true, envVal: "", strictBuild: false, want: true},
		{name: "env true", flagVal: false, envVal: "true", strictBuild: false, want: true},
		{name: "env 1", flagVal: false, envVal: "1", strictBuild: false, want: true},
		{name: "env false", flagVal: false, envVal: "false", strictBuild: false, want: false},
		{name: "flag overrides env false on non-fips build", flagVal: true, envVal: "false", strictBuild: false, want: true},
		{name: "strict build defaults true", flagVal: true, envVal: "", strictBuild: true, want: true},
		{name: "strict build rejects explicit flag false", flagVal: false, envVal: "", strictBuild: true, wantErr: true},
		{name: "strict build rejects env false", flagVal: true, envVal: "false", strictBuild: true, wantErr: true},
		{name: "strict build rejects env 0", flagVal: true, envVal: "0", strictBuild: true, wantErr: true},
		{name: "invalid env fails closed", flagVal: false, envVal: "maybe", strictBuild: false, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveFlag(tc.flagVal, tc.envVal, tc.strictBuild)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("resolveFlag(%t, %q, %t) = (%t, nil), want error", tc.flagVal, tc.envVal, tc.strictBuild, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveFlag(%t, %q, %t) unexpected error: %v", tc.flagVal, tc.envVal, tc.strictBuild, err)
			}
			if got != tc.want {
				t.Fatalf("resolveFlag(%t, %q, %t) = %t, want %t", tc.flagVal, tc.envVal, tc.strictBuild, got, tc.want)
			}
		})
	}
}

func TestResolveFlagEnv(t *testing.T) {
	t.Setenv(EnvVar, "true")
	got, err := ResolveFlag(BuildStrict())
	if err != nil {
		t.Fatalf("ResolveFlag(%t) with %s=true failed: %v", BuildStrict(), EnvVar, err)
	}
	if !got {
		t.Fatalf("ResolveFlag(%t) with %s=true = false, want true", BuildStrict(), EnvVar)
	}
}

func TestIsValidatedModuleVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{version: "v1.26.0", want: true},
		{version: "v1.26.0-cd900eea", want: true},
		{version: "v1.0.0", want: true},
		{version: "v1.0.0-c2097c7c", want: true},
		{version: "", want: false},
		{version: "latest", want: false},
		{version: "off", want: false},
		{version: "v1.26.0-devel", want: false},
		{version: "v1.26.0-short", want: false},
		{version: "v1.27.0", want: false},
		{version: "v0.9.0", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			if got := IsValidatedModuleVersion(tc.version); got != tc.want {
				t.Fatalf("IsValidatedModuleVersion(%q) = %t, want %t", tc.version, got, tc.want)
			}
		})
	}
}

func TestValidateState(t *testing.T) {
	tests := []struct {
		name        string
		requireFIPS bool
		enforced    bool
		version     string
		wantErr     bool
		wantSubstr  string
	}{
		{
			name:        "not required succeeds even without enforcement",
			requireFIPS: false,
			enforced:    false,
			version:     "latest",
		},
		{
			name:        "required with enforced v1.26.0 succeeds",
			requireFIPS: true,
			enforced:    true,
			version:     "v1.26.0",
		},
		{
			name:        "required with enforced v1.0.0 succeeds",
			requireFIPS: true,
			enforced:    true,
			version:     "v1.0.0",
		},
		{
			name:        "required without enforcement fails closed",
			requireFIPS: true,
			enforced:    false,
			version:     "v1.26.0",
			wantErr:     true,
			wantSubstr:  "GODEBUG=fips140=only",
		},
		{
			name:        "required with latest module fails closed",
			requireFIPS: true,
			enforced:    true,
			version:     "latest",
			wantErr:     true,
			wantSubstr:  "GOFIPS140=v1.26.0",
		},
		{
			name:        "required with empty module fails closed",
			requireFIPS: true,
			enforced:    true,
			version:     "",
			wantErr:     true,
			wantSubstr:  "GOFIPS140=v1.26.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateState(tc.requireFIPS, tc.enforced, tc.version)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("validateState(%t, %t, %q) = nil, want error", tc.requireFIPS, tc.enforced, tc.version)
				}
				if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("error %q missing expected guidance %q", err.Error(), tc.wantSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateState(%t, %t, %q) unexpected error: %v", tc.requireFIPS, tc.enforced, tc.version, err)
			}
		})
	}
}

func TestValidateRuntime(t *testing.T) {
	if err := Validate(false); err != nil {
		t.Fatalf("Validate(false) unexpected error: %v", err)
	}
	err := Validate(true)
	wantOK := Enforced() && IsValidatedModuleVersion(ModuleVersion())
	if wantOK && err != nil {
		t.Fatalf("Validate(true) unexpected error under enforced validated module %q: %v", ModuleVersion(), err)
	}
	if !wantOK && err == nil {
		t.Fatalf("Validate(true) succeeded without enforced validated module (enforced=%t, module=%q)", Enforced(), ModuleVersion())
	}
}

func TestTLSConfigForMode(t *testing.T) {
	tests := []struct {
		name       string
		base       *tls.Config
		fipsActive bool
		wantErr    bool
		wantMinVer uint16
	}{
		{
			name:       "non-fips nil base",
			base:       nil,
			fipsActive: false,
			wantMinVer: 0,
		},
		{
			name:       "non-fips allows InsecureSkipVerify",
			base:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
			fipsActive: false,
			wantMinVer: tls.VersionTLS12,
		},
		{
			name:       "fips nil base enforces TLS 1.3",
			base:       nil,
			fipsActive: true,
			wantMinVer: tls.VersionTLS13,
		},
		{
			name:       "fips upgrades TLS 1.2 min version to TLS 1.3 and clears CipherSuites",
			base:       &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}},
			fipsActive: true,
			wantMinVer: tls.VersionTLS13,
		},
		{
			name:       "fips rejects InsecureSkipVerify",
			base:       &tls.Config{InsecureSkipVerify: true},
			fipsActive: true,
			wantErr:    true,
		},
		{
			name:       "fips rejects MaxVersion below TLS 1.3",
			base:       &tls.Config{MaxVersion: tls.VersionTLS12},
			fipsActive: true,
			wantErr:    true,
		},
		{
			name:       "fips accepts approved curves",
			base:       &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256, tls.CurveP384}},
			fipsActive: true,
			wantMinVer: tls.VersionTLS13,
		},
		{
			name:       "fips rejects plain X25519 curve",
			base:       &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}},
			fipsActive: true,
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := TLSConfigForMode(tc.base, tc.fipsActive)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("TLSConfigForMode() = %+v, want error", cfg)
				}
				return
			}
			if err != nil {
				t.Fatalf("TLSConfigForMode() unexpected error: %v", err)
			}
			if cfg.MinVersion != tc.wantMinVer {
				t.Fatalf("MinVersion = %#04x, want %#04x", cfg.MinVersion, tc.wantMinVer)
			}
			if tc.fipsActive && len(cfg.CipherSuites) != 0 {
				t.Fatalf("CipherSuites = %v, want empty in FIPS TLS 1.3 mode", cfg.CipherSuites)
			}
			if tc.base != nil && cfg == tc.base {
				t.Fatal("TLSConfigForMode must return a clone, not alias base")
			}
		})
	}
}

func TestFIPSInfoMetricRegistered(t *testing.T) {
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Gather(): %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "agentmesh_fips_info" {
			if len(mf.GetMetric()) == 0 {
				t.Fatal("agentmesh_fips_info has no metric samples")
			}
			return
		}
	}
	t.Fatal("agentmesh_fips_info metric not registered on default Prometheus registry")
}

func TestHTTPTransportForMode(t *testing.T) {
	t.Run("fips enforces TLS 1.3 on default transport", func(t *testing.T) {
		rt := HTTPTransportForMode(nil, true)
		tr, ok := rt.(*http.Transport)
		if !ok {
			t.Fatalf("got %T, want *http.Transport", rt)
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", tr.TLSClientConfig)
		}
	})

	t.Run("fips fails closed when base transport has InsecureSkipVerify", func(t *testing.T) {
		poisoned := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		rt := HTTPTransportForMode(poisoned, true)
		req, err := http.NewRequest(http.MethodGet, "https://example.invalid", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err == nil {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Fatal("expected fail-closed error for InsecureSkipVerify transport in FIPS mode")
		}
		if !strings.Contains(err.Error(), "InsecureSkipVerify") {
			t.Fatalf("error = %q, want InsecureSkipVerify reason", err.Error())
		}
	})

	t.Run("non-fips preserves base transport", func(t *testing.T) {
		base := &http.Transport{}
		if got := HTTPTransportForMode(base, false); got != base {
			t.Fatalf("got %v, want original base transport", got)
		}
	})

	t.Run("typed-nil *http.Transport falls back safely without panicking", func(t *testing.T) {
		var typedNil *http.Transport
		rt := HTTPTransportForMode(typedNil, true)
		tr, ok := rt.(*http.Transport)
		if !ok || tr == nil {
			t.Fatalf("got (%T, %v), want non-nil *http.Transport", rt, rt)
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", tr.TLSClientConfig)
		}
	})

	t.Run("already-hardened custom transport is reused without cloning", func(t *testing.T) {
		tlsCfg, err := TLSConfigForMode(nil, true)
		if err != nil {
			t.Fatal(err)
		}
		shared := &http.Transport{TLSClientConfig: tlsCfg}
		if got := HTTPTransportForMode(shared, true); got != shared {
			t.Fatalf("got %p, want original hardened transport %p for connection reuse", got, shared)
		}
	})

	t.Run("default transport is shared across calls in FIPS mode", func(t *testing.T) {
		a := HTTPTransportForMode(nil, true)
		b := HTTPTransportForMode(http.DefaultTransport, true)
		if a != b {
			t.Fatalf("got distinct default FIPS transports (%p vs %p), want shared pool", a, b)
		}
	})
}
