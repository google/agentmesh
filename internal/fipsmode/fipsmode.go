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

// Package fipsmode provides fail-closed FIPS 140-3 startup validation,
// build/runtime status introspection, and hardened crypto/tls configuration.
package fipsmode

import (
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

// EnvVar is the environment variable that activates strict FIPS 140-3 mode.
const EnvVar = "AGENTMESH_FIPS"

// RecommendedModuleVersion is the default NIST CMVP-validated pure-Go FIPS 140-3
// Cryptographic Module version targeted by Agent Mesh builds (CMVP #5581).
const RecommendedModuleVersion = "v1.26.0"

// validatedBaseVersions lists the frozen NIST-validated Go Cryptographic Module
// base versions accepted in strict FIPS mode.
var validatedBaseVersions = map[string]bool{
	"v1.0.0":  true,
	"v1.26.0": true,
}

// Enabled reports whether the Go FIPS 140-3 module is enabled (GODEBUG=fips140=on or only).
func Enabled() bool {
	return fips140.Enabled()
}

// Enforced reports whether strict FIPS 140-3 enforcement is active (GODEBUG=fips140=only).
func Enforced() bool {
	return fips140.Enforced()
}

// ModuleVersion returns the active Go Cryptographic Module version reported by
// crypto/fips140.Version (for example "v1.26.0", "v1.0.0", or "latest").
func ModuleVersion() string {
	return fips140.Version()
}

// BuildStrict reports whether the binary was compiled with -tags fips.
func BuildStrict() bool {
	return buildStrict
}

// Active reports whether strict FIPS 140-3 mode is active for this process,
// either via runtime enforcement (GODEBUG=fips140=only) or a -tags fips build.
func Active() bool {
	return Enforced() || BuildStrict()
}

// Summary returns a concise, log-safe description of the active FIPS 140-3 state.
func Summary() string {
	return formatSummary(Enabled(), Enforced(), BuildStrict(), ModuleVersion())
}

func formatSummary(enabled, enforced, strictBuild bool, moduleVersion string) string {
	if moduleVersion == "" {
		moduleVersion = "unknown"
	}
	return fmt.Sprintf("enabled=%t enforced=%t build_fips=%t module=%s", enabled, enforced, strictBuild, moduleVersion)
}

// ResolveFlag determines whether strict FIPS mode is required from a CLI flag,
// the AGENTMESH_FIPS environment variable, and the -tags fips build constraint.
// Attempting to disable FIPS via AGENTMESH_FIPS=false on a -tags fips binary
// fails closed.
func ResolveFlag(flagVal bool) (bool, error) {
	return resolveFlag(flagVal, os.Getenv(EnvVar), BuildStrict())
}

func resolveFlag(flagVal bool, envVal string, strictBuild bool) (bool, error) {
	trimmed := strings.TrimSpace(envVal)
	envSet := trimmed != ""
	var envBool bool
	if envSet {
		parsed, err := strconv.ParseBool(trimmed)
		if err != nil {
			return false, fmt.Errorf("invalid %s=%q: must be a boolean (true/false/1/0)", EnvVar, envVal)
		}
		envBool = parsed
	}
	if strictBuild && !flagVal {
		return false, errors.New("cannot disable FIPS mode with --fips=false on a -tags fips binary")
	}
	if strictBuild && envSet && !envBool {
		return false, fmt.Errorf("cannot disable FIPS mode with %s=%q on a -tags fips binary", EnvVar, envVal)
	}
	return flagVal || envBool || strictBuild, nil
}

// IsValidatedModuleVersion reports whether version names a frozen NIST-validated
// Go FIPS 140-3 Cryptographic Module (such as "v1.26.0" or "v1.26.0-cd900eea"),
// rejecting "latest", development snapshots, and empty strings.
func IsValidatedModuleVersion(version string) bool {
	v := strings.TrimSpace(version)
	if v == "" {
		return false
	}
	base, suffix, hasSuffix := strings.Cut(v, "-")
	if !validatedBaseVersions[base] {
		return false
	}
	if !hasSuffix {
		return true
	}
	if len(suffix) < 8 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Validate enforces the fail-closed FIPS 140-3 startup guard.
// When requireFIPS is true, it verifies that fips140.Enforced() is true and
// fips140.Version() matches a validated frozen Go Cryptographic Module.
func Validate(requireFIPS bool) error {
	return validateState(requireFIPS, Enforced(), ModuleVersion())
}

func validateState(requireFIPS, enforced bool, moduleVersion string) error {
	if !requireFIPS {
		return nil
	}
	if !enforced {
		return fmt.Errorf(
			"FIPS 140-3 mode requested but runtime enforcement is not active (fips140.Enforced()=false, module=%q); "+
				"build with GOFIPS140=%s and -tags fips, or run with GODEBUG=fips140=only",
			moduleVersion, RecommendedModuleVersion,
		)
	}
	if !IsValidatedModuleVersion(moduleVersion) {
		return fmt.Errorf(
			"FIPS 140-3 mode requested but cryptographic module version %q is not a validated frozen module; "+
				"rebuild with GOFIPS140=%s and run with GODEBUG=fips140=only",
			moduleVersion, RecommendedModuleVersion,
		)
	}
	return nil
}

// TLSConfig returns a cloned *tls.Config hardened for the process's active FIPS
// state. When FIPS mode is inactive, the cloned configuration is returned as-is.
// When FIPS mode is active, InsecureSkipVerify fails closed, MinVersion is set
// to TLS 1.3, and only FIPS-approved curves and TLS 1.3 AES-GCM suites are allowed.
func TLSConfig(base *tls.Config) (*tls.Config, error) {
	return TLSConfigForMode(base, Active())
}

// TLSConfigForMode applies FIPS 140-3 TLS policy to a clone of base when
// fipsActive is true.
func TLSConfigForMode(base *tls.Config, fipsActive bool) (*tls.Config, error) {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if !fipsActive {
		return cfg, nil
	}
	if cfg.InsecureSkipVerify {
		return nil, errors.New("FIPS 140-3 mode forbids InsecureSkipVerify=true")
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("FIPS 140-3 mode requires TLS 1.3 (MaxVersion %#04x is below TLS 1.3)", cfg.MaxVersion)
	}
	for _, curve := range cfg.CurvePreferences {
		if !isApprovedCurve(curve) {
			return nil, fmt.Errorf("FIPS 140-3 mode forbids non-FIPS TLS curve %v", curve)
		}
	}
	cfg.MinVersion = tls.VersionTLS13
	// TLS 1.3 cipher suites are non-configurable in crypto/tls; clearing
	// CipherSuites relies on Go's FIPS-enforced TLS 1.3 AES-GCM suites
	// (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384) with zero ChaCha20.
	cfg.CipherSuites = nil
	return cfg, nil
}

func isApprovedCurve(c tls.CurveID) bool {
	switch c {
	case tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// HTTPTransport returns an http.RoundTripper hardened with TLSConfig when
// FIPS mode is active. If hardening fails (for example because the base
// transport carries InsecureSkipVerify=true), the returned RoundTripper fails
// closed on every request instead of falling back to an unhardened transport.
func HTTPTransport(base http.RoundTripper) http.RoundTripper {
	return HTTPTransportForMode(base, Active())
}

var (
	fipsDefaultTransportOnce sync.Once
	fipsDefaultTransportRT   http.RoundTripper
)

func defaultFIPSTransport() http.RoundTripper {
	fipsDefaultTransportOnce.Do(func() {
		tr, ok := http.DefaultTransport.(*http.Transport)
		if !ok || tr == nil {
			fipsDefaultTransportRT = errRoundTripper{err: fmt.Errorf("FIPS 140-3 mode cannot verify TLS configuration on http.DefaultTransport %T", http.DefaultTransport)}
			return
		}
		cloned := tr.Clone()
		tlsCfg, err := TLSConfigForMode(cloned.TLSClientConfig, true)
		if err != nil {
			fipsDefaultTransportRT = errRoundTripper{err: err}
			return
		}
		cloned.TLSClientConfig = tlsCfg
		fipsDefaultTransportRT = cloned
	})
	return fipsDefaultTransportRT
}

func isHardenedFIPSConfig(cfg *tls.Config) bool {
	if cfg == nil || cfg.InsecureSkipVerify || cfg.MinVersion < tls.VersionTLS13 {
		return false
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		return false
	}
	if len(cfg.CipherSuites) != 0 {
		return false
	}
	for _, curve := range cfg.CurvePreferences {
		if !isApprovedCurve(curve) {
			return false
		}
	}
	return true
}

// HTTPTransportForMode returns an http.RoundTripper hardened with
// TLSConfigForMode when fipsActive is true. It handles typed-nil *http.Transport
// inputs safely, shares a single hardened default transport for nil /
// http.DefaultTransport to avoid leaking connection pools, and returns an
// already-hardened custom *http.Transport directly to preserve its pool.
func HTTPTransportForMode(base http.RoundTripper, fipsActive bool) http.RoundTripper {
	if dt, ok := base.(*http.Transport); ok && dt == nil {
		base = nil
	}
	if base == nil {
		base = http.DefaultTransport
	}
	if !fipsActive {
		return base
	}
	if base == http.DefaultTransport {
		return defaultFIPSTransport()
	}
	tr, ok := base.(*http.Transport)
	if !ok {
		return errRoundTripper{err: fmt.Errorf("FIPS 140-3 mode cannot verify TLS configuration on custom RoundTripper %T", base)}
	}
	if isHardenedFIPSConfig(tr.TLSClientConfig) {
		return tr
	}
	cloned := tr.Clone()
	tlsCfg, err := TLSConfigForMode(cloned.TLSClientConfig, true)
	if err != nil {
		return errRoundTripper{err: err}
	}
	cloned.TLSClientConfig = tlsCfg
	return cloned
}

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}
