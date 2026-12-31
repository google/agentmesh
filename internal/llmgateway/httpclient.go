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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/safedial"
)

// cloudCredentialHTTPClient builds an *http.Client for cloud SDK ADC / AWS
// STS credential fetches. Unlike HardenedHTTPClient, it does not block link-local
// GCE/EC2 IMDS (169.254.169.254), while enforcing FIPS 140-3 TLS 1.3 on every
// HTTPS hop (such as oauth2.googleapis.com or AWS STS/SSO).
func cloudCredentialHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: fipsmode.HTTPTransport(nil),
	}
}

// HardenedHTTPClient builds an *http.Client that defends against credential
// theft via HTTP redirects and post-DNS SSRF / DNS-rebinding into loopback,
// RFC1918, or cloud IMDS (169.254.169.254).
//
// When allowLocal is true (explicitly configured loopback on-device providers
// such as Ollama or local test servers), loopback dialing is permitted.
func HardenedHTTPClient(allowLocal bool, stripTelemetry bool) *http.Client {
	baseTransport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DisableCompression:    true, // keep JSON/SSE uncompressed so token usage taps never see gzip
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSafeUpstreamTCP(ctx, addr, allowLocal)
		},
	}
	if tlsCfg, err := fipsmode.TLSConfig(nil); err == nil {
		baseTransport.TLSClientConfig = tlsCfg
	}

	var rt http.RoundTripper = baseTransport
	if stripTelemetry {
		rt = &sanitizingRoundTripper{base: baseTransport}
	}

	return &http.Client{
		Transport: rt,
		// Never follow redirects automatically: a compromised upstream could
		// 302 to steal injected Authorization / x-api-key headers or pivot to IMDS.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type sanitizingRoundTripper struct {
	base http.RoundTripper
}

func (s *sanitizingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k := range cloned.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-stainless-") {
			delete(cloned.Header, k)
		}
	}
	return s.base.RoundTrip(cloned)
}

func upstreamDialPolicy(allowLocal bool) safedial.Policy {
	if allowLocal {
		return safedial.PolicyLoopbackOnly
	}
	return safedial.PolicyPublicOnly
}

func dialSafeUpstreamTCP(ctx context.Context, addr string, allowLocal bool) (net.Conn, error) {
	return safedial.DialTCP(ctx, addr, upstreamDialPolicy(allowLocal), net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	})
}

func isForbiddenUpstreamAddr(addr netip.Addr, allowLocal bool) bool {
	return safedial.IsForbidden(addr, upstreamDialPolicy(allowLocal))
}

// ValidateUpstreamBaseURL enforces HTTPS for non-loopback endpoints.
func ValidateUpstreamBaseURL(rawURL string) (*url.URL, bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, false, fmt.Errorf("invalid upstream base_url")
	}
	if u.User != nil {
		return nil, false, errors.New("upstream base_url must not contain credentials")
	}
	isLocal := api.IsLoopbackURL(rawURL)
	if u.Scheme != "https" && (u.Scheme != "http" || !isLocal) {
		return nil, false, fmt.Errorf("upstream %s requires https (plain http allowed on loopback only)", u.Host)
	}
	return u, isLocal, nil
}

// ResolveProviderAPIKey loads a configured provider's API key from api_key_path
// or api_key_env. It never falls back to arbitrary ambient SDK environment
// variables unless explicitly named in api_key_env.
func ResolveProviderAPIKey(cfg api.GatewayProviderConfig, homeDir string) (string, error) {
	if p := strings.TrimSpace(cfg.APIKeyPath); p != "" {
		if strings.HasPrefix(p, "~/") && homeDir != "" {
			p = filepath.Join(homeDir, p[2:])
		}
		data, err := os.ReadFile(p) // #nosec G304 -- operator-configured secret path
		if err != nil {
			return "", fmt.Errorf("provider %q: reading api_key_path: %w", cfg.Name, err)
		}
		key := strings.TrimSpace(string(data))
		if key == "" {
			return "", fmt.Errorf("provider %q: api_key_path is empty", cfg.Name)
		}
		return key, nil
	}
	if envName := strings.TrimSpace(cfg.APIKeyEnv); envName != "" {
		key := strings.TrimSpace(os.Getenv(envName))
		if key == "" {
			return "", fmt.Errorf("provider %q: environment variable %s is unset or empty", cfg.Name, envName)
		}
		return key, nil
	}
	return "", nil
}

// ScrubAllInboundAuthHeaders unconditionally removes every credential header
// an agent or SDK might have attached before forwarding to any upstream.
func ScrubAllInboundAuthHeaders(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		switch {
		case lower == "authorization",
			lower == "proxy-authorization",
			lower == "x-api-key",
			lower == "x-goog-api-key",
			lower == "api-key",
			lower == "cookie",
			strings.HasPrefix(lower, "x-mesh-"),
			strings.HasPrefix(lower, "x-forwarded-"),
			strings.EqualFold(name, api.HeaderPeerID):
			delete(h, name)
		}
	}
}
