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

// Package oauthdpop implements OAuth 2.1 with Client ID Metadata Documents
// (CIMD), PKCE (RFC 7636), private_key_jwt (RFC 7523), RFC 9207 issuer check,
// RFC 9728/8414 discovery, RFC 7009 revocation, and RFC 9449 DPoP
// sender-constrained tokens with strict per-principal isolation.
package oauthdpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/httpsig"
)

const (
	// ClientAssertionTypeJWTBearer is RFC 7523's private_key_jwt assertion type.
	ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	maxMetadataBytes     = 1 << 20
	pendingAuthTTL       = 10 * time.Minute
	clientAssertionTTL   = 60 * time.Second
	tokenRefreshSkew     = 30 * time.Second
	defaultAccessTTLSecs = 3600

	maxPendingFlows = 4096
	maxVaultTokens  = 10000
	maxVaultNonces  = 10000
)

// ErrInteractionRequired signals that the calling principal has no valid token
// covering the requested scopes and must complete browser OAuth consent.
var ErrInteractionRequired = errors.New("oauth interaction required")

// ErrCallbackPrincipalMismatch signals that the authenticated browser session
// completing /oauth/callback does not match the principal that initiated state.
var ErrCallbackPrincipalMismatch = errors.New("oauth callback principal mismatch")

var errInvalidGrant = errors.New("oauth invalid_grant")

// DiscoverOptions controls security constraints during OAuth metadata discovery.
type DiscoverOptions struct {
	// AllowInsecureHTTP permits http:// origins and endpoints (test-only).
	AllowInsecureHTTP bool
}

// ProtectedResourceMetadata is RFC 9728 protected resource metadata.
type ProtectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers,omitempty"`
	ScopesSupported      []string `json:"scopes_supported,omitempty"`
}

// AuthServerMetadata is RFC 8414 authorization server metadata with RFC 9728
// protected_resources and RFC 9449 DPoP algorithm fields.
type AuthServerMetadata struct {
	Issuer                               string   `json:"issuer"`
	AuthorizationEndpoint                string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                        string   `json:"token_endpoint"`
	RevocationEndpoint                   string   `json:"revocation_endpoint,omitempty"`
	PushedAuthorizationRequestEndpoint   string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RequirePushedAuthorizationRequests   bool     `json:"require_pushed_authorization_requests,omitempty"`
	GrantTypesSupported                  []string `json:"grant_types_supported,omitempty"`
	ResponseTypesSupported               []string `json:"response_types_supported,omitempty"`
	ScopesSupported                      []string `json:"scopes_supported,omitempty"`
	ProtectedResources                   []string `json:"protected_resources,omitempty"`
	TokenEndpointAuthMethodsSupported    []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	DPoPSigningAlgValuesSupported        []string `json:"dpop_signing_alg_values_supported,omitempty"`
	AuthorizationResponseIssParamSupport bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

// SupportsDPoP reports whether the authorization server advertises ES256 DPoP.
func (m *AuthServerMetadata) SupportsDPoP() bool {
	if m == nil {
		return false
	}
	return slices.Contains(m.DPoPSigningAlgValuesSupported, httpsig.AlgES256)
}

// ClientMetadata is an OAuth Client ID Metadata Document (CIMD).
type ClientMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	JWKSURI                 string   `json:"jwks_uri"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
}

// NewSafeHTTPClient builds an HTTP client that disables automatic redirect
// following (preventing credential/DPoP/Poppy-Session leakage across redirects)
// and blocks dials to private, loopback, link-local, CGNAT, and metadata IPs
// unless allowLoopback is true (tests).
func NewSafeHTTPClient(timeout time.Duration, allowLoopback bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		var safeIP string
		for _, ipAddr := range ips {
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			parsed = parsed.Unmap()
			if !isAllowedDialIP(parsed, allowLoopback) {
				return nil, fmt.Errorf("refusing SSRF dial to disallowed IP %s for host %q", parsed, host)
			}
			if safeIP == "" {
				safeIP = parsed.String()
			}
		}
		if safeIP == "" {
			return nil, fmt.Errorf("no routable IP found for %q", host)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP, port))
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isAllowedDialIP(ip netip.Addr, allowLoopback bool) bool {
	if allowLoopback && ip.IsLoopback() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnatPrefix.Contains(ip) {
		return false
	}
	if ip == netip.MustParseAddr("fd00:ec2::254") {
		return false
	}
	return ip.IsGlobalUnicast()
}

func noRedirectClient(base *http.Client) *http.Client {
	if base == nil {
		return NewSafeHTTPClient(10*time.Second, false)
	}
	cloned := *base
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cloned
}

// BuildClientMetadata builds a CIMD whose jwks_uri and redirect_uris share the
// client_id origin (PAP §4.1), enforcing strict CIMD URL rules.
func BuildClientMetadata(clientID, clientName, jwksURI, redirectURI string) (*ClientMetadata, error) {
	return BuildClientMetadataWithOptions(clientID, clientName, jwksURI, redirectURI, DiscoverOptions{})
}

// BuildClientMetadataWithOptions builds a CIMD with explicit transport options.
func BuildClientMetadataWithOptions(clientID, clientName, jwksURI, redirectURI string, opts DiscoverOptions) (*ClientMetadata, error) {
	cidURL, err := parseStrictCIMDURL(clientID, opts.AllowInsecureHTTP, true)
	if err != nil {
		return nil, fmt.Errorf("invalid client_id %q: %w", clientID, err)
	}
	jwksURL, err := parseStrictCIMDURL(jwksURI, opts.AllowInsecureHTTP, true)
	if err != nil {
		return nil, fmt.Errorf("invalid jwks_uri %q: %w", jwksURI, err)
	}
	if !strings.EqualFold(jwksURL.Scheme, cidURL.Scheme) || !strings.EqualFold(jwksURL.Host, cidURL.Host) {
		return nil, fmt.Errorf("jwks_uri %q must share scheme and host with client_id %q", jwksURI, clientID)
	}
	redirURL, err := parseStrictCIMDURL(redirectURI, opts.AllowInsecureHTTP || isLoopbackLiteral(redirectURI), false)
	if err != nil {
		return nil, fmt.Errorf("invalid redirect_uri %q: %w", redirectURI, err)
	}
	sameOrigin := strings.EqualFold(redirURL.Scheme, cidURL.Scheme) && strings.EqualFold(redirURL.Host, cidURL.Host)
	if !sameOrigin && !isLoopbackIPLiteral(redirURL.Hostname()) {
		return nil, fmt.Errorf("redirect_uri %q must share origin with client_id %q or use a loopback IP literal", redirectURI, clientID)
	}
	return &ClientMetadata{
		ClientID:                clientID,
		ClientName:              clientName,
		JWKSURI:                 jwksURI,
		RedirectURIs:            []string{redirectURI},
		TokenEndpointAuthMethod: "private_key_jwt",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
	}, nil
}

func isLoopbackIPLiteral(h string) bool {
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func isLoopbackLiteral(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isLoopbackIPLiteral(u.Hostname())
}

func parseStrictCIMDURL(raw string, allowHTTP, requireNonRootPath bool) (*url.URL, error) {
	u, err := validateEndpointURL(raw, allowHTTP)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("must not contain query parameters")
	}
	if requireNonRootPath && (u.Path == "" || u.Path == "/") {
		return nil, errors.New("must contain a non-root path")
	}
	return u, nil
}

func validateEndpointURL(raw string, allowHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("URL is empty")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, errors.New("URL contains control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowHTTP || scheme != "http") {
		return nil, fmt.Errorf("URL scheme %q is not allowed (requires https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("URL host is empty")
	}
	if u.User != nil {
		return nil, errors.New("URL must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, errors.New("URL must not contain fragment")
	}
	if api.HasDotSegment(u.Path) {
		return nil, errors.New("URL must not contain dot segments")
	}
	if _, err := httpsig.NormalizeAuthority(u.Host, scheme); err != nil {
		return nil, fmt.Errorf("invalid URL authority: %w", err)
	}
	return u, nil
}

func parseExactOrigin(raw string, allowHTTP bool) (string, error) {
	u, err := validateEndpointURL(raw, allowHTTP)
	if err != nil {
		return "", err
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("origin %q must not contain a path", raw)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("origin %q must not contain query parameters", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	auth, err := httpsig.NormalizeAuthority(u.Host, scheme)
	if err != nil {
		return "", err
	}
	return scheme + "://" + auth, nil
}

// DiscoverAuthServer resolves RFC 9728 protected resource metadata and RFC 8414
// authorization server metadata for resourceOrigin (strict https-only).
func DiscoverAuthServer(ctx context.Context, client *http.Client, resourceOrigin, preferredIssuer string) (*ProtectedResourceMetadata, *AuthServerMetadata, error) {
	return DiscoverAuthServerWithOptions(ctx, client, resourceOrigin, preferredIssuer, DiscoverOptions{})
}

// DiscoverAuthServerWithOptions resolves RFC 9728 + RFC 8414 metadata,
// unconditionally verifying issuer consistency, protected_resources binding,
// private_key_jwt support, and HTTPS endpoint validity (PAP §3.2).
func DiscoverAuthServerWithOptions(ctx context.Context, client *http.Client, resourceOrigin, preferredIssuer string, opts DiscoverOptions) (*ProtectedResourceMetadata, *AuthServerMetadata, error) {
	client = noRedirectClient(client)
	origin, err := parseExactOrigin(resourceOrigin, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid resource origin %q: %w", resourceOrigin, err)
	}

	prmURL := origin + "/.well-known/oauth-protected-resource"
	prmBody, status, err := fetchJSON(ctx, client, prmURL)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch protected resource metadata %s: %w", prmURL, err)
	}
	if status == http.StatusNotFound {
		if preferredIssuer != "" {
			return nil, nil, fmt.Errorf("protected resource metadata 404 while issuer %q was declared", preferredIssuer)
		}
		return nil, nil, nil
	}
	if status != http.StatusOK {
		return nil, nil, fmt.Errorf("protected resource metadata %s returned HTTP %d", prmURL, status)
	}
	var prm ProtectedResourceMetadata
	if err := json.Unmarshal(prmBody, &prm); err != nil {
		return nil, nil, fmt.Errorf("decode protected resource metadata: %w", err)
	}
	prmOrigin, err := parseExactOrigin(prm.Resource, opts.AllowInsecureHTTP)
	if err != nil || prmOrigin != origin {
		return nil, nil, fmt.Errorf("protected resource metadata resource %q does not match %q", prm.Resource, origin)
	}
	if len(prm.AuthorizationServers) == 0 {
		if preferredIssuer != "" {
			return nil, nil, fmt.Errorf("no authorization_servers listed while issuer %q was declared", preferredIssuer)
		}
		return &prm, nil, nil
	}

	issuer := prm.AuthorizationServers[0]
	if preferredIssuer != "" {
		if !slices.Contains(prm.AuthorizationServers, preferredIssuer) {
			return nil, nil, fmt.Errorf("preferred issuer %q not listed in authorization_servers %v", preferredIssuer, prm.AuthorizationServers)
		}
		issuer = preferredIssuer
	} else if len(prm.AuthorizationServers) > 1 {
		return nil, nil, fmt.Errorf("multiple authorization_servers %v require explicit preferred issuer", prm.AuthorizationServers)
	}

	asURL, err := authServerMetadataURL(issuer, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, nil, err
	}
	asBody, status, err := fetchJSON(ctx, client, asURL)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch authorization server metadata %s: %w", asURL, err)
	}
	if status != http.StatusOK {
		return nil, nil, fmt.Errorf("authorization server metadata %s returned HTTP %d", asURL, status)
	}
	var asMeta AuthServerMetadata
	if err := json.Unmarshal(asBody, &asMeta); err != nil {
		return nil, nil, fmt.Errorf("decode authorization server metadata: %w", err)
	}
	if asMeta.Issuer != issuer {
		return nil, nil, fmt.Errorf("authorization server metadata issuer %q does not match %q", asMeta.Issuer, issuer)
	}
	// Unconditionally require protected_resources to bind this resource origin
	// so a malicious merchant cannot point at another merchant's AS and exfiltrate
	// tokens or correlate pairwise identities.
	if len(asMeta.ProtectedResources) == 0 || !containsExactOrigin(asMeta.ProtectedResources, origin, opts.AllowInsecureHTTP) {
		return nil, nil, fmt.Errorf("authorization server %q does not bind %q in protected_resources %v", issuer, origin, asMeta.ProtectedResources)
	}
	if asMeta.RequirePushedAuthorizationRequests {
		return nil, nil, fmt.Errorf("authorization server %q requires Pushed Authorization Requests (PAR), which is not supported", issuer)
	}
	if len(asMeta.TokenEndpointAuthMethodsSupported) > 0 && !slices.Contains(asMeta.TokenEndpointAuthMethodsSupported, "private_key_jwt") {
		return nil, nil, fmt.Errorf("authorization server %q does not advertise private_key_jwt support", issuer)
	}
	if _, err := validateEndpointURL(asMeta.TokenEndpoint, opts.AllowInsecureHTTP); err != nil {
		return nil, nil, fmt.Errorf("invalid token_endpoint %q: %w", asMeta.TokenEndpoint, err)
	}
	if asMeta.AuthorizationEndpoint != "" {
		if _, err := validateEndpointURL(asMeta.AuthorizationEndpoint, opts.AllowInsecureHTTP); err != nil {
			return nil, nil, fmt.Errorf("invalid authorization_endpoint %q: %w", asMeta.AuthorizationEndpoint, err)
		}
	}
	if asMeta.RevocationEndpoint != "" {
		if _, err := validateEndpointURL(asMeta.RevocationEndpoint, opts.AllowInsecureHTTP); err != nil {
			return nil, nil, fmt.Errorf("invalid revocation_endpoint %q: %w", asMeta.RevocationEndpoint, err)
		}
	}
	return &prm, &asMeta, nil
}

func authServerMetadataURL(issuer string, allowHTTP bool) (string, error) {
	u, err := validateEndpointURL(issuer, allowHTTP)
	if err != nil {
		return "", fmt.Errorf("invalid issuer URL %q: %w", issuer, err)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("issuer URL %q must not contain query parameters", issuer)
	}
	scheme := strings.ToLower(u.Scheme)
	auth, err := httpsig.NormalizeAuthority(u.Host, scheme)
	if err != nil {
		return "", err
	}
	trimmedPath := strings.TrimRight(u.Path, "/")
	if trimmedPath == "" {
		return scheme + "://" + auth + "/.well-known/oauth-authorization-server", nil
	}
	return scheme + "://" + auth + "/.well-known/oauth-authorization-server" + trimmedPath, nil
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	auth, err := httpsig.NormalizeAuthority(u.Host, scheme)
	if err != nil {
		return ""
	}
	return scheme + "://" + auth
}

func containsExactOrigin(resources []string, origin string, allowHTTP bool) bool {
	for _, r := range resources {
		parsed, err := parseExactOrigin(r, allowHTTP)
		if err == nil && parsed == origin {
			return true
		}
	}
	return false
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxMetadataBytes {
		return nil, resp.StatusCode, fmt.Errorf("JSON metadata response exceeds %d bytes", maxMetadataBytes)
	}
	if resp.StatusCode == http.StatusOK {
		if ct := resp.Header.Get("Content-Type"); ct != "" && !isJSONContentType(ct) {
			return nil, resp.StatusCode, fmt.Errorf("unexpected Content-Type %q (expected JSON)", ct)
		}
	}
	return body, resp.StatusCode, nil
}

// BuildClientAssertion creates an ES256 private_key_jwt client assertion per
// RFC 7523 and PAP §4.1 (aud MUST be the issuer string, exp <= iat + 5m).
func BuildClientAssertion(key *httpsig.Key, clientID, issuer string, now time.Time) (string, error) {
	if key == nil || key.Signer == nil || key.KID == "" {
		return "", errors.New("client signing key with KID is required")
	}
	ecKey, ok := key.Signer.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return "", fmt.Errorf("client assertion requires ES256 P-256 key, got %T", key.Signer)
	}
	jti, err := randomToken(18)
	if err != nil {
		return "", err
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": clientID,
		"sub": clientID,
		"aud": issuer,
		"iat": now.Unix(),
		"exp": now.Add(clientAssertionTTL).Unix(),
		"jti": jti,
	})
	tok.Header["kid"] = key.KID
	return tok.SignedString(ecKey)
}

// BuildDPoPProof constructs an RFC 9449 ES256 DPoP proof JWT bound to htm,
// htu (query and fragment stripped), optional accessToken (ath), and optional nonce.
func BuildDPoPProof(dpopKey *ecdsa.PrivateKey, method, rawURL, accessToken, nonce string, now time.Time) (string, error) {
	if dpopKey == nil {
		return "", errors.New("DPoP key is required")
	}
	pubJWK, err := httpsig.PublicJWKFromSigner(dpopKey)
	if err != nil {
		return "", err
	}
	htu, err := StripQueryAndFragment(rawURL)
	if err != nil {
		return "", err
	}
	jti, err := randomToken(18)
	if err != nil {
		return "", err
	}
	claims := jwt.MapClaims{
		"htm": strings.ToUpper(method),
		"htu": htu,
		"iat": now.Unix(),
		"jti": jti,
	}
	if accessToken != "" {
		claims["ath"] = AccessTokenHash(accessToken)
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "dpop+jwt"
	tok.Header["jwk"] = map[string]string{
		"kty": pubJWK.Kty,
		"crv": pubJWK.Crv,
		"x":   pubJWK.X,
		"y":   pubJWK.Y,
	}
	return tok.SignedString(dpopKey)
}

// AccessTokenHash computes RFC 9449 / PAP §5.2 ath: base64url(SHA-256(token)).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// StripQueryAndFragment returns canonical scheme://host/path with query,
// fragment, and userinfo removed and default ports stripped (RFC 9449 §4.2).
func StripQueryAndFragment(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	auth, err := httpsig.NormalizeAuthority(u.Host, scheme)
	if err != nil {
		return "", fmt.Errorf("invalid URL authority %q: %w", rawURL, err)
	}
	u.Scheme = scheme
	u.Host = auth
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path == "" {
		u.Path = "/"
		u.RawPath = ""
	}
	return u.String(), nil
}

// TokenBundle is a snapshot of a principal's stored OAuth credentials for one issuer.
// It is kept strictly inside the egress plugin and never returned to callers.
type TokenBundle struct {
	AccessToken  string
	TokenType    string // "Bearer" or "DPoP"
	RefreshToken string
	Scopes       []string
	ExpiresAt    time.Time
	DPoPKey      *ecdsa.PrivateKey
}

func cloneTokenBundle(b *TokenBundle) *TokenBundle {
	if b == nil {
		return nil
	}
	cp := *b
	cp.Scopes = slices.Clone(b.Scopes)
	return &cp
}

// CoversScopes reports whether the token covers every scope in required.
func (b *TokenBundle) CoversScopes(required []string) bool {
	if b == nil || b.AccessToken == "" {
		return false
	}
	if len(required) == 0 {
		return true
	}
	have := make(map[string]bool, len(b.Scopes))
	for _, s := range b.Scopes {
		have[s] = true
	}
	for _, req := range required {
		if !have[req] {
			return false
		}
	}
	return true
}

// CallbackResult summarizes an OAuth callback without exposing secret tokens.
type CallbackResult struct {
	Principal string
	Issuer    string
	Scopes    []string
	TokenType string
}

type principalIssuerKey struct {
	principal string
	issuer    string
}

type nonceKey struct {
	principal       string
	origin          string
	isTokenEndpoint bool
}

type pendingAuth struct {
	principal    string
	issuer       string
	authMeta     *AuthServerMetadata
	codeVerifier string
	redirectURI  string
	scopes       []string
	expiresAt    time.Time
}

type refreshWaiter struct {
	done   chan struct{}
	bundle *TokenBundle
	err    error
}

// Vault manages per-(X-Mesh-Principal, issuer) OAuth tokens, DPoP keys, PKCE
// state, and DPoP nonces in memory with bounded caches and singleflight refresh.
type Vault struct {
	clientID          string
	redirectURI       string
	platformKey       *httpsig.Key
	httpClient        *http.Client
	allowInsecureHTTP bool

	mu              sync.Mutex
	now             func() time.Time
	tokens          map[principalIssuerKey]*TokenBundle
	dpopKeys        map[principalIssuerKey]*ecdsa.PrivateKey
	pending         map[string]*pendingAuth
	nonces          map[nonceKey]string
	refreshInFlight map[principalIssuerKey]*refreshWaiter
}

// NewVault creates an isolated per-principal OAuth 2.1 + DPoP vault.
func NewVault(clientID, redirectURI string, platformKey *httpsig.Key, httpClient *http.Client) *Vault {
	return &Vault{
		clientID:        clientID,
		redirectURI:     redirectURI,
		platformKey:     platformKey,
		httpClient:      noRedirectClient(httpClient),
		now:             time.Now,
		tokens:          make(map[principalIssuerKey]*TokenBundle),
		dpopKeys:        make(map[principalIssuerKey]*ecdsa.PrivateKey),
		pending:         make(map[string]*pendingAuth),
		nonces:          make(map[nonceKey]string),
		refreshInFlight: make(map[principalIssuerKey]*refreshWaiter),
	}
}

// SetAllowInsecureHTTP enables http:// OAuth endpoints for local unit tests only.
func (v *Vault) SetAllowInsecureHTTP(allow bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.allowInsecureHTTP = allow
}

func (v *Vault) allowsInsecureHTTP() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.allowInsecureHTTP
}

// SetClock overrides the clock for deterministic unit testing.
func (v *Vault) SetClock(fn func() time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.now = fn
}

func (v *Vault) nowLocked() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

func (v *Vault) currentTime() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nowLocked()
}

// getOrCreateDPoPKey generates an ECDSA P-256 key outside v.mu if needed.
func (v *Vault) getOrCreateDPoPKey(key principalIssuerKey) (*ecdsa.PrivateKey, error) {
	v.mu.Lock()
	if k, ok := v.dpopKeys[key]; ok {
		v.mu.Unlock()
		return k, nil
	}
	v.mu.Unlock()

	generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate DPoP key: %w", err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.dpopKeys[key]; ok {
		return k, nil
	}
	if len(v.dpopKeys) >= maxVaultTokens {
		return nil, errors.New("vault DPoP key capacity exceeded")
	}
	v.dpopKeys[key] = generated
	return generated, nil
}

// Nonce returns the most recently observed resource-server DPoP-Nonce for (principal, rawURL).
func (v *Vault) Nonce(principal, rawURL string) string {
	return v.getNonce(principal, rawURL, false)
}

// SetNonce stores an updated resource-server DPoP-Nonce for (principal, rawURL).
func (v *Vault) SetNonce(principal, rawURL, nonce string) {
	v.setNonce(principal, rawURL, false, nonce)
}

func (v *Vault) getNonce(principal, rawURL string, isToken bool) string {
	origin := normalizeOrigin(rawURL)
	if origin == "" {
		return ""
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nonces[nonceKey{principal: principal, origin: origin, isTokenEndpoint: isToken}]
}

func (v *Vault) setNonce(principal, rawURL string, isToken bool, nonce string) {
	if nonce == "" {
		return
	}
	origin := normalizeOrigin(rawURL)
	if origin == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.nonces) >= maxVaultNonces {
		clear(v.nonces)
	}
	v.nonces[nonceKey{principal: principal, origin: origin, isTokenEndpoint: isToken}] = nonce
}

// StartAuthCodeFlow starts an OAuth 2.1 Direct Sign-In flow with PKCE S256
// and returns the browser authorization URL.
func (v *Vault) StartAuthCodeFlow(principal string, authMeta *AuthServerMetadata, scopes []string) (string, error) {
	if strings.TrimSpace(principal) == "" {
		return "", errors.New("principal is required")
	}
	if authMeta == nil || authMeta.AuthorizationEndpoint == "" {
		return "", errors.New("authorization server does not advertise authorization_endpoint")
	}
	authURL, err := validateEndpointURL(authMeta.AuthorizationEndpoint, v.allowsInsecureHTTP())
	if err != nil {
		return "", fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	state, err := randomToken(24)
	if err != nil {
		return "", err
	}
	verifier, err := randomToken(32)
	if err != nil {
		return "", err
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", v.clientID)
	q.Set("redirect_uri", v.redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("prompt", "consent")
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	} else {
		q.Del("scope")
	}
	authURL.RawQuery = q.Encode()

	v.mu.Lock()
	now := v.nowLocked()
	for k, p := range v.pending {
		if now.After(p.expiresAt) {
			delete(v.pending, k)
		}
	}
	if len(v.pending) >= maxPendingFlows {
		v.mu.Unlock()
		return "", errors.New("too many pending OAuth authorization flows")
	}
	v.pending[state] = &pendingAuth{
		principal:    principal,
		issuer:       authMeta.Issuer,
		authMeta:     authMeta,
		codeVerifier: verifier,
		redirectURI:  v.redirectURI,
		scopes:       slices.Clone(scopes),
		expiresAt:    now.Add(pendingAuthTTL),
	}
	v.mu.Unlock()

	return authURL.String(), nil
}

func singleQueryParam(query url.Values, name string) (string, error) {
	vals := query[name]
	if len(vals) > 1 {
		return "", fmt.Errorf("duplicate OAuth callback parameter %q", name)
	}
	if len(vals) == 0 {
		return "", nil
	}
	return vals[0], nil
}

// HandleCallback validates state, single-valued query parameters, optional
// authenticatedPrincipal (anti-login-CSRF binding), and RFC 9207 iss, then
// exchanges the authorization code with PKCE + private_key_jwt (+ DPoP when
// supported) and stores the resulting tokens under the originating principal.
// When authenticatedPrincipal is non-empty, it MUST match pending.principal.
func (v *Vault) HandleCallback(ctx context.Context, query url.Values, authenticatedPrincipal string) (*CallbackResult, error) {
	state, err := singleQueryParam(query, "state")
	if err != nil {
		return nil, err
	}
	if state == "" {
		return nil, errors.New("missing state parameter")
	}
	gotIss, err := singleQueryParam(query, "iss")
	if err != nil {
		return nil, err
	}
	errCode, err := singleQueryParam(query, "error")
	if err != nil {
		return nil, err
	}
	errDesc, err := singleQueryParam(query, "error_description")
	if err != nil {
		return nil, err
	}
	code, err := singleQueryParam(query, "code")
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	pending, ok := v.pending[state]
	if ok {
		// Reject principal mismatch before consuming state only if mismatched;
		// always consume state on match/expiry to prevent replay.
		if authenticatedPrincipal != "" && pending.principal != authenticatedPrincipal {
			v.mu.Unlock()
			return nil, ErrCallbackPrincipalMismatch
		}
		delete(v.pending, state)
	}
	now := v.nowLocked()
	v.mu.Unlock()

	if !ok {
		return nil, errors.New("unknown or already-used OAuth state")
	}
	if now.After(pending.expiresAt) {
		return nil, errors.New("OAuth state expired")
	}

	// RFC 9207 / PAP §4.2: unconditionally require iss match (even on error responses).
	if gotIss != pending.issuer {
		return nil, fmt.Errorf("OAuth callback iss %q does not match expected issuer %q", gotIss, pending.issuer)
	}

	if errCode != "" {
		return nil, fmt.Errorf("authorization denied (%s): %s", errCode, errDesc)
	}
	if code == "" {
		return nil, errors.New("missing authorization code")
	}

	key := principalIssuerKey{principal: pending.principal, issuer: pending.issuer}
	dpopKey, err := v.getOrCreateDPoPKey(key)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {pending.redirectURI},
		"code_verifier": {pending.codeVerifier},
		"client_id":     {v.clientID},
	}
	bundle, err := v.exchangeToken(ctx, pending.principal, pending.authMeta, form, dpopKey, pending.scopes)
	if err != nil {
		return nil, err
	}

	var oldRefresh string
	v.mu.Lock()
	if prev := v.tokens[key]; prev != nil && prev.RefreshToken != "" && prev.RefreshToken != bundle.RefreshToken {
		oldRefresh = prev.RefreshToken
	}
	if _, exists := v.tokens[key]; !exists && len(v.tokens) >= maxVaultTokens {
		v.mu.Unlock()
		return nil, errors.New("vault token capacity exceeded")
	}
	v.tokens[key] = bundle
	v.mu.Unlock()

	// Best-effort RFC 7009 revocation of the superseded refresh token on re-consent.
	if oldRefresh != "" && pending.authMeta.RevocationEndpoint != "" {
		_ = v.revokeToken(ctx, pending.authMeta, oldRefresh, "refresh_token")
	}

	return &CallbackResult{
		Principal: pending.principal,
		Issuer:    pending.issuer,
		Scopes:    slices.Clone(bundle.Scopes),
		TokenType: bundle.TokenType,
	}, nil
}

func (v *Vault) revokeToken(ctx context.Context, authMeta *AuthServerMetadata, token, tokenTypeHint string) error {
	if _, err := validateEndpointURL(authMeta.RevocationEndpoint, v.allowsInsecureHTTP()); err != nil {
		return err
	}
	assertion, err := BuildClientAssertion(v.platformKey, v.clientID, authMeta.Issuer, v.currentTime())
	if err != nil {
		return err
	}
	form := url.Values{
		"token":                 {token},
		"token_type_hint":       {tokenTypeHint},
		"client_id":             {v.clientID},
		"client_assertion_type": {ClientAssertionTypeJWTBearer},
		"client_assertion":      {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authMeta.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return nil
}

// GetToken returns a cloned valid token bundle for (principal, issuer) covering
// requiredScopes, refreshing transparently (coalesced across concurrent callers)
// if needed. Returns ErrInteractionRequired when no matching grant exists or
// refresh fails with invalid_grant.
func (v *Vault) GetToken(ctx context.Context, principal string, authMeta *AuthServerMetadata, requiredScopes []string) (*TokenBundle, error) {
	if strings.TrimSpace(principal) == "" {
		return nil, errors.New("principal is required")
	}
	if authMeta == nil || authMeta.Issuer == "" {
		return nil, ErrInteractionRequired
	}
	key := principalIssuerKey{principal: principal, issuer: authMeta.Issuer}

	v.mu.Lock()
	existing := v.tokens[key]
	now := v.nowLocked()
	if existing == nil || !existing.CoversScopes(requiredScopes) {
		v.mu.Unlock()
		return nil, ErrInteractionRequired
	}
	if existing.AccessToken != "" && now.Add(tokenRefreshSkew).Before(existing.ExpiresAt) {
		out := cloneTokenBundle(existing)
		v.mu.Unlock()
		return out, nil
	}
	if existing.RefreshToken == "" {
		v.mu.Unlock()
		return nil, ErrInteractionRequired
	}
	// Coalesce concurrent refreshes for the same (principal, issuer) so OAuth 2.1
	// refresh-token rotation never sees duplicate concurrent refresh requests.
	if waiter, inFlight := v.refreshInFlight[key]; inFlight {
		v.mu.Unlock()
		select {
		case <-waiter.done:
			if waiter.err != nil {
				return nil, waiter.err
			}
			if !waiter.bundle.CoversScopes(requiredScopes) {
				return nil, ErrInteractionRequired
			}
			return cloneTokenBundle(waiter.bundle), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	waiter := &refreshWaiter{done: make(chan struct{})}
	v.refreshInFlight[key] = waiter
	existingCopy := cloneTokenBundle(existing)
	v.mu.Unlock()

	// Do not pass subset requiredScopes on refresh so all granted scopes stay intact.
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {existingCopy.RefreshToken},
		"client_id":     {v.clientID},
	}
	refreshed, err := v.exchangeToken(ctx, principal, authMeta, form, existingCopy.DPoPKey, existingCopy.Scopes)
	if err != nil {
		if errors.Is(err, errInvalidGrant) {
			v.mu.Lock()
			if cur := v.tokens[key]; cur != nil && cur.RefreshToken == existingCopy.RefreshToken {
				delete(v.tokens, key)
			}
			delete(v.refreshInFlight, key)
			v.mu.Unlock()
			waiter.err = ErrInteractionRequired
			close(waiter.done)
			return nil, ErrInteractionRequired
		}
		wrapped := fmt.Errorf("refresh token failed: %w", err)
		v.mu.Lock()
		delete(v.refreshInFlight, key)
		v.mu.Unlock()
		waiter.err = wrapped
		close(waiter.done)
		return nil, wrapped
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = existingCopy.RefreshToken
	}

	v.mu.Lock()
	v.tokens[key] = refreshed
	delete(v.refreshInFlight, key)
	v.mu.Unlock()

	waiter.bundle = refreshed
	close(waiter.done)
	if !refreshed.CoversScopes(requiredScopes) {
		return nil, ErrInteractionRequired
	}
	return cloneTokenBundle(refreshed), nil
}

func (v *Vault) exchangeToken(
	ctx context.Context,
	principal string,
	authMeta *AuthServerMetadata,
	baseForm url.Values,
	dpopKey *ecdsa.PrivateKey,
	requestedScopes []string,
) (*TokenBundle, error) {
	tokenURL := authMeta.TokenEndpoint
	if _, err := validateEndpointURL(tokenURL, v.allowsInsecureHTTP()); err != nil {
		return nil, fmt.Errorf("invalid token_endpoint %q: %w", tokenURL, err)
	}
	useDPoP := authMeta.SupportsDPoP()
	if useDPoP && dpopKey == nil {
		return nil, errors.New("DPoP key is required when authorization server supports DPoP")
	}

	var lastErrCode string
	var lastStatus int
	for attempt := 0; attempt < 2; attempt++ {
		now := v.currentTime()
		assertion, err := BuildClientAssertion(v.platformKey, v.clientID, authMeta.Issuer, now)
		if err != nil {
			return nil, fmt.Errorf("build client assertion: %w", err)
		}
		form := url.Values{}
		for k, vals := range baseForm {
			form[k] = slices.Clone(vals)
		}
		form.Set("client_assertion_type", ClientAssertionTypeJWTBearer)
		form.Set("client_assertion", assertion)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		if useDPoP {
			proof, err := BuildDPoPProof(dpopKey, http.MethodPost, tokenURL, "", v.getNonce(principal, tokenURL, true), now)
			if err != nil {
				return nil, fmt.Errorf("build token DPoP proof: %w", err)
			}
			req.Header.Set("DPoP", proof)
		}

		resp, err := v.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("token request failed: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if len(body) > maxMetadataBytes {
			return nil, fmt.Errorf("token endpoint response exceeds %d bytes", maxMetadataBytes)
		}
		newNonce := resp.Header.Get("DPoP-Nonce")
		if newNonce != "" {
			v.setNonce(principal, tokenURL, true, newNonce)
		}
		lastStatus = resp.StatusCode

		if resp.StatusCode != http.StatusOK {
			var errResp struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(body, &errResp)
			lastErrCode = errResp.Error
			if resp.StatusCode == http.StatusBadRequest && useDPoP && attempt == 0 && errResp.Error == "use_dpop_nonce" && newNonce != "" {
				continue
			}
			if errResp.Error == "invalid_grant" {
				return nil, fmt.Errorf("%w (HTTP %d)", errInvalidGrant, resp.StatusCode)
			}
			if errResp.Error != "" {
				return nil, fmt.Errorf("token endpoint rejected request (HTTP %d, error=%s)", resp.StatusCode, errResp.Error)
			}
			return nil, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
		}

		if ct := resp.Header.Get("Content-Type"); ct != "" && !isJSONContentType(ct) {
			return nil, fmt.Errorf("token endpoint returned non-JSON Content-Type %q", ct)
		}
		var tokResp struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
			RefreshToken string `json:"refresh_token"`
			Scope        string `json:"scope"`
		}
		if err := json.Unmarshal(body, &tokResp); err != nil || tokResp.AccessToken == "" {
			return nil, errors.New("invalid token endpoint response payload")
		}
		rawType := strings.TrimSpace(tokResp.TokenType)
		var tokType string
		switch {
		case strings.EqualFold(rawType, "DPoP"):
			tokType = "DPoP"
		case strings.EqualFold(rawType, "Bearer"):
			tokType = "Bearer"
		default:
			return nil, fmt.Errorf("unsupported token_type %q from token endpoint", rawType)
		}
		// Never allow silent downgrade from DPoP to Bearer.
		if useDPoP && tokType != "DPoP" {
			return nil, fmt.Errorf("refusing token_type downgrade to %q when DPoP was negotiated", tokType)
		}
		ttl := tokResp.ExpiresIn
		if ttl <= 0 {
			ttl = defaultAccessTTLSecs
		}
		scopes := requestedScopes
		if strings.TrimSpace(tokResp.Scope) != "" {
			scopes = strings.Fields(tokResp.Scope)
		}
		return &TokenBundle{
			AccessToken:  tokResp.AccessToken,
			TokenType:    tokType,
			RefreshToken: tokResp.RefreshToken,
			Scopes:       slices.Clone(scopes),
			ExpiresAt:    now.Add(time.Duration(ttl) * time.Second),
			DPoPKey:      dpopKey,
		}, nil
	}
	return nil, fmt.Errorf("token endpoint failed after DPoP nonce retry (HTTP %d, error=%s)", lastStatus, lastErrCode)
}

// AuthChallenge represents one parsed RFC 9110 §11.6.1 WWW-Authenticate challenge.
type AuthChallenge struct {
	Scheme string
	Params map[string]string
}

// ParseWWWAuthenticateChallenges parses one or more WWW-Authenticate header
// lines per RFC 9110 §11.6.1, handling quoted values and multiple challenges.
func ParseWWWAuthenticateChallenges(headers []string) []AuthChallenge {
	var out []AuthChallenge
	for _, hdr := range headers {
		out = append(out, parseChallengesFromHeader(hdr)...)
	}
	return out
}

func parseChallengesFromHeader(s string) []AuthChallenge {
	var out []AuthChallenge
	i := 0
	skipWS := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
	}
	readToken := func() string {
		start := i
		for i < len(s) && isHTTPTokenChar(s[i]) {
			i++
		}
		return s[start:i]
	}
	readQuoted := func() string {
		if i >= len(s) || s[i] != '"' {
			return ""
		}
		i++
		var b strings.Builder
		for i < len(s) {
			c := s[i]
			i++
			if c == '\\' && i < len(s) {
				b.WriteByte(s[i])
				i++
				continue
			}
			if c == '"' {
				return b.String()
			}
			b.WriteByte(c)
		}
		return b.String()
	}

	for {
		skipWS()
		if i >= len(s) {
			break
		}
		scheme := readToken()
		if scheme == "" {
			i++
			continue
		}
		ch := AuthChallenge{Scheme: scheme, Params: map[string]string{}}
		for {
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if i >= len(s) {
				break
			}
			if s[i] == ',' {
				i++
				for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
					i++
				}
			}
			if i >= len(s) {
				break
			}
			// Peek whether the next token is followed by '=' (param) or not (next challenge scheme).
			saved := i
			tok := readToken()
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if tok == "" || i >= len(s) || s[i] != '=' {
				i = saved
				break
			}
			i++ // consume '='
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			var val string
			if i < len(s) && s[i] == '"' {
				val = readQuoted()
			} else {
				val = readToken()
			}
			ch.Params[strings.ToLower(tok)] = val
		}
		out = append(out, ch)
	}
	return out
}

func isHTTPTokenChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// HasDPoPNonceError reports whether any WWW-Authenticate header contains a
// RFC 9449 DPoP challenge with error="use_dpop_nonce".
func HasDPoPNonceError(headers []string) bool {
	for _, ch := range ParseWWWAuthenticateChallenges(headers) {
		if strings.EqualFold(ch.Scheme, "DPoP") && ch.Params["error"] == "use_dpop_nonce" {
			return true
		}
	}
	return false
}

// ParseWWWAuthenticateScopes extracts requested scopes from Bearer/DPoP
// WWW-Authenticate challenge header(s).
func ParseWWWAuthenticateScopes(headers ...string) []string {
	var scopes []string
	seen := map[string]bool{}
	for _, ch := range ParseWWWAuthenticateChallenges(headers) {
		if !strings.EqualFold(ch.Scheme, "Bearer") && !strings.EqualFold(ch.Scheme, "DPoP") {
			continue
		}
		for _, sc := range strings.Fields(ch.Params["scope"]) {
			if !seen[sc] {
				seen[sc] = true
				scopes = append(scopes, sc)
			}
		}
	}
	return scopes
}

func randomToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
