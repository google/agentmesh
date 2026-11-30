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
// RFC 9728/8414 discovery, and RFC 9449 DPoP sender-constrained tokens with
// strict per-principal isolation.
//
// Like httpsig, it is kept independent of PAP/UCP specifics so it can be
// evaluated as a candidate native egress CredentialBroker primitive.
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
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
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
)

// ErrInteractionRequired signals that the calling principal has no valid token
// covering the requested scopes and must complete browser OAuth consent.
var ErrInteractionRequired = errors.New("oauth interaction required")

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

// BuildClientMetadata builds a CIMD whose jwks_uri and redirect_uris share the
// client_id origin (PAP §4.1).
func BuildClientMetadata(clientID, clientName, jwksURI, redirectURI string) (*ClientMetadata, error) {
	cidURL, err := url.Parse(clientID)
	if err != nil || cidURL.Host == "" {
		return nil, fmt.Errorf("invalid client_id %q", clientID)
	}
	jwksURL, err := url.Parse(jwksURI)
	if err != nil || !strings.EqualFold(jwksURL.Host, cidURL.Host) {
		return nil, fmt.Errorf("jwks_uri %q must be on the same host as client_id %q", jwksURI, clientID)
	}
	redirURL, err := url.Parse(redirectURI)
	if err != nil || (!strings.EqualFold(redirURL.Host, cidURL.Host) && !isLoopbackHost(redirURL.Hostname())) {
		return nil, fmt.Errorf("redirect_uri %q must be on the same host as client_id %q or loopback", redirectURI, clientID)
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

func isLoopbackHost(h string) bool {
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

// DiscoverAuthServer resolves RFC 9728 protected resource metadata and RFC 8414
// authorization server metadata for resourceOrigin (e.g. "https://www.cliffside-retail.com"),
// verifying issuer consistency and protected_resources binding (PAP §3.2).
func DiscoverAuthServer(ctx context.Context, client *http.Client, resourceOrigin, preferredIssuer string) (*ProtectedResourceMetadata, *AuthServerMetadata, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	origin := normalizeOrigin(resourceOrigin)
	if origin == "" {
		return nil, nil, fmt.Errorf("invalid resource origin %q", resourceOrigin)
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
	if normalizeOrigin(prm.Resource) != origin {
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

	asURL, err := authServerMetadataURL(issuer)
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
	if len(asMeta.ProtectedResources) > 0 && !containsOrigin(asMeta.ProtectedResources, origin) {
		return nil, nil, fmt.Errorf("authorization server %q does not list %q in protected_resources %v", issuer, origin, asMeta.ProtectedResources)
	}
	return &prm, &asMeta, nil
}

func authServerMetadataURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid issuer URL %q", issuer)
	}
	trimmedPath := strings.TrimRight(u.Path, "/")
	if trimmedPath == "" {
		return u.Scheme + "://" + u.Host + "/.well-known/oauth-authorization-server", nil
	}
	return u.Scheme + "://" + u.Host + "/.well-known/oauth-authorization-server" + trimmedPath, nil
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func containsOrigin(resources []string, origin string) bool {
	for _, r := range resources {
		u, err := url.Parse(strings.TrimSpace(r))
		if err != nil {
			continue
		}
		if u.Path != "" && u.Path != "/" {
			continue
		}
		if strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host) == origin {
			return true
		}
	}
	return false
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// BuildClientAssertion creates an ES256 private_key_jwt client assertion per
// RFC 7523 and PAP §4.1 (aud MUST be the issuer string, exp <= iat + 5m).
func BuildClientAssertion(key *httpsig.Key, clientID, issuer string, now time.Time) (string, error) {
	if key == nil || key.Signer == nil {
		return "", errors.New("client signing key is required")
	}
	ecKey, ok := key.Signer.(*ecdsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("client assertion requires ES256 key, got %T", key.Signer)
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

// StripQueryAndFragment returns scheme://host/path with query and fragment removed.
func StripQueryAndFragment(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", rawURL)
	}
	u.RawQuery = ""
	u.Fragment = ""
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

type pendingAuth struct {
	principal    string
	issuer       string
	authMeta     *AuthServerMetadata
	codeVerifier string
	redirectURI  string
	scopes       []string
	expiresAt    time.Time
}

// Vault manages per-(X-Mesh-Principal, issuer) OAuth tokens, DPoP keys, PKCE
// state, and DPoP nonces in memory.
type Vault struct {
	clientID    string
	redirectURI string
	platformKey *httpsig.Key
	httpClient  *http.Client
	now         func() time.Time

	mu       sync.Mutex
	tokens   map[principalIssuerKey]*TokenBundle
	dpopKeys map[principalIssuerKey]*ecdsa.PrivateKey
	pending  map[string]*pendingAuth
	nonces   map[string]string // origin -> last DPoP-Nonce
}

// NewVault creates an isolated per-principal OAuth 2.1 + DPoP vault.
func NewVault(clientID, redirectURI string, platformKey *httpsig.Key, httpClient *http.Client) *Vault {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Vault{
		clientID:    clientID,
		redirectURI: redirectURI,
		platformKey: platformKey,
		httpClient:  httpClient,
		now:         time.Now,
		tokens:      make(map[principalIssuerKey]*TokenBundle),
		dpopKeys:    make(map[principalIssuerKey]*ecdsa.PrivateKey),
		pending:     make(map[string]*pendingAuth),
		nonces:      make(map[string]string),
	}
}

// SetClock overrides the clock for deterministic unit testing.
func (v *Vault) SetClock(fn func() time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.now = fn
}

func (v *Vault) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

func (v *Vault) getOrCreateDPoPKeyLocked(key principalIssuerKey) (*ecdsa.PrivateKey, error) {
	if k, ok := v.dpopKeys[key]; ok {
		return k, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate DPoP key: %w", err)
	}
	v.dpopKeys[key] = k
	return k, nil
}

// Nonce returns the most recently observed DPoP-Nonce for origin.
func (v *Vault) Nonce(origin string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nonces[normalizeOrigin(origin)]
}

// SetNonce stores an updated DPoP-Nonce for origin.
func (v *Vault) SetNonce(origin, nonce string) {
	if nonce == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.nonces[normalizeOrigin(origin)] = nonce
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

	authURL, err := url.Parse(authMeta.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse authorization_endpoint: %w", err)
	}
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
	}
	authURL.RawQuery = q.Encode()

	v.mu.Lock()
	now := v.currentTime()
	// Prune expired pending flows opportunistically.
	for k, p := range v.pending {
		if now.After(p.expiresAt) {
			delete(v.pending, k)
		}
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

// HandleCallback validates state and RFC 9207 iss, exchanges the authorization
// code with PKCE + private_key_jwt (+ DPoP when supported), and stores the
// resulting tokens under the originating principal.
func (v *Vault) HandleCallback(ctx context.Context, query url.Values) (*CallbackResult, error) {
	state := query.Get("state")
	if state == "" {
		return nil, errors.New("missing state parameter")
	}

	v.mu.Lock()
	pending, ok := v.pending[state]
	if ok {
		delete(v.pending, state)
	}
	now := v.currentTime()
	v.mu.Unlock()

	if !ok {
		return nil, errors.New("unknown or already-used OAuth state")
	}
	if now.After(pending.expiresAt) {
		return nil, errors.New("OAuth state expired")
	}

	// RFC 9207 / PAP §4.2 issuer verification (even on error responses).
	gotIss := query.Get("iss")
	if pending.authMeta.AuthorizationResponseIssParamSupport || gotIss != "" {
		if gotIss != pending.issuer {
			return nil, fmt.Errorf("OAuth callback iss %q does not match expected issuer %q", gotIss, pending.issuer)
		}
	}

	if errCode := query.Get("error"); errCode != "" {
		desc := query.Get("error_description")
		return nil, fmt.Errorf("authorization denied (%s): %s", errCode, desc)
	}
	code := query.Get("code")
	if code == "" {
		return nil, errors.New("missing authorization code")
	}

	key := principalIssuerKey{principal: pending.principal, issuer: pending.issuer}
	v.mu.Lock()
	dpopKey, err := v.getOrCreateDPoPKeyLocked(key)
	v.mu.Unlock()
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
	bundle, err := v.exchangeToken(ctx, pending.authMeta, form, dpopKey, pending.scopes)
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	v.tokens[key] = bundle
	v.mu.Unlock()

	return &CallbackResult{
		Principal: pending.principal,
		Issuer:    pending.issuer,
		Scopes:    slices.Clone(bundle.Scopes),
		TokenType: bundle.TokenType,
	}, nil
}

// GetToken returns a valid token bundle for (principal, issuer) covering
// requiredScopes, refreshing transparently if needed. Returns
// ErrInteractionRequired when no matching grant exists.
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
	now := v.currentTime()
	v.mu.Unlock()

	if existing == nil {
		return nil, ErrInteractionRequired
	}
	if !existing.CoversScopes(requiredScopes) {
		return nil, ErrInteractionRequired
	}
	if existing.AccessToken != "" && now.Add(tokenRefreshSkew).Before(existing.ExpiresAt) {
		return existing, nil
	}
	if existing.RefreshToken == "" {
		return nil, ErrInteractionRequired
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {existing.RefreshToken},
		"client_id":     {v.clientID},
	}
	if len(requiredScopes) > 0 {
		form.Set("scope", strings.Join(requiredScopes, " "))
	}
	refreshed, err := v.exchangeToken(ctx, authMeta, form, existing.DPoPKey, existing.Scopes)
	if err != nil {
		return nil, fmt.Errorf("refresh token failed: %w", err)
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = existing.RefreshToken
	}

	v.mu.Lock()
	v.tokens[key] = refreshed
	v.mu.Unlock()
	return refreshed, nil
}

func (v *Vault) exchangeToken(
	ctx context.Context,
	authMeta *AuthServerMetadata,
	baseForm url.Values,
	dpopKey *ecdsa.PrivateKey,
	requestedScopes []string,
) (*TokenBundle, error) {
	tokenURL := authMeta.TokenEndpoint
	if tokenURL == "" {
		return nil, errors.New("authorization server has no token_endpoint")
	}
	useDPoP := authMeta.SupportsDPoP() && dpopKey != nil

	var lastBody []byte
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
			proof, err := BuildDPoPProof(dpopKey, http.MethodPost, tokenURL, "", v.Nonce(tokenURL), now)
			if err != nil {
				return nil, fmt.Errorf("build token DPoP proof: %w", err)
			}
			req.Header.Set("DPoP", proof)
		}

		resp, err := v.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("token request to %s: %w", tokenURL, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if nonce := resp.Header.Get("DPoP-Nonce"); nonce != "" {
			v.SetNonce(tokenURL, nonce)
		}
		lastBody, lastStatus = body, resp.StatusCode

		if resp.StatusCode == http.StatusBadRequest && useDPoP && attempt == 0 && strings.Contains(string(body), "use_dpop_nonce") {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("token endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var tokResp struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
			RefreshToken string `json:"refresh_token"`
			Scope        string `json:"scope"`
		}
		if err := json.Unmarshal(body, &tokResp); err != nil || tokResp.AccessToken == "" {
			return nil, fmt.Errorf("invalid token endpoint response: %s", strings.TrimSpace(string(body)))
		}
		tokType := strings.TrimSpace(tokResp.TokenType)
		if tokType == "" {
			tokType = "Bearer"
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
	return nil, fmt.Errorf("token endpoint failed after DPoP nonce retry (HTTP %d): %s", lastStatus, strings.TrimSpace(string(lastBody)))
}

// ParseWWWAuthenticateScopes extracts requested scopes from a Bearer/DPoP
// WWW-Authenticate challenge header (e.g. `Bearer scope="orders:read"`).
func ParseWWWAuthenticateScopes(header string) []string {
	idx := strings.Index(header, `scope="`)
	if idx < 0 {
		return nil
	}
	rest := header[idx+len(`scope="`):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return nil
	}
	return strings.Fields(rest[:end])
}

func randomToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
