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

// Package pap implements a thin Personal Agent Protocol (PAP 1.0 / Poppy)
// egress adapter on top of packages oauthdpop and httpsig.
//
// It serves the platform's CIMD (/agent.json), public JWKS (/jwks.json), and
// browser OAuth callback (/oauth/callback) over Agent Mesh External Ingress,
// maintains per-(X-Mesh-Principal, company) opaque pairwise User IDs and
// delegated ES256 session keys (PAP §5.1-§5.2), attaches Poppy-Session and
// Poppy-Version headers on every outbound request, and automatically bridges
// merchant 401 scope challenges into OAuth 2.1 interaction_required responses
// without exposing any tokens or keys to the calling agent (PAP §10.2).
package pap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/development/examples/egress-commerce/external-pap/oauthdpop"
	"github.com/google/agentmesh/internal/httpsig"
)

const (
	// ProtocolVersion is the PAP major.minor version sent in Poppy-Version.
	ProtocolVersion = "1.0"

	delegationTTL    = 12 * time.Hour // PAP §5.2 requires <= 24h
	delegationRotate = 10 * time.Minute
	maxBodyBytes     = 4 << 20
)

// PoppyDocument is the PAP 1.0 discovery document at /.well-known/poppy.json.
type PoppyDocument struct {
	ProtocolVersion string `json:"protocol_version"`
	Organization    struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	} `json:"organization"`
	Auth *struct {
		Issuer   string            `json:"issuer,omitempty"`
		Disabled bool              `json:"disabled,omitempty"`
		Scopes   map[string]string `json:"scopes,omitempty"`
	} `json:"auth,omitempty"`
}

// CompanyDiscovery caches validated PAP 1.0 + RFC 9728 + RFC 8414 metadata.
type CompanyDiscovery struct {
	Document  *PoppyDocument
	CompanyID string // Issuer when present, else https://<lowercase-domain>
	PRM       *oauthdpop.ProtectedResourceMetadata
	AS        *oauthdpop.AuthServerMetadata
}

// Config configures a PAP 1.0 egress proxy and External Ingress identity host.
type Config struct {
	// PublicBaseURL is the public HTTPS base URL exposed through Agent Mesh
	// External Ingress (e.g. "https://hub.example/ingress/<peer>/mcp/commerce-identity").
	// It serves /agent.json (client_id), /jwks.json, and /oauth/callback.
	PublicBaseURL string
	// ClientName is the human-readable name shown on merchant OAuth consent screens.
	ClientName string
	// PlatformKey is the operator ES256 key published at /jwks.json. It signs
	// client assertions, delegations (poppy_dlg), and optional operator RFC 9421 signatures.
	PlatformKey *httpsig.Key
	// HopToken, when non-empty, authenticates the loopback hop from agentmesh-node.
	HopToken string
	// EnableOperatorSignature attaches an RFC 9421 ES256 operator signature
	// covering poppy-session and authorization (PAP §5.3).
	EnableOperatorSignature bool
	// HTTPClient is used for discovery, token exchange, and merchant requests.
	HTTPClient *http.Client
	// UpstreamForHost optionally overrides scheme and dial authority for a
	// logical merchant host (used by local tests; nil always dials https://<host>).
	UpstreamForHost func(host string) (scheme, dialHost string)
	// Logger receives structured audit logs.
	Logger *slog.Logger
}

type userCompanyKey struct {
	principal string
	companyID string
}

type sessionState struct {
	userID        string // Pairwise opaque random ID per (principal, companyID) (PAP §5.1)
	sessionID     string // Random session ID (PAP §5.2)
	delegatedKey  *httpsig.Key
	delegationJWT string
	delegationExp time.Time
}

// Proxy handles inbound PAP identity/callback routes and outbound PAP 1.0
// egress requests from agentmesh-node.
type Proxy struct {
	cfg        Config
	clientID   string
	jwksURI    string
	callback   string
	metadata   *oauthdpop.ClientMetadata
	vault      *oauthdpop.Vault
	httpClient *http.Client
	log        *slog.Logger
	now        func() time.Time

	mu        sync.Mutex
	discovery map[string]*CompanyDiscovery
	sessions  map[userCompanyKey]*sessionState
}

// NewProxy validates cfg and constructs a PAP 1.0 egress Proxy.
func NewProxy(cfg Config) (*Proxy, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if base == "" {
		return nil, errors.New("pap: PublicBaseURL is required")
	}
	if cfg.PlatformKey == nil || cfg.PlatformKey.Signer == nil {
		return nil, errors.New("pap: PlatformKey is required")
	}
	if _, ok := cfg.PlatformKey.Signer.(*ecdsa.PrivateKey); !ok {
		return nil, fmt.Errorf("pap: PlatformKey must be ES256, got %T", cfg.PlatformKey.Signer)
	}
	if cfg.ClientName == "" {
		cfg.ClientName = "Agent Mesh Personal Agent"
	}
	clientID := base + "/agent.json"
	jwksURI := base + "/jwks.json"
	callback := base + "/oauth/callback"
	meta, err := oauthdpop.BuildClientMetadata(clientID, cfg.ClientName, jwksURI, callback)
	if err != nil {
		return nil, fmt.Errorf("pap: build CIMD: %w", err)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.UpstreamForHost != nil {
		baseTransport := client.Transport
		if baseTransport == nil {
			baseTransport = http.DefaultTransport
		}
		client = &http.Client{
			Timeout: client.Timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cloned := req.Clone(req.Context())
				logicalHost := cloned.Host
				if logicalHost == "" {
					logicalHost = cloned.URL.Host
				}
				if s, dh := cfg.UpstreamForHost(strings.ToLower(logicalHost)); s != "" && dh != "" {
					cloned.Host = logicalHost
					cloned.URL.Scheme = s
					cloned.URL.Host = dh
				}
				return baseTransport.RoundTrip(cloned)
			}),
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Proxy{
		cfg:        cfg,
		clientID:   clientID,
		jwksURI:    jwksURI,
		callback:   callback,
		metadata:   meta,
		vault:      oauthdpop.NewVault(clientID, callback, cfg.PlatformKey, client),
		httpClient: client,
		log:        logger,
		now:        time.Now,
		discovery:  make(map[string]*CompanyDiscovery),
		sessions:   make(map[userCompanyKey]*sessionState),
	}, nil
}

// ClientID returns the CIMD client_id URL.
func (p *Proxy) ClientID() string { return p.clientID }

// IngressHandler serves /agent.json, /jwks.json, and /oauth/callback for Agent
// Mesh External Ingress (auth_mode: passthrough).
func (p *Proxy) IngressHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent.json", p.handleCIMD)
	mux.HandleFunc("/jwks.json", p.handleJWKS)
	mux.HandleFunc("/oauth/callback", p.handleOAuthCallback)
	return mux
}

func (p *Proxy) handleCIMD(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = json.NewEncoder(w).Encode(p.metadata)
}

func (p *Proxy) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = json.NewEncoder(w).Encode(httpsig.JWKS{Keys: []httpsig.JWK{p.cfg.PlatformKey.JWK}})
}

func (p *Proxy) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res, err := p.vault.HandleCallback(r.Context(), r.URL.Query())
	if err != nil {
		p.log.Warn("PAP OAuth Callback Failed", "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "oauth_callback_failed",
			"error_description": err.Error(),
		})
		return
	}
	p.log.Info("PAP Account Linked",
		"principal", res.Principal,
		"issuer", res.Issuer,
		"scopes", strings.Join(res.Scopes, " "),
		"token_type", res.TokenType,
	)
	// Never return raw tokens in the callback response (PAP §10.2).
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    "linked",
		"principal": res.Principal,
		"issuer":    res.Issuer,
		"scopes":    res.Scopes,
		"message":   "Account linked. You may close this tab and retry your agent request.",
	})
}

// Discover fetches and validates /.well-known/poppy.json + RFC 9728 + RFC 8414
// metadata for host (PAP §3.1-§3.2).
func (p *Proxy) Discover(ctx context.Context, host string) (*CompanyDiscovery, error) {
	normHost := strings.ToLower(strings.TrimSpace(host))
	if normHost == "" {
		return nil, errors.New("pap: empty merchant host")
	}
	p.mu.Lock()
	if cached, ok := p.discovery[normHost]; ok {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	scheme, dialHost := p.resolveUpstream(normHost)
	logicalOrigin := scheme + "://" + normHost
	dialOrigin := scheme + "://" + dialHost

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dialOrigin+"/.well-known/poppy.json", nil)
	if err != nil {
		return nil, err
	}
	req.Host = normHost
	req.Header.Set("Accept", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch poppy.json for %s: %w", normHost, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("poppy.json for %s returned HTTP %d", normHost, resp.StatusCode)
	}
	var doc PoppyDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode poppy.json for %s: %w", normHost, err)
	}
	if !strings.HasPrefix(doc.ProtocolVersion, "1.") {
		return nil, fmt.Errorf("unsupported PAP protocol_version %q for %s", doc.ProtocolVersion, normHost)
	}
	if !strings.EqualFold(doc.Organization.Domain, normHost) {
		return nil, fmt.Errorf("poppy.json organization.domain %q does not match host %q", doc.Organization.Domain, normHost)
	}

	preferredIssuer := ""
	if doc.Auth != nil {
		preferredIssuer = doc.Auth.Issuer
	}
	prm, asMeta, err := oauthdpop.DiscoverAuthServer(ctx, p.httpClient, logicalOrigin, preferredIssuer)
	if err != nil {
		return nil, fmt.Errorf("discover OAuth server for %s: %w", normHost, err)
	}

	companyID := logicalOrigin
	if asMeta != nil && asMeta.Issuer != "" {
		companyID = asMeta.Issuer
	}
	disc := &CompanyDiscovery{
		Document:  &doc,
		CompanyID: companyID,
		PRM:       prm,
		AS:        asMeta,
	}
	p.mu.Lock()
	p.discovery[normHost] = disc
	p.mu.Unlock()
	return disc, nil
}

// BuildSessionJWT constructs a fresh per-request PAP §5.2 poppy-session+jwt
// signed with the principal's per-company delegated ES256 key.
func (p *Proxy) BuildSessionJWT(principal, companyID, method, rawURL, accessToken string) (string, error) {
	if strings.TrimSpace(principal) == "" {
		return "", errors.New("pap: principal is required for Session JWT")
	}
	st, err := p.ensureSessionState(principal, companyID)
	if err != nil {
		return "", err
	}
	htu, err := oauthdpop.StripQueryAndFragment(rawURL)
	if err != nil {
		return "", err
	}
	jti, err := randomID(18)
	if err != nil {
		return "", err
	}
	now := p.now()
	claims := jwt.MapClaims{
		"iss": p.clientID,
		"aud": companyID,
		"sid": st.sessionID,
		"sub": st.userID,
		"htm": strings.ToUpper(method),
		"htu": htu,
		"iat": now.Unix(),
		"jti": jti,
	}
	if accessToken != "" {
		claims["ath"] = oauthdpop.AccessTokenHash(accessToken)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "poppy-session+jwt"
	tok.Header["kid"] = st.delegatedKey.KID
	tok.Header["poppy_dlg"] = st.delegationJWT

	ecKey, ok := st.delegatedKey.Signer.(*ecdsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("pap: delegated key is %T, want *ecdsa.PrivateKey", st.delegatedKey.Signer)
	}
	return tok.SignedString(ecKey)
}

func (p *Proxy) ensureSessionState(principal, companyID string) (*sessionState, error) {
	key := userCompanyKey{principal: principal, companyID: companyID}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	st := p.sessions[key]
	if st != nil && now.Add(delegationRotate).Before(st.delegationExp) {
		return st, nil
	}

	userID := ""
	sessionID := ""
	if st != nil {
		userID = st.userID
		sessionID = st.sessionID
	} else {
		var err error
		// PAP §5.1: opaque random pairwise identifier per (user, company), never derived from PII.
		uRand, err := randomID(18)
		if err != nil {
			return nil, err
		}
		sRand, err := randomID(18)
		if err != nil {
			return nil, err
		}
		userID = "usr_" + uRand
		sessionID = "sid_" + sRand
	}

	dlgKey, err := httpsig.GenerateES256()
	if err != nil {
		return nil, fmt.Errorf("generate delegated key: %w", err)
	}
	dlgJTI, err := randomID(18)
	if err != nil {
		return nil, err
	}
	exp := now.Add(delegationTTL)
	// PAP §5.2: delegation MUST NOT contain user ID, company, or PII.
	dlgTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": p.clientID,
		"cnf": map[string]any{
			"jwk": map[string]string{
				"kty": dlgKey.JWK.Kty,
				"crv": dlgKey.JWK.Crv,
				"x":   dlgKey.JWK.X,
				"y":   dlgKey.JWK.Y,
			},
		},
		"iat": now.Unix(),
		"exp": exp.Unix(),
		"jti": dlgJTI,
	})
	dlgTok.Header["typ"] = "poppy-delegation+jwt"
	dlgTok.Header["kid"] = p.cfg.PlatformKey.KID

	platformEC := p.cfg.PlatformKey.Signer.(*ecdsa.PrivateKey)
	dlgCompact, err := dlgTok.SignedString(platformEC)
	if err != nil {
		return nil, fmt.Errorf("sign delegation JWT: %w", err)
	}

	next := &sessionState{
		userID:        userID,
		sessionID:     sessionID,
		delegatedKey:  dlgKey,
		delegationJWT: dlgCompact,
		delegationExp: exp,
	}
	p.sessions[key] = next
	return next, nil
}

// ServeHTTP handles outbound egress requests forwarded by agentmesh-node with
// preserve_host=true and forward_context=true.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !verifyHopToken(p.cfg.HopToken, r.Header.Get("Authorization")) {
		p.log.Warn("pap egress rejected: invalid hop token", "remote", r.RemoteAddr, "host", r.Host)
		http.Error(w, "unauthorized egress hop", http.StatusUnauthorized)
		return
	}

	merchantHost := strings.ToLower(strings.TrimSpace(r.Host))
	if merchantHost == "" {
		http.Error(w, "missing destination Host header", http.StatusBadRequest)
		return
	}
	principal := strings.TrimSpace(r.Header.Get(api.HeaderMeshPrincipal))
	if principal == "" {
		// Fail closed: per-user OAuth/session vaults must never fall back to a shared anonymous bucket.
		p.log.Warn("pap egress rejected: missing verified X-Mesh-Principal", "merchant", merchantHost)
		http.Error(w, "missing verified X-Mesh-Principal (enable forward_context on egress destination)", http.StatusForbidden)
		return
	}
	task := strings.TrimSpace(r.Header.Get(api.HeaderMeshTask))

	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(body) > maxBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	disc, err := p.Discover(r.Context(), merchantHost)
	if err != nil {
		p.log.Warn("pap discovery failed", "merchant", merchantHost, "error", err)
		http.Error(w, "PAP discovery failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	scheme, dialHost := p.resolveUpstream(merchantHost)
	logicalURL := (&url.URL{
		Scheme:   scheme,
		Host:     merchantHost,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}).String()
	dialURL := (&url.URL{
		Scheme:   scheme,
		Host:     dialHost,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}).String()

	var bundle *oauthdpop.TokenBundle
	if disc.AS != nil && (disc.Document.Auth == nil || !disc.Document.Auth.Disabled) {
		if tok, tokErr := p.vault.GetToken(r.Context(), principal, disc.AS, nil); tokErr == nil {
			bundle = tok
		}
	}

	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		outReq, buildErr := p.buildOutboundRequest(r, dialURL, logicalURL, merchantHost, principal, disc.CompanyID, body, bundle)
		if buildErr != nil {
			p.log.Error("pap build outbound request failed", "merchant", merchantHost, "error", buildErr)
			http.Error(w, "failed to sign outbound PAP request", http.StatusInternalServerError)
			return
		}

		resp, err = p.httpClient.Do(outReq)
		if err != nil {
			p.log.Warn("pap upstream error", "merchant", merchantHost, "principal", principal, "error", err)
			http.Error(w, "upstream merchant unreachable", http.StatusBadGateway)
			return
		}
		if nonce := resp.Header.Get("DPoP-Nonce"); nonce != "" {
			p.vault.SetNonce(logicalURL, nonce)
		}
		// Transparent RFC 9449 §8 DPoP nonce retry when merchant challenges with DPoP-Nonce.
		if resp.StatusCode == http.StatusUnauthorized && bundle != nil && strings.EqualFold(bundle.TokenType, "DPoP") && attempt == 0 && resp.Header.Get("DPoP-Nonce") != "" {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			continue
		}
		break
	}
	defer func() { _ = resp.Body.Close() }()

	// Automatic 401/403 scope challenge -> OAuth 2.1 interaction_required handoff.
	if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) &&
		disc.AS != nil && disc.AS.AuthorizationEndpoint != "" &&
		(disc.Document.Auth == nil || !disc.Document.Auth.Disabled) {
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		challengedScopes := oauthdpop.ParseWWWAuthenticateScopes(wwwAuth)
		if resp.StatusCode == http.StatusUnauthorized || len(challengedScopes) > 0 {
			scopes := selectAuthScopes(challengedScopes, bundle, disc)
			authURL, flowErr := p.vault.StartAuthCodeFlow(principal, disc.AS, scopes)
			if flowErr == nil {
				p.log.Info("PAP Interaction Required",
					"principal", principal,
					"task", task,
					"merchant", merchantHost,
					"scopes", strings.Join(scopes, " "),
				)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="interaction_required", scope=%q, authorization_uri=%q`, strings.Join(scopes, " "), authURL))
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "interaction_required",
					"merchant":          merchantHost,
					"scopes":            scopes,
					"authorization_url": authURL,
					"message":           "Open authorization_url in your browser to link your account, then retry this request.",
				})
				return
			}
		}
	}

	p.log.Info("PAP Egress Request",
		"principal", principal,
		"task", task,
		"merchant", merchantHost,
		"method", r.Method,
		"path", r.URL.Path,
		"status", resp.StatusCode,
		"signed_in", bundle != nil,
		"operator_sig", p.cfg.EnableOperatorSignature,
	)

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) buildOutboundRequest(
	in *http.Request,
	dialURL, logicalURL, merchantHost, principal, companyID string,
	body []byte,
	bundle *oauthdpop.TokenBundle,
) (*http.Request, error) {
	outReq, err := http.NewRequestWithContext(in.Context(), in.Method, dialURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	outReq.Host = merchantHost
	copySanitizedHeaders(outReq.Header, in.Header)

	accessToken := ""
	if bundle != nil && bundle.AccessToken != "" {
		accessToken = bundle.AccessToken
		if strings.EqualFold(bundle.TokenType, "DPoP") && bundle.DPoPKey != nil {
			proof, err := oauthdpop.BuildDPoPProof(bundle.DPoPKey, in.Method, logicalURL, accessToken, p.vault.Nonce(logicalURL), p.now())
			if err != nil {
				return nil, err
			}
			outReq.Header.Set("Authorization", "DPoP "+accessToken)
			outReq.Header.Set("DPoP", proof)
		} else {
			outReq.Header.Set("Authorization", "Bearer "+accessToken)
		}
	}

	sessionJWT, err := p.BuildSessionJWT(principal, companyID, in.Method, logicalURL, accessToken)
	if err != nil {
		return nil, err
	}
	outReq.Header.Set("Poppy-Session", sessionJWT)
	outReq.Header.Set("Poppy-Version", ProtocolVersion)

	if p.cfg.EnableOperatorSignature {
		if err := httpsig.SignRequest(outReq, body, httpsig.SignOptions{
			Label:        httpsig.DefaultLabel,
			Key:          p.cfg.PlatformKey,
			Created:      p.now(),
			ExtraHeaders: []string{"poppy-session", "poppy-version", "dpop"},
		}); err != nil {
			return nil, err
		}
	}
	return outReq, nil
}

func selectAuthScopes(challenged []string, existing *oauthdpop.TokenBundle, disc *CompanyDiscovery) []string {
	merged := make(map[string]bool)
	if existing != nil {
		// PAP §4.7: re-consent requests previously granted scopes alongside new ones.
		for _, s := range existing.Scopes {
			merged[s] = true
		}
	}
	for _, s := range challenged {
		merged[s] = true
	}
	if len(merged) == 0 && disc.AS != nil {
		for _, s := range disc.AS.ScopesSupported {
			if s != "poppy:browser-sign-in" {
				merged[s] = true
			}
		}
	}
	if len(merged) == 0 && disc.Document != nil && disc.Document.Auth != nil {
		for s := range disc.Document.Auth.Scopes {
			if s != "poppy:browser-sign-in" {
				merged[s] = true
			}
		}
	}
	out := make([]string, 0, len(merged))
	for s := range merged {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (p *Proxy) resolveUpstream(host string) (string, string) {
	if p.cfg.UpstreamForHost != nil {
		if s, h := p.cfg.UpstreamForHost(host); s != "" && h != "" {
			return s, h
		}
	}
	return "https", host
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func verifyHopToken(expected, authHeader string) bool {
	if expected == "" {
		return true
	}
	got, ok := strings.CutPrefix(strings.TrimSpace(authHeader), "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(expected)) == 1
}

func copySanitizedHeaders(dst, src http.Header) {
	for name, vals := range src {
		lower := strings.ToLower(name)
		if lower == "authorization" ||
			lower == "cookie" ||
			lower == "host" ||
			lower == "connection" ||
			lower == "content-length" ||
			lower == "transfer-encoding" ||
			lower == "dpop" ||
			lower == "poppy-session" ||
			lower == "poppy-version" ||
			strings.HasPrefix(lower, "x-mesh-") ||
			strings.HasPrefix(lower, "x-forwarded-") ||
			strings.EqualFold(name, api.HeaderPeerID) {
			continue
		}
		for _, v := range vals {
			dst.Add(name, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for name, vals := range src {
		lower := strings.ToLower(name)
		if lower == "connection" || lower == "transfer-encoding" || lower == "keep-alive" {
			continue
		}
		for _, v := range vals {
			dst.Add(name, v)
		}
	}
}

func randomID(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
