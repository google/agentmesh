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

package oauthdpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/internal/httpsig"
)

func TestDiscoverAuthServerValidatesProtectedResources(t *testing.T) {
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
			Resource:             serverURL,
			AuthorizationServers: []string{serverURL},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AuthServerMetadata{
			Issuer:                               serverURL,
			AuthorizationEndpoint:                serverURL + "/oauth/authorize",
			TokenEndpoint:                        serverURL + "/oauth/token",
			ProtectedResources:                   []string{serverURL},
			DPoPSigningAlgValuesSupported:        []string{"ES256"},
			AuthorizationResponseIssParamSupport: true,
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL

	prm, as, err := DiscoverAuthServerWithOptions(context.Background(), ts.Client(), ts.URL, ts.URL, DiscoverOptions{AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("DiscoverAuthServerWithOptions: %v", err)
	}
	if prm.Resource != ts.URL || as.Issuer != ts.URL {
		t.Fatalf("unexpected discovery result: prm=%+v as=%+v", prm, as)
	}
	if !as.SupportsDPoP() {
		t.Fatalf("expected SupportsDPoP() to be true")
	}

	// Strict default DiscoverAuthServer must reject http://.
	if _, _, err := DiscoverAuthServer(context.Background(), ts.Client(), ts.URL, ts.URL); err == nil {
		t.Fatalf("expected strict DiscoverAuthServer to reject http:// origin")
	}

	// Reject a mismatched issuer claim.
	if _, _, err := DiscoverAuthServerWithOptions(context.Background(), ts.Client(), ts.URL, "https://other.example", DiscoverOptions{AllowInsecureHTTP: true}); err == nil {
		t.Fatalf("expected error for mismatched preferredIssuer")
	}
}

func TestVaultPerPrincipalIsolationDPoPNonceAndRefresh(t *testing.T) {
	platformKey, err := httpsig.GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	platformPub, err := httpsig.PublicKeyFromJWK(platformKey.JWK)
	if err != nil {
		t.Fatalf("PublicKeyFromJWK: %v", err)
	}

	const clientID = "https://agent.mesh.example/agent.json"
	const redirectURI = "https://agent.mesh.example/oauth/callback"

	var tokenCalls atomic.Int32
	var seenDPoPThumbprint string
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// 1. Verify private_key_jwt client assertion with aud == issuer.
		if got := r.FormValue("client_assertion_type"); got != ClientAssertionTypeJWTBearer {
			http.Error(w, "bad assertion type", http.StatusBadRequest)
			return
		}
		assertion, err := jwt.Parse(r.FormValue("client_assertion"), func(tok *jwt.Token) (any, error) {
			return platformPub.(*ecdsa.PublicKey), nil
		}, jwt.WithAudience(serverURL), jwt.WithIssuer(clientID))
		if err != nil || !assertion.Valid {
			http.Error(w, "invalid client_assertion: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// 2. Verify DPoP proof & simulate one-time use_dpop_nonce challenge on first call.
		dpopHdr := r.Header.Get("DPoP")
		if dpopHdr == "" {
			http.Error(w, "missing DPoP", http.StatusBadRequest)
			return
		}
		var jwkThumb string
		dpopTok, err := jwt.Parse(dpopHdr, func(tok *jwt.Token) (any, error) {
			rawJWK, _ := json.Marshal(tok.Header["jwk"])
			var j httpsig.JWK
			if err := json.Unmarshal(rawJWK, &j); err != nil {
				return nil, err
			}
			jwkThumb, err = httpsig.Thumbprint(j)
			if err != nil {
				return nil, err
			}
			return httpsig.PublicKeyFromJWK(j)
		})
		if err != nil || !dpopTok.Valid {
			http.Error(w, "invalid DPoP proof", http.StatusBadRequest)
			return
		}
		claims := dpopTok.Claims.(jwt.MapClaims)
		callNum := tokenCalls.Add(1)
		if callNum == 1 && claims["nonce"] != "server-nonce-1" {
			w.Header().Set("DPoP-Nonce", "server-nonce-1")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "use_dpop_nonce"})
			return
		}
		if claims["nonce"] != "server-nonce-1" {
			http.Error(w, "missing expected DPoP nonce", http.StatusBadRequest)
			return
		}

		if seenDPoPThumbprint == "" {
			seenDPoPThumbprint = jwkThumb
		} else if seenDPoPThumbprint != jwkThumb {
			// PAP §4.4: refresh must reuse the original DPoP key.
			http.Error(w, "DPoP key changed across refresh", http.StatusBadRequest)
			return
		}

		switch r.FormValue("grant_type") {
		case "authorization_code":
			// Verify PKCE S256 verifier matches the issued challenge (checked by test below).
			if r.FormValue("code") != "code-alice" || r.FormValue("code_verifier") == "" {
				http.Error(w, "invalid code", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-alice-1",
				"token_type":    "DPoP",
				"expires_in":    120,
				"refresh_token": "rt-alice-1",
				"scope":         "orders:read",
			})
		case "refresh_token":
			if r.FormValue("refresh_token") != "rt-alice-1" {
				http.Error(w, "invalid refresh_token", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-alice-2",
				"token_type":    "DPoP",
				"expires_in":    3600,
				"refresh_token": "rt-alice-2",
				"scope":         "orders:read",
			})
		default:
			http.Error(w, "unsupported grant_type", http.StatusBadRequest)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL

	authMeta := &AuthServerMetadata{
		Issuer:                               serverURL,
		AuthorizationEndpoint:                serverURL + "/oauth/authorize",
		TokenEndpoint:                        serverURL + "/oauth/token",
		DPoPSigningAlgValuesSupported:        []string{"ES256"},
		AuthorizationResponseIssParamSupport: true,
	}

	now := time.Now().UTC()
	vault := NewVault(clientID, redirectURI, platformKey, ts.Client())
	vault.SetAllowInsecureHTTP(true)
	vault.SetClock(func() time.Time { return now })

	// Start flow for Alice.
	authURLStr, err := vault.StartAuthCodeFlow("email:alice@example.com", authMeta, []string{"orders:read"})
	if err != nil {
		t.Fatalf("StartAuthCodeFlow: %v", err)
	}
	parsedAuthURL, err := url.Parse(authURLStr)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	q := parsedAuthURL.Query()
	if q.Get("client_id") != clientID || q.Get("code_challenge_method") != "S256" || q.Get("prompt") != "consent" {
		t.Fatalf("unexpected auth query: %v", q)
	}
	state := q.Get("state")

	// RFC 9207: mismatched iss must be rejected (and state is single-use).
	if _, err := vault.HandleCallback(context.Background(), url.Values{
		"code":  {"code-alice"},
		"state": {state},
		"iss":   {"https://evil-issuer.example"},
	}, "email:alice@example.com"); err == nil {
		t.Fatalf("expected callback with wrong iss to fail")
	}

	// Start fresh flow and succeed with valid iss.
	authURLStr, err = vault.StartAuthCodeFlow("email:alice@example.com", authMeta, []string{"orders:read"})
	if err != nil {
		t.Fatalf("StartAuthCodeFlow(2): %v", err)
	}
	parsedAuthURL, _ = url.Parse(authURLStr)
	state = parsedAuthURL.Query().Get("state")
	challenge := parsedAuthURL.Query().Get("code_challenge")
	if challenge == "" {
		t.Fatalf("missing code_challenge")
	}

	// Verify stored verifier actually hashes to code_challenge.
	vault.mu.Lock()
	verifier := vault.pending[state].codeVerifier
	vault.mu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != challenge {
		t.Fatalf("PKCE challenge mismatch: got %q, want %q", got, challenge)
	}

	// Cross-principal login CSRF attempt must be rejected without consuming state.
	if _, err := vault.HandleCallback(context.Background(), url.Values{
		"code":  {"code-alice"},
		"state": {state},
		"iss":   {serverURL},
	}, "email:mallory@example.com"); !errors.Is(err, ErrCallbackPrincipalMismatch) {
		t.Fatalf("expected ErrCallbackPrincipalMismatch, got %v", err)
	}

	res, err := vault.HandleCallback(context.Background(), url.Values{
		"code":  {"code-alice"},
		"state": {state},
		"iss":   {serverURL},
	}, "email:alice@example.com")
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if res.Principal != "email:alice@example.com" || res.TokenType != "DPoP" {
		t.Fatalf("unexpected callback result: %+v", res)
	}
	if tokenCalls.Load() != 2 {
		t.Fatalf("expected 2 token endpoint calls (initial + DPoP nonce retry), got %d", tokenCalls.Load())
	}

	// Alice gets her token.
	tok, err := vault.GetToken(context.Background(), "email:alice@example.com", authMeta, []string{"orders:read"})
	if err != nil {
		t.Fatalf("GetToken(alice): %v", err)
	}
	if tok.AccessToken != "at-alice-1" {
		t.Fatalf("alice token = %q, want at-alice-1", tok.AccessToken)
	}

	// Strict per-principal isolation: Bob MUST NOT receive Alice's token.
	if _, err := vault.GetToken(context.Background(), "email:bob@example.com", authMeta, []string{"orders:read"}); !errors.Is(err, ErrInteractionRequired) {
		t.Fatalf("GetToken(bob) err = %v, want ErrInteractionRequired", err)
	}

	// Requesting a higher scope for Alice triggers interaction_required.
	if _, err := vault.GetToken(context.Background(), "email:alice@example.com", authMeta, []string{"orders:write"}); !errors.Is(err, ErrInteractionRequired) {
		t.Fatalf("GetToken(alice, orders:write) err = %v, want ErrInteractionRequired", err)
	}

	// Advance clock past expiry and verify concurrent refreshes coalesce to ONE RPC.
	now = now.Add(3 * time.Minute)
	callsBefore := tokenCalls.Load()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			refreshed, err := vault.GetToken(context.Background(), "email:alice@example.com", authMeta, []string{"orders:read"})
			if err != nil {
				errs <- err
				return
			}
			if refreshed.AccessToken != "at-alice-2" || refreshed.RefreshToken != "rt-alice-2" {
				errs <- errors.New("unexpected refreshed token")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent GetToken refresh: %v", err)
	}
	if delta := tokenCalls.Load() - callsBefore; delta != 1 {
		t.Fatalf("concurrent refresh triggered %d token endpoint calls, want 1 (singleflight)", delta)
	}
}

func TestParseWWWAuthenticateScopes(t *testing.T) {
	got := ParseWWWAuthenticateScopes(`Bearer realm="cliffside", error="invalid_token", scope="orders:read addresses"`)
	if strings.Join(got, ",") != "orders:read,addresses" {
		t.Fatalf("ParseWWWAuthenticateScopes = %v, want [orders:read addresses]", got)
	}
	if !HasDPoPNonceError([]string{`Bearer realm="x"`, `DPoP error="use_dpop_nonce", algs="ES256"`}) {
		t.Fatal("expected HasDPoPNonceError to detect DPoP use_dpop_nonce challenge")
	}
	if HasDPoPNonceError([]string{`Bearer error="use_dpop_nonce"`}) {
		t.Fatal("expected Bearer scheme not to match HasDPoPNonceError")
	}
}

func TestOAuthDPoPSecurityHardening(t *testing.T) {
	platformKey, err := httpsig.GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}

	t.Run("unconditionally rejects empty protected_resources", func(t *testing.T) {
		var srvURL string
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             srvURL,
				AuthorizationServers: []string{srvURL},
			})
		})
		mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(AuthServerMetadata{
				Issuer:        srvURL,
				TokenEndpoint: srvURL + "/token",
				// Empty ProtectedResources!
			})
		})
		ts := httptest.NewServer(mux)
		defer ts.Close()
		srvURL = ts.URL

		if _, _, err := DiscoverAuthServerWithOptions(context.Background(), ts.Client(), srvURL, srvURL, DiscoverOptions{AllowInsecureHTTP: true}); err == nil {
			t.Fatal("expected empty protected_resources to be rejected")
		}
	})

	t.Run("rejects Bearer downgrade when DPoP is negotiated and clears token on invalid_grant", func(t *testing.T) {
		var mode atomic.Int32
		var revoked atomic.Int32
		var srvURL string
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 0:
				// Downgrade attempt: returns Bearer when AS advertises ES256 DPoP!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "downgraded",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "at-1",
					"token_type":    "DPoP",
					"expires_in":    10,
					"refresh_token": "rt-1",
					"scope":         "orders:read",
				})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "at-2",
					"token_type":    "DPoP",
					"expires_in":    3600,
					"refresh_token": "rt-2",
					"scope":         "orders:read orders:write",
				})
			}
		})
		mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
			revoked.Add(1)
			w.WriteHeader(http.StatusOK)
		})
		ts := httptest.NewServer(mux)
		defer ts.Close()
		srvURL = ts.URL

		asMeta := &AuthServerMetadata{
			Issuer:                        srvURL,
			AuthorizationEndpoint:         srvURL + "/oauth/authorize?scope=evil:admin",
			TokenEndpoint:                 srvURL + "/oauth/token",
			RevocationEndpoint:            srvURL + "/oauth/revoke",
			DPoPSigningAlgValuesSupported: []string{"ES256"},
		}
		now := time.Now().UTC()
		v := NewVault("https://agent.example/agent.json", "https://agent.example/oauth/callback", platformKey, ts.Client())
		v.SetAllowInsecureHTTP(true)
		v.SetClock(func() time.Time { return now })

		// Stale scope query param on authorization_endpoint must be cleared when scopes is empty.
		authURL, err := v.StartAuthCodeFlow("email:alice@example.com", asMeta, nil)
		if err != nil {
			t.Fatalf("StartAuthCodeFlow: %v", err)
		}
		u, _ := url.Parse(authURL)
		if gotScope := u.Query().Get("scope"); gotScope != "" {
			t.Fatalf("stale scope survived on authorization_endpoint: %q", gotScope)
		}
		// Reject duplicate state param.
		if _, err := v.HandleCallback(context.Background(), url.Values{
			"state": {u.Query().Get("state"), "dup"},
			"code":  {"c1"},
			"iss":   {srvURL},
		}, "email:alice@example.com"); err == nil {
			t.Fatal("expected duplicate callback query param to be rejected")
		}
		// Downgrade to Bearer must fail.
		if _, err := v.HandleCallback(context.Background(), url.Values{
			"state": {u.Query().Get("state")},
			"code":  {"c1"},
			"iss":   {srvURL},
		}, "email:alice@example.com"); err == nil {
			t.Fatal("expected Bearer downgrade to be rejected when DPoP is supported")
		}

		// Issue valid DPoP token, then force invalid_grant on refresh -> dead token cleared -> ErrInteractionRequired.
		mode.Store(1)
		authURL2, _ := v.StartAuthCodeFlow("email:alice@example.com", asMeta, []string{"orders:read"})
		u2, _ := url.Parse(authURL2)
		if _, err := v.HandleCallback(context.Background(), url.Values{
			"state": {u2.Query().Get("state")},
			"code":  {"c1"},
			"iss":   {srvURL},
		}, "email:alice@example.com"); err != nil {
			t.Fatalf("HandleCallback(valid): %v", err)
		}
		mode.Store(2)
		now = now.Add(time.Minute)
		if _, err := v.GetToken(context.Background(), "email:alice@example.com", asMeta, []string{"orders:read"}); !errors.Is(err, ErrInteractionRequired) {
			t.Fatalf("expected ErrInteractionRequired after invalid_grant, got %v", err)
		}
		// Verify dead token was purged.
		v.mu.Lock()
		_, stillPresent := v.tokens[principalIssuerKey{principal: "email:alice@example.com", issuer: srvURL}]
		v.mu.Unlock()
		if stillPresent {
			t.Fatal("expected dead token to be evicted after invalid_grant")
		}
		// Re-consent with a new refresh token must trigger RFC 7009 revocation of rt-1.
		mode.Store(1)
		authURLRe1, _ := v.StartAuthCodeFlow("email:alice@example.com", asMeta, []string{"orders:read"})
		uRe1, _ := url.Parse(authURLRe1)
		if _, err := v.HandleCallback(context.Background(), url.Values{
			"state": {uRe1.Query().Get("state")},
			"code":  {"c1"},
			"iss":   {srvURL},
		}, "email:alice@example.com"); err != nil {
			t.Fatalf("HandleCallback(re-consent-1): %v", err)
		}
		mode.Store(3)
		authURLRe2, _ := v.StartAuthCodeFlow("email:alice@example.com", asMeta, []string{"orders:read", "orders:write"})
		uRe2, _ := url.Parse(authURLRe2)
		if _, err := v.HandleCallback(context.Background(), url.Values{
			"state": {uRe2.Query().Get("state")},
			"code":  {"c2"},
			"iss":   {srvURL},
		}, "email:alice@example.com"); err != nil {
			t.Fatalf("HandleCallback(re-consent-2): %v", err)
		}
		if revoked.Load() != 1 {
			t.Fatalf("revoked count = %d, want 1 (RFC 7009 revocation of superseded rt-1)", revoked.Load())
		}
	})

	t.Run("rejects javascript authorization_endpoint and canonicalizes StripQueryAndFragment", func(t *testing.T) {
		v := NewVault("https://agent.example/agent.json", "https://agent.example/oauth/callback", platformKey, nil)
		if _, err := v.StartAuthCodeFlow("email:alice@example.com", &AuthServerMetadata{
			Issuer:                "https://as.example",
			AuthorizationEndpoint: "javascript:alert(1)",
		}, nil); err == nil {
			t.Fatal("expected javascript: authorization_endpoint to be rejected")
		}
		got, err := StripQueryAndFragment("HTTPS://user:pass@Merchant.Example:443?#frag")
		if err != nil || got != "https://merchant.example/" {
			t.Fatalf("StripQueryAndFragment = %q (err=%v), want https://merchant.example/", got, err)
		}
	})

	t.Run("SSRF safe client blocks private and metadata IPs", func(t *testing.T) {
		safeClient := NewSafeHTTPClient(2*time.Second, false)
		if _, err := safeClient.Get("http://127.0.0.1:1/test"); err == nil {
			t.Fatal("expected SSRF-safe client to block loopback IP when allowLoopback=false")
		}
		if _, err := safeClient.Get("http://169.254.169.254/latest/meta-data/"); err == nil {
			t.Fatal("expected SSRF-safe client to block cloud metadata IP")
		}
	})
}
