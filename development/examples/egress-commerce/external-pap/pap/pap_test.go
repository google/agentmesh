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

package pap

import (
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/development/examples/egress-commerce/external-pap/oauthdpop"
	"github.com/google/agentmesh/internal/httpsig"
)

// verifyPoppySessionHeader mirrors PAP 1.0 §5.3 company-side verification:
// fetches CIMD (no redirects), fetches JWKS, verifies poppy_dlg, verifies
// poppy-session+jwt with cnf.jwk, checks aud/htm/htu/ath, and ensures the
// delegation carries no user or company PII.
func verifyPoppySessionHeader(t *testing.T, r *http.Request, ingressClient *http.Client, expectedCompanyID, expectedHTU string) (sub, kid, sid string, hasATH bool) {
	t.Helper()
	if got := r.Header.Get("Poppy-Version"); got != "1.0" {
		t.Fatalf("Poppy-Version = %q, want 1.0", got)
	}
	rawSession := r.Header.Get("Poppy-Session")
	if rawSession == "" {
		t.Fatalf("missing Poppy-Session header")
	}

	// Parse unverified first to get iss (client_id) and poppy_dlg header.
	parser := jwt.NewParser()
	unverified, _, err := parser.ParseUnverified(rawSession, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("ParseUnverified Poppy-Session: %v", err)
	}
	if unverified.Header["typ"] != "poppy-session+jwt" {
		t.Fatalf("Session typ = %v, want poppy-session+jwt", unverified.Header["typ"])
	}
	claims := unverified.Claims.(jwt.MapClaims)
	clientID, _ := claims["iss"].(string)
	dlgCompact, _ := unverified.Header["poppy_dlg"].(string)
	if clientID == "" || dlgCompact == "" {
		t.Fatalf("Session missing iss (%q) or poppy_dlg", clientID)
	}

	// Fetch CIMD without redirects per PAP §5.3 #1.
	noRedir := *ingressClient
	noRedir.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cimdResp, err := noRedir.Get(clientID)
	if err != nil {
		t.Fatalf("GET CIMD %s: %v", clientID, err)
	}
	defer func() { _ = cimdResp.Body.Close() }()
	if cimdResp.StatusCode != http.StatusOK {
		t.Fatalf("GET CIMD status = %d", cimdResp.StatusCode)
	}
	var cimd oauthdpop.ClientMetadata
	if err := json.NewDecoder(cimdResp.Body).Decode(&cimd); err != nil {
		t.Fatalf("decode CIMD: %v", err)
	}
	if cimd.ClientID != clientID {
		t.Fatalf("CIMD client_id = %q, want %q", cimd.ClientID, clientID)
	}

	jwksResp, err := noRedir.Get(cimd.JWKSURI)
	if err != nil {
		t.Fatalf("GET JWKS %s: %v", cimd.JWKSURI, err)
	}
	defer func() { _ = jwksResp.Body.Close() }()
	var jwks httpsig.JWKS
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}

	// Verify delegation JWT against platform JWKS.
	dlgTok, err := jwt.Parse(dlgCompact, func(tok *jwt.Token) (any, error) {
		kID, _ := tok.Header["kid"].(string)
		for _, k := range jwks.Keys {
			if k.KID == kID {
				return httpsig.PublicKeyFromJWK(k)
			}
		}
		return nil, jwt.ErrTokenUnverifiable
	}, jwt.WithIssuer(clientID))
	if err != nil || !dlgTok.Valid {
		t.Fatalf("verify poppy_dlg: %v", err)
	}
	if dlgTok.Header["typ"] != "poppy-delegation+jwt" {
		t.Fatalf("delegation typ = %v, want poppy-delegation+jwt", dlgTok.Header["typ"])
	}
	dlgClaims := dlgTok.Claims.(jwt.MapClaims)
	if _, hasSub := dlgClaims["sub"]; hasSub {
		t.Fatalf("PAP §5.2 violation: delegation MUST NOT contain sub")
	}
	if _, hasAud := dlgClaims["aud"]; hasAud {
		t.Fatalf("PAP §5.2 violation: delegation MUST NOT contain aud")
	}
	iatF, _ := dlgClaims["iat"].(float64)
	expF, _ := dlgClaims["exp"].(float64)
	if expF-iatF > float64((24 * time.Hour).Seconds()) {
		t.Fatalf("PAP §5.2 violation: delegation TTL > 24h")
	}

	rawCNF, _ := json.Marshal(dlgClaims["cnf"])
	var cnf struct {
		JWK httpsig.JWK `json:"jwk"`
	}
	if err := json.Unmarshal(rawCNF, &cnf); err != nil {
		t.Fatalf("decode cnf.jwk: %v", err)
	}
	dlgThumb, err := httpsig.Thumbprint(cnf.JWK)
	if err != nil {
		t.Fatalf("Thumbprint(cnf.jwk): %v", err)
	}
	if unverified.Header["kid"] != dlgThumb {
		t.Fatalf("Session kid = %v, want delegated thumbprint %q", unverified.Header["kid"], dlgThumb)
	}
	dlgPub, err := httpsig.PublicKeyFromJWK(cnf.JWK)
	if err != nil {
		t.Fatalf("PublicKeyFromJWK(cnf.jwk): %v", err)
	}

	// Verify Session JWT signature and claims.
	sessTok, err := jwt.Parse(rawSession, func(tok *jwt.Token) (any, error) {
		return dlgPub.(*ecdsa.PublicKey), nil
	}, jwt.WithIssuer(clientID), jwt.WithAudience(expectedCompanyID))
	if err != nil || !sessTok.Valid {
		t.Fatalf("verify Poppy-Session: %v", err)
	}
	sClaims := sessTok.Claims.(jwt.MapClaims)
	if sClaims["htm"] != r.Method {
		t.Fatalf("Session htm = %v, want %s", sClaims["htm"], r.Method)
	}
	if sClaims["htu"] != expectedHTU {
		t.Fatalf("Session htu = %v, want %s", sClaims["htu"], expectedHTU)
	}

	authHdr := r.Header.Get("Authorization")
	athVal, hasATHClaim := sClaims["ath"].(string)
	if authHdr == "" {
		if hasATHClaim {
			t.Fatalf("PAP §5.3 violation: ath must be absent when signed out")
		}
	} else {
		parts := strings.SplitN(authHdr, " ", 2)
		wantATH := oauthdpop.AccessTokenHash(parts[1])
		if athVal != wantATH {
			t.Fatalf("Session ath = %q, want %q", athVal, wantATH)
		}
	}

	sub, _ = sClaims["sub"].(string)
	sid, _ = sClaims["sid"].(string)
	return sub, dlgThumb, sid, hasATHClaim
}

func TestPAPSignedOutOAuthDPoPAndMultiUserIsolation(t *testing.T) {
	platformKey, err := httpsig.GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	platformPub, err := httpsig.PublicKeyFromJWK(platformKey.JWK)
	if err != nil {
		t.Fatalf("PublicKeyFromJWK: %v", err)
	}

	const merchantHost = "merchant.pap.test"
	const logicalOrigin = "http://" + merchantHost

	var ingressServer *httptest.Server
	var ingressHandler http.Handler
	ingressServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ingressHandler.ServeHTTP(w, r)
	}))
	defer ingressServer.Close()

	var mu sync.Mutex
	dpopNonceIssued := false
	validTokens := map[string]string{} // access_token -> user

	merchantMux := http.NewServeMux()
	merchantMux.HandleFunc("/.well-known/poppy.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"protocol_version": "1.0",
			"organization": map[string]string{
				"name":   "Cliffside Mock",
				"domain": merchantHost,
			},
			"auth": map[string]any{
				"issuer": logicalOrigin,
				"scopes": map[string]string{"orders:read": "Read rewards"},
			},
		})
	})
	merchantMux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthdpop.ProtectedResourceMetadata{
			Resource:             logicalOrigin,
			AuthorizationServers: []string{logicalOrigin},
		})
	})
	merchantMux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthdpop.AuthServerMetadata{
			Issuer:                               logicalOrigin,
			AuthorizationEndpoint:                logicalOrigin + "/oauth/authorize",
			TokenEndpoint:                        logicalOrigin + "/oauth/token",
			ProtectedResources:                   []string{logicalOrigin},
			GrantTypesSupported:                  []string{"authorization_code", "refresh_token"},
			ScopesSupported:                      []string{"orders:read"},
			DPoPSigningAlgValuesSupported:        []string{"ES256"},
			AuthorizationResponseIssParamSupport: true,
		})
	})
	merchantMux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		assertion, err := jwt.Parse(r.FormValue("client_assertion"), func(tok *jwt.Token) (any, error) {
			return platformPub.(*ecdsa.PublicKey), nil
		}, jwt.WithAudience(logicalOrigin), jwt.WithIssuer(ingressServer.URL+"/agent.json"))
		if err != nil || !assertion.Valid {
			http.Error(w, "invalid client_assertion", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("DPoP") == "" {
			http.Error(w, "missing DPoP", http.StatusBadRequest)
			return
		}
		tok := "dpop-at-alice"
		mu.Lock()
		validTokens[tok] = "alice-merchant-account"
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  tok,
			"token_type":    "DPoP",
			"expires_in":    3600,
			"refresh_token": "rt-alice",
			"scope":         "orders:read",
		})
	})
	merchantMux.HandleFunc("/api/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	})
	merchantMux.HandleFunc("/api/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(api.HeaderMeshPrincipal) != "" {
			http.Error(w, "X-Mesh-Principal leaked", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Signature-Agent") != "" {
			http.Error(w, "caller-spoofed Signature-Agent leaked", http.StatusInternalServerError)
			return
		}
		sub, kid, sid, hasATH := verifyPoppySessionHeader(t, r, ingressServer.Client(), logicalOrigin, logicalOrigin+"/api/whoami")
		// Also verify RFC 9421 operator signature covering poppy-session with Expires & Nonce.
		sig, err := httpsig.VerifyRequest(r, nil, []httpsig.JWK{platformKey.JWK}, time.Now())
		if err != nil || !sig.HasComponent("poppy-session") || !sig.HasExpires || sig.Nonce == "" {
			http.Error(w, "invalid operator signature", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Set-Cookie", "merchant_cookie=secret")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":       sub,
			"kid":       kid,
			"sid":       sid,
			"signed_in": hasATH,
		})
	})
	merchantMux.HandleFunc("/api/rewards", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sub, _, _, hasATH := verifyPoppySessionHeader(t, r, ingressServer.Client(), logicalOrigin, logicalOrigin+"/api/rewards")
		authHdr := r.Header.Get("Authorization")
		if authHdr == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cliffside", scope="orders:read"`)
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_token"})
			return
		}
		// Force a transparent DPoP-Nonce challenge once.
		mu.Lock()
		needNonce := !dpopNonceIssued
		dpopNonceIssued = true
		mu.Unlock()
		if needNonce {
			w.Header().Set("DPoP-Nonce", "resource-nonce-42")
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !hasATH || !strings.HasPrefix(authHdr, "DPoP ") {
			http.Error(w, "missing DPoP token or ath", http.StatusUnauthorized)
			return
		}
		// Verify DPoP proof carries the nonce and ath.
		dpopTok, err := jwt.Parse(r.Header.Get("DPoP"), func(tok *jwt.Token) (any, error) {
			rawJWK, _ := json.Marshal(tok.Header["jwk"])
			var j httpsig.JWK
			_ = json.Unmarshal(rawJWK, &j)
			return httpsig.PublicKeyFromJWK(j)
		})
		if err != nil || !dpopTok.Valid || dpopTok.Claims.(jwt.MapClaims)["nonce"] != "resource-nonce-42" {
			http.Error(w, "invalid DPoP proof/nonce", http.StatusUnauthorized)
			return
		}
		// Verify operator RFC 9421 signature covers BOTH poppy-session AND authorization.
		sig, err := httpsig.VerifyRequest(r, body, []httpsig.JWK{platformKey.JWK}, time.Now())
		if err != nil || !sig.HasComponent("poppy-session") || !sig.HasComponent("authorization") || !sig.HasComponent("dpop") {
			http.Error(w, "operator signature must cover poppy-session, authorization, and dpop", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": sub, "points": 1250})
	})

	merchant := httptest.NewServer(merchantMux)
	defer merchant.Close()
	merchantURL, _ := url.Parse(merchant.URL)

	proxy, err := NewProxy(Config{
		PublicBaseURL:               ingressServer.URL,
		PlatformKey:                 platformKey,
		HopToken:                    "pap-hop-token",
		AllowInsecureHTTPForTesting: true,
		AuthenticateCallback: func(r *http.Request) (string, bool) {
			p := r.Header.Get("X-Test-Browser-Principal")
			return p, p != ""
		},
		EnableOperatorSignature: true,
		HTTPClient:              merchant.Client(),
		UpstreamForHost: func(host string) (string, string) {
			if host == merchantHost {
				return "http", merchantURL.Host
			}
			return "", ""
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	ingressHandler = proxy.IngressHandler()

	// Fail closed when HopToken or AuthenticateCallback are missing.
	if _, err := NewProxy(Config{
		PublicBaseURL:               ingressServer.URL,
		PlatformKey:                 platformKey,
		AllowInsecureHTTPForTesting: true,
	}); err == nil {
		t.Fatal("expected NewProxy without HopToken to fail closed")
	}

	callWithTask := func(principal, task, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		req.Host = merchantHost
		req.Header.Set("Authorization", "Bearer pap-hop-token")
		req.Header.Set("Signature-Agent", `sig1="https://spoofed.example"`)
		if principal != "" {
			req.Header.Set(api.HeaderMeshPrincipal, principal)
		}
		if task != "" {
			req.Header.Set(api.HeaderMeshTask, task)
		}
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		return rec
	}
	call := func(principal, path string) *httptest.ResponseRecorder {
		return callWithTask(principal, "task-1", path)
	}

	// 1. Missing X-Mesh-Principal fails closed (403).
	if rec := call("", "/api/whoami"); rec.Code != http.StatusForbidden {
		t.Fatalf("missing principal status = %d, want 403", rec.Code)
	}

	// 2. Signed-out /api/whoami works for Alice and Bob with distinct pairwise sub + delegated kid,
	//    strips upstream Set-Cookie, and isolates sid across distinct X-Mesh-Task values.
	aliceWho := callWithTask("email:alice@example.com", "task-1", "/api/whoami")
	if aliceWho.Code != http.StatusOK {
		t.Fatalf("alice whoami = %d: %s", aliceWho.Code, aliceWho.Body.String())
	}
	if aliceWho.Header().Get("Set-Cookie") != "" {
		t.Fatalf("upstream Set-Cookie leaked to caller: %q", aliceWho.Header().Get("Set-Cookie"))
	}
	var aliceInfo map[string]any
	_ = json.Unmarshal(aliceWho.Body.Bytes(), &aliceInfo)

	aliceTask2 := callWithTask("email:alice@example.com", "task-2", "/api/whoami")
	if aliceTask2.Code != http.StatusOK {
		t.Fatalf("alice task-2 whoami = %d: %s", aliceTask2.Code, aliceTask2.Body.String())
	}
	var aliceInfo2 map[string]any
	_ = json.Unmarshal(aliceTask2.Body.Bytes(), &aliceInfo2)
	if aliceInfo["sub"] != aliceInfo2["sub"] {
		t.Fatalf("PAP §5.1 violation: same (principal, company) changed pairwise sub across tasks: %v vs %v", aliceInfo["sub"], aliceInfo2["sub"])
	}
	if aliceInfo["sid"] == aliceInfo2["sid"] {
		t.Fatalf("PAP §5.2 violation: distinct tasks shared sid: %v", aliceInfo["sid"])
	}

	// 2b. Merchant redirect is NOT followed (no credential leakage across redirects).
	if redirRec := call("email:alice@example.com", "/api/redirect"); redirRec.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302 (must not follow redirects)", redirRec.Code)
	}

	bobWho := call("email:bob@example.com", "/api/whoami")
	if bobWho.Code != http.StatusOK {
		t.Fatalf("bob whoami = %d: %s", bobWho.Code, bobWho.Body.String())
	}
	var bobInfo map[string]any
	_ = json.Unmarshal(bobWho.Body.Bytes(), &bobInfo)

	if aliceInfo["sub"] == bobInfo["sub"] || aliceInfo["kid"] == bobInfo["kid"] {
		t.Fatalf("PAP §5.1/§5.2 violation: Alice and Bob shared sub or delegated kid: alice=%v bob=%v", aliceInfo, bobInfo)
	}
	if strings.Contains(aliceInfo["sub"].(string), "alice") {
		t.Fatalf("PAP §5.1 violation: pairwise sub must not contain PII: %v", aliceInfo["sub"])
	}

	// 3. Alice calls /api/rewards before linking -> gets automatic 401 interaction_required + authorization_url.
	rec := call("email:alice@example.com", "/api/rewards")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unlinked rewards = %d, want 401", rec.Code)
	}
	var challenge struct {
		Error            string   `json:"error"`
		AuthorizationURL string   `json:"authorization_url"`
		Scopes           []string `json:"scopes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode interaction_required: %v", err)
	}
	if challenge.Error != "interaction_required" || challenge.AuthorizationURL == "" {
		t.Fatalf("unexpected challenge: %+v", challenge)
	}
	if strings.Contains(rec.Body.String(), "dpop-at-alice") {
		t.Fatalf("token leaked in challenge")
	}

	// 4. Simulate OAuth login CSRF defense on /oauth/callback:
	//    unauthenticated -> 401, Mallory -> 403, Alice -> 200 (with security headers & no PII).
	authU, _ := url.Parse(challenge.AuthorizationURL)
	state := authU.Query().Get("state")
	cbURL := ingressServer.URL + "/oauth/callback?code=code-123&state=" + url.QueryEscape(state) + "&iss=" + url.QueryEscape(logicalOrigin)

	unauthResp, err := ingressServer.Client().Get(cbURL)
	if err != nil {
		t.Fatalf("GET unauth callback: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated callback status = %d, want 401", unauthResp.StatusCode)
	}

	malloryReq, _ := http.NewRequest(http.MethodGet, cbURL, nil)
	malloryReq.Header.Set("X-Test-Browser-Principal", "email:mallory@example.com")
	malloryResp, err := ingressServer.Client().Do(malloryReq)
	if err != nil {
		t.Fatalf("GET mallory callback: %v", err)
	}
	_ = malloryResp.Body.Close()
	if malloryResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-principal CSRF callback status = %d, want 403", malloryResp.StatusCode)
	}

	aliceReq, _ := http.NewRequest(http.MethodGet, cbURL, nil)
	aliceReq.Header.Set("X-Test-Browser-Principal", "email:alice@example.com")
	cbResp, err := ingressServer.Client().Do(aliceReq)
	if err != nil {
		t.Fatalf("GET oauth callback: %v", err)
	}
	cbBody, _ := io.ReadAll(cbResp.Body)
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("oauth callback = %d: %s", cbResp.StatusCode, cbBody)
	}
	if cbResp.Header.Get("Referrer-Policy") != "no-referrer" || cbResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing callback security headers: %v", cbResp.Header)
	}
	if strings.Contains(string(cbBody), "dpop-at-alice") || strings.Contains(string(cbBody), "rt-alice") || strings.Contains(string(cbBody), "alice@example.com") {
		t.Fatalf("PAP §10.2 violation: secret token or PII leaked in callback response: %s", cbBody)
	}

	// 5. Alice retries /api/rewards -> DPoP nonce retry happens transparently -> 200 OK with points=1250!
	rewardsRec := call("email:alice@example.com", "/api/rewards")
	if rewardsRec.Code != http.StatusOK {
		t.Fatalf("linked alice rewards = %d: %s", rewardsRec.Code, rewardsRec.Body.String())
	}
	if !strings.Contains(rewardsRec.Body.String(), "1250") {
		t.Fatalf("unexpected rewards body: %s", rewardsRec.Body.String())
	}

	// 6. Bob calls /api/rewards -> MUST still get 401 interaction_required (never uses Alice's token!).
	bobRewards := call("email:bob@example.com", "/api/rewards")
	if bobRewards.Code != http.StatusUnauthorized {
		t.Fatalf("bob rewards = %d, want 401 interaction_required (got body: %s)", bobRewards.Code, bobRewards.Body.String())
	}
}
