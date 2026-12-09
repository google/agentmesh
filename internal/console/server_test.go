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

package console

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/version"
	"google.golang.org/protobuf/proto"
)

// startNoOIDCControlPlaneStub serves a /info with no issuer, the
// bootstrap-token-only mode agentmesh-one runs the console in.
func startNoOIDCControlPlaneStub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		data, err := proto.Marshal(&api.ControlPlaneInfoResponse{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(data)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestNewServerEmbeddedAssets pins the compiled-in frontend path used by
// agentmesh-one and the cmd default: StaticFS serving, SPA fallback, StaticDir
// precedence for live-editing, and the fail-fast when no assets are set.
func TestNewServerEmbeddedAssets(t *testing.T) {
	cpStub := startNoOIDCControlPlaneStub(t)

	t.Run("no assets configured", func(t *testing.T) {
		if _, err := NewServer(Config{ControlPlaneURL: cpStub.URL, AdminToken: "x"}); err == nil {
			t.Fatal("NewServer without StaticDir or StaticFS should fail")
		}
	})

	srv, err := NewServer(Config{
		ControlPlaneURL: cpStub.URL,
		AdminToken:      "x",
		StaticFS:        EmbeddedAssets(),
	})
	if err != nil {
		t.Fatalf("failed to create server with embedded assets: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("failed to read %s body: %v", path, err)
		}
		return resp.StatusCode, string(body)
	}

	if code, body := get("/"); code != http.StatusOK || !strings.Contains(body, "<html") {
		t.Errorf("GET / = %d, want 200 with the embedded index.html", code)
	}
	// A missing file would get the SPA fallback, so a script must not be index.html.
	for _, asset := range []string{"/app.js", "/expired-nodes.js"} {
		if code, body := get(asset); code != http.StatusOK || strings.Contains(body, "<html") {
			t.Errorf("GET %s = %d, want 200 with the embedded script", asset, code)
		}
	}
	// SPA fallback: unknown paths serve index.html.
	if code, body := get("/some/client/route"); code != http.StatusOK || !strings.Contains(body, "<html") {
		t.Errorf("GET /some/client/route = %d, want 200 with index.html fallback", code)
	}

	t.Run("StaticDir wins over StaticFS", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("live-edited marker"), 0o644); err != nil {
			t.Fatalf("failed to write marker: %v", err)
		}
		srv, err := NewServer(Config{
			ControlPlaneURL: cpStub.URL,
			AdminToken:      "x",
			StaticDir:       dir,
			StaticFS:        EmbeddedAssets(),
		})
		if err != nil {
			t.Fatalf("failed to create server: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		resp, err := http.Get(ts.URL + "/")
		if err != nil {
			t.Fatalf("GET / failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(body), "live-edited marker") {
			t.Errorf("StaticDir did not take precedence over StaticFS: %q", body)
		}
	})
}

func TestNewServer_OIDCAutoDiscovery(t *testing.T) {
	// 1. Generate a mock RSA key for OIDC signing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	// 2. Start mock control plane + OIDC server
	var serverURL string
	mux := http.NewServeMux()

	// Mock Control Plane /info endpoint
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		resp := &api.ControlPlaneInfoResponse{
			OidcIssuer: serverURL,
			ClientId:   "mock-console-client",
		}
		data, err := proto.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})

	// Mock OIDC Discovery endpoint
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		cfg := map[string]any{
			"issuer":                 serverURL,
			"authorization_endpoint": serverURL + "/auth",
			"token_endpoint":         serverURL + "/token",
			"jwks_uri":               serverURL + "/keys",
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cfg)
	})

	// Mock OIDC JWKS keys endpoint
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		// Minimum empty JWKS to satisfy client discovery
		jwks := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"n":   privateKey.N.String(),
					"e":   "AQAB",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()
	serverURL = mockSrv.URL

	// 3. Instantiate console Server with auto-discovery flags (empty issuer and client ID)
	cfg := Config{
		ControlPlaneURL: serverURL,
		AdminToken:      "test-admin-token",
		StaticDir:       t.TempDir(),
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// 4. Verify OIDC parameters were discovered and set
	if srv.provider == nil {
		t.Fatal("provider config was not initialized")
	}
	if srv.clientID != "mock-console-client" {
		t.Errorf("expected clientID 'mock-console-client', got '%s'", srv.clientID)
	}
	if srv.provider.Endpoint().AuthURL != serverURL+"/auth" {
		t.Errorf("expected AuthURL '%s', got '%s'", serverURL+"/auth", srv.provider.Endpoint().AuthURL)
	}
}

// TestNewServer_OIDCDiscoveryRetriesTransientFailure guards against a real
// deployment race: if the OIDC issuer (e.g. Dex) is still starting up when
// agentmesh-console boots, discovery must retry instead of permanently disabling
// login for the life of the pod (console's /info reports healthy either way,
// so Kubernetes never restarts it to retry on its own).
func TestNewServer_OIDCDiscoveryRetriesTransientFailure(t *testing.T) {
	var attempts int32
	var serverURL string
	mux := http.NewServeMux()

	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		resp := &api.ControlPlaneInfoResponse{
			OidcIssuer: serverURL,
			ClientId:   "mock-console-client",
		}
		data, err := proto.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) < 3 {
			http.Error(w, "upstream connect error", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 serverURL,
			"authorization_endpoint": serverURL + "/auth",
			"token_endpoint":         serverURL + "/token",
			"jwks_uri":               serverURL + "/keys",
		})
	})

	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{}})
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()
	serverURL = mockSrv.URL

	srv, err := NewServer(Config{
		ControlPlaneURL: serverURL,
		AdminToken:      "test-admin-token",
		StaticDir:       t.TempDir(),
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if srv.provider == nil {
		t.Fatal("expected OIDC discovery to succeed after transient failures, provider is nil")
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Errorf("expected discovery to take 3 attempts, got %d", got)
	}
}

func TestDiscoverProviderWithRetry(t *testing.T) {
	t.Run("succeeds after transient failures", func(t *testing.T) {
		var attempts int32
		mux := http.NewServeMux()
		srv := httptest.NewServer(mux)
		defer srv.Close()
		issuer := srv.URL

		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&attempts, 1) < 3 {
				http.Error(w, "upstream connect error", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuer,
				"jwks_uri": issuer + "/keys",
			})
		})

		if _, err := discoverProviderWithRetry(context.Background(), issuer, 5, time.Millisecond, 5*time.Millisecond); err != nil {
			t.Fatalf("expected discovery to eventually succeed, got: %v", err)
		}
		if got := atomic.LoadInt32(&attempts); got != 3 {
			t.Errorf("expected 3 attempts, got %d", got)
		}
	})

	t.Run("gives up after max attempts", func(t *testing.T) {
		mux := http.NewServeMux()
		srv := httptest.NewServer(mux)
		defer srv.Close()

		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "always down", http.StatusServiceUnavailable)
		})

		if _, err := discoverProviderWithRetry(context.Background(), srv.URL, 3, time.Millisecond, 5*time.Millisecond); err == nil {
			t.Fatal("expected discovery to fail after exhausting retries")
		}
	})

	// A hung connection (issuer accepts but never responds) must not block
	// discovery forever: the client attached via oidc.ClientContext needs its
	// own timeout, since neither the retry loop nor context.Background() bound
	// a single attempt's duration on their own.
	t.Run("does not hang on an unresponsive issuer", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn // accepted but deliberately never responds, to simulate a hang
			}
		}()

		client := &http.Client{Timeout: 50 * time.Millisecond}
		ctx := oidc.ClientContext(context.Background(), client)

		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = discoverProviderWithRetry(ctx, "http://"+ln.Addr().String(), 2, time.Millisecond, 5*time.Millisecond)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("discoverProviderWithRetry hung on an unresponsive issuer instead of timing out")
		}
	})
}

// TestNewServer_BasePathServesBothPrefixes: with a BasePath the console must answer both the
// prefixed URLs it hands out (so a proxy can forward /console/* untouched) and the root.
func TestNewServer_BasePathServesBothPrefixes(t *testing.T) {
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // empty /info: no OIDC, which the console tolerates
	}))
	defer controlPlane.Close()

	srv, err := NewServer(Config{
		ControlPlaneURL: controlPlane.URL,
		AdminToken:      "test-admin-token",
		StaticDir:       t.TempDir(),
		BasePath:        "/console",
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	console := httptest.NewServer(srv.Handler())
	defer console.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, want := range map[string]int{
		"/info":         http.StatusOK,
		"/console/info": http.StatusOK,
	} {
		resp, err := client.Get(console.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: got %d, want %d", path, resp.StatusCode, want)
		}
	}

	// ServeMux sends the bare base path to the subtree root. Which 3xx it picks
	// is the standard library's business and has changed between Go releases;
	// what the console depends on is landing on /console/.
	resp, err := client.Get(console.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		t.Errorf("GET /console: got %d, want a redirect to the subtree root", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "/console/" {
		t.Errorf("GET /console: Location = %q, want %q", got, "/console/")
	}
}

// The console holds mesh admin credentials, so a pasted token must land in an
// httpOnly cookie rather than anywhere JavaScript can read it.
func TestHandleTokenLogin(t *testing.T) {
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // empty /info: no OIDC, which the console tolerates
	}))
	defer controlPlane.Close()

	srv, err := NewServer(Config{
		ControlPlaneURL: controlPlane.URL,
		AdminToken:      "test-admin-token",
		StaticDir:       t.TempDir(),
		BasePath:        "/console",
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	console := httptest.NewServer(srv.Handler())
	defer console.Close()

	post := func(t *testing.T, contentType, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, console.URL+"/console/auth/token", strings.NewReader(body))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := console.Client().Do(req)
		if err != nil {
			t.Fatalf("POST /console/auth/token: %v", err)
		}
		return resp
	}

	sessionCookie := func(resp *http.Response) *http.Cookie {
		for _, c := range resp.Cookies() {
			if c.Name == "agentmesh_session" {
				return c
			}
		}
		return nil
	}

	t.Run("sets an httpOnly session cookie", func(t *testing.T) {
		resp := post(t, "application/json", `{"token":"test-admin-token"}`)
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("got status %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		c := sessionCookie(resp)
		if c == nil {
			t.Fatal("no agentmesh_session cookie set")
		}
		if c.Value != "test-admin-token" {
			t.Errorf("cookie value = %q, want %q", c.Value, "test-admin-token")
		}
		if !c.HttpOnly {
			t.Error("cookie is not HttpOnly, so an XSS could read the mesh admin token")
		}
		if c.Path != "/console/" {
			t.Errorf("cookie path = %q, want %q", c.Path, "/console/")
		}
	})

	t.Run("strips a Bearer prefix", func(t *testing.T) {
		resp := post(t, "application/json", `{"token":"  BeArEr   test-admin-token  "}`)
		defer func() { _ = resp.Body.Close() }()
		c := sessionCookie(resp)
		if c == nil || c.Value != "test-admin-token" {
			t.Fatalf("cookie = %+v, want value %q", c, "test-admin-token")
		}
	})

	// An HTML form can only send these content types, so rejecting them is what
	// stops a cross-origin POST from planting an attacker's session cookie.
	t.Run("rejects form content types", func(t *testing.T) {
		for _, ct := range []string{"application/x-www-form-urlencoded", "text/plain", "multipart/form-data"} {
			resp := post(t, ct, `{"token":"test-admin-token"}`)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Errorf("Content-Type %s: got status %d, want %d", ct, resp.StatusCode, http.StatusUnsupportedMediaType)
			}
			if c := sessionCookie(resp); c != nil {
				t.Errorf("Content-Type %s: session cookie was set anyway", ct)
			}
		}
	})

	t.Run("rejects bad tokens", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty":                `{"token":""}`,
			"whitespace only":      `{"token":"   "}`,
			"bearer with no token": `{"token":"Bearer "}`,
			"not json":             `nonsense`,
			"cookie separator":     `{"token":"abc;def"}`,
			"control char":         `{"token":"abc\ndef"}`,
		} {
			resp := post(t, "application/json", body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: got status %d, want %d", name, resp.StatusCode, http.StatusBadRequest)
			}
			if c := sessionCookie(resp); c != nil {
				t.Errorf("%s: session cookie was set anyway", name)
			}
		}
	})

	t.Run("rejects GET", func(t *testing.T) {
		resp, err := console.Client().Get(console.URL + "/console/auth/token")
		if err != nil {
			t.Fatalf("GET /console/auth/token: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("got status %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
		}
	})
}

// A deletion cookie must carry the same attributes as the cookie it clears,
// or browsers may keep the original session cookie alive after logout.
func TestHandleLogoutCookieAttributes(t *testing.T) {
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer controlPlane.Close()

	srv, err := NewServer(Config{
		ControlPlaneURL: controlPlane.URL,
		AdminToken:      "test-admin-token",
		StaticDir:       t.TempDir(),
		BasePath:        "/console",
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/console/auth/logout", nil)
	rec := httptest.NewRecorder()
	srv.HandleLogout(rec, req)

	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "agentmesh_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("logout did not set a agentmesh_session deletion cookie")
	}
	if cookie.MaxAge >= 0 {
		t.Errorf("MaxAge = %d, want negative to delete the cookie", cookie.MaxAge)
	}
	if !cookie.HttpOnly {
		t.Error("deletion cookie is not HttpOnly, unlike the session cookie it clears")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax to match the session cookie", cookie.SameSite)
	}
	if cookie.Path != "/console/" {
		t.Errorf("cookie path = %q, want %q", cookie.Path, "/console/")
	}
}

// BasePath is concatenated into cookie paths, redirect URLs and mux patterns, so malformed
// flag values (trailing slash, missing leading slash) must be normalized where the flag is read.
func TestNormalizeBasePath(t *testing.T) {
	for input, want := range map[string]string{
		"":               "",
		"/":              "",
		"/console":       "/console",
		"/console/":      "/console",
		"console":        "/console",
		"console//":      "/console",
		"//console":      "/console",
		"/console//sub/": "/console/sub",
	} {
		if got := NormalizeBasePath(input); got != want {
			t.Errorf("NormalizeBasePath(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestConsoleCSRFAndSecurityHeaders(t *testing.T) {
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" {
			data, _ := proto.Marshal(&api.ControlPlaneInfoResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer controlPlane.Close()

	srv, err := NewServer(Config{
		ControlPlaneURL: controlPlane.URL,
		AdminToken:      "test-admin-token",
		StaticFS:        EmbeddedAssets(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	console := httptest.NewServer(srv.Handler())
	defer console.Close()

	// 1. Check anti-clickjacking headers on GET /
	getResp, err := http.Get(console.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = getResp.Body.Close()
	if got := getResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := getResp.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy = %q, want frame-ancestors 'none'", got)
	}

	// 2. Cross-origin cookie-authenticated POST /api/policies must be rejected with 403
	crossReq, _ := http.NewRequest(http.MethodPost, console.URL+"/api/policies", strings.NewReader(`{}`))
	crossReq.Header.Set("Content-Type", "application/json")
	crossReq.Header.Set("Origin", "https://evil.example.com")
	crossReq.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "test-admin-token"})
	crossResp, err := http.DefaultClient.Do(crossReq)
	if err != nil {
		t.Fatalf("POST /api/policies: %v", err)
	}
	_ = crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin POST /api/policies got %d, want 403", crossResp.StatusCode)
	}

	// 3. HTML form Content-Type on cookie-authenticated POST /api/* must be rejected with 415
	formReq, _ := http.NewRequest(http.MethodPost, console.URL+"/api/admin/enrollments/123/approve", strings.NewReader("a=b"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "test-admin-token"})
	formResp, err := http.DefaultClient.Do(formReq)
	if err != nil {
		t.Fatalf("POST /api/admin/enrollments/123/approve: %v", err)
	}
	_ = formResp.Body.Close()
	if formResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("form POST /api/* got %d, want 415", formResp.StatusCode)
	}

	// 4. Same-origin JSON POST /api/policies succeeds
	sameReq, _ := http.NewRequest(http.MethodPost, console.URL+"/api/policies", strings.NewReader(`{}`))
	sameReq.Header.Set("Content-Type", "application/json")
	sameReq.Header.Set("Origin", console.URL)
	sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameReq.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "test-admin-token"})
	sameResp, err := http.DefaultClient.Do(sameReq)
	if err != nil {
		t.Fatalf("same-origin POST /api/policies: %v", err)
	}
	_ = sameResp.Body.Close()
	if sameResp.StatusCode != http.StatusOK {
		t.Errorf("same-origin POST /api/policies got %d, want 200", sameResp.StatusCode)
	}
}

// TestNewServer_StampsVersionIntoIndex: every path that serves index.html must carry the
// build version, or the sidebar shows the raw placeholder.
func TestNewServer_StampsVersionIntoIndex(t *testing.T) {
	previous := version.Version
	version.Version = "v9.9.9-test"
	t.Cleanup(func() { version.Version = previous })

	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // empty /info: no OIDC, which the console tolerates
	}))
	defer controlPlane.Close()

	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<span>"+versionPlaceholder+"</span>"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		ControlPlaneURL: controlPlane.URL,
		AdminToken:      "test-admin-token",
		StaticDir:       staticDir,
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	console := httptest.NewServer(srv.Handler())
	defer console.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{"/", "/index.html", "/some/spa/route"} {
		resp, err := client.Get(console.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "<span>v9.9.9-test</span>" {
			t.Errorf("GET %s: got %d %q, want 200 with the stamped version", path, resp.StatusCode, body)
		}
	}
}

func TestNewServer_CACert(t *testing.T) {
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			data, _ := proto.Marshal(&api.ControlPlaneInfoResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(data)
		case "/admin/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cp.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	// Reject --ca-cert with plaintext http://.
	if _, err := NewServer(Config{
		ControlPlaneURL: "http://127.0.0.1:8080",
		CACertPath:      caPath,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	}); err == nil {
		t.Fatal("NewServer with CACertPath and http://: got nil, want error")
	}

	// Without CACertPath, startup /info fails TLS verification.
	if _, err := NewServer(Config{
		ControlPlaneURL: cp.URL,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	}); err == nil {
		t.Fatal("NewServer without CACertPath against private CA: got nil, want error")
	}

	// With CACertPath, both startup /info and /api/* reverse proxy succeed.
	srv, err := NewServer(Config{
		ControlPlaneURL: cp.URL,
		CACertPath:      caPath,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	})
	if err != nil {
		t.Fatalf("NewServer(CACertPath): %v", err)
	}
	consoleSrv := httptest.NewServer(srv.Handler())
	defer consoleSrv.Close()

	resp, err := http.Get(consoleSrv.URL + "/api/admin/status")
	if err != nil {
		t.Fatalf("GET /api/admin/status: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("/api/admin/status = %d %q, want 200 {\"ok\":true}", resp.StatusCode, string(body))
	}
}

// TestConsoleAPIAllowlistCSRFAndUpstreamHost verifies R3-S05-02 and R3-S05-05:
// /api/ only proxies allowlisted routes, rejects traversal, blocks same-site/cross-site
// Sec-Fetch-Site on cookie-backed GETs, checks Origin scheme, and sends upstream Host.
func TestConsoleAPIAllowlistCSRFAndUpstreamHost(t *testing.T) {
	var upstreamHits atomic.Int32
	var lastUpstreamHost atomic.Value
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" && r.Header.Get("X-Proxy-Probe") == "" {
			data, _ := proto.Marshal(&api.ControlPlaneInfoResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(data)
			return
		}
		upstreamHits.Add(1)
		lastUpstreamHost.Store(r.Host)
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()

	srv, err := NewServer(Config{
		ControlPlaneURL: cp.URL + "/",
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
		ExternalURL:     "https://console.example",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	consoleSrv := httptest.NewServer(srv.Handler())
	defer consoleSrv.Close()

	// Disallowed routes and traversal attempts must return 404 without hitting upstream.
	for _, blocked := range []string{
		"/api/oauth/authorize?client_id=x",
		"/api/enroll",
		"/api/sts/token",
		"/api/metrics",
		"/api/admin/%2e%2e/oauth/authorize",
		"/api/admin/..%2foauth/authorize",
		"/api/admin/../oauth/authorize",
	} {
		req, _ := http.NewRequest(http.MethodGet, consoleSrv.URL+blocked, nil)
		req.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "secret-oidc-jwt"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", blocked, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", blocked, resp.StatusCode)
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("blocked /api/ paths reached upstream %d times, want 0", hits)
	}

	// Cookie-backed GET with Sec-Fetch-Site: same-site or cross-site must be rejected with 403.
	for _, sfs := range []string{"same-site", "cross-site"} {
		req, _ := http.NewRequest(http.MethodGet, consoleSrv.URL+"/api/user/status", nil)
		req.Header.Set("Sec-Fetch-Site", sfs)
		req.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "secret-oidc-jwt"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/user/status (%s): %v", sfs, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cookie GET with Sec-Fetch-Site=%s got %d, want 403", sfs, resp.StatusCode)
		}
	}

	// Origin scheme downgrade (http:// against ExternalURL https://) must be rejected with 403.
	downgradeReq, _ := http.NewRequest(http.MethodPost, consoleSrv.URL+"/api/policies", strings.NewReader(`{}`))
	downgradeReq.Header.Set("Content-Type", "application/json")
	downgradeReq.Header.Set("Origin", "http://console.example")
	downgradeReq.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "secret-oidc-jwt"})
	downgradeResp, err := http.DefaultClient.Do(downgradeReq)
	if err != nil {
		t.Fatalf("POST /api/policies scheme downgrade: %v", err)
	}
	_ = downgradeResp.Body.Close()
	if downgradeResp.StatusCode != http.StatusForbidden {
		t.Errorf("Origin http:// against https:// ExternalURL got %d, want 403", downgradeResp.StatusCode)
	}

	// Allowlisted routes succeed and send upstream Host (not browser console.example).
	wantHost := strings.TrimPrefix(cp.URL, "http://")
	for _, allowed := range []string{"/api/admin/status", "/api/user/status", "/api/users/me", "/api/policies", "/api/info"} {
		req, _ := http.NewRequest(http.MethodGet, consoleSrv.URL+allowed, nil)
		req.Host = "console.example"
		req.Header.Set("X-Proxy-Probe", "1")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(&http.Cookie{Name: "agentmesh_session", Value: "secret-oidc-jwt"})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", allowed, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", allowed, resp.StatusCode)
		}
		if gotHost, _ := lastUpstreamHost.Load().(string); gotHost != wantHost {
			t.Errorf("GET %s upstream Host = %q, want %q", allowed, gotHost, wantHost)
		}
	}
}

// TestConsoleTransportInfoErrorsAndStaticDirListing verifies R3-S05-03 and R3-S05-08:
// non-loopback plaintext control plane is rejected by default, non-200 /info fails
// NewServer, unsafe non-loopback http:// OIDC issuer is disabled, and /vendor
// serves SPA fallback instead of a directory listing.
func TestConsoleTransportInfoErrorsAndStaticDirListing(t *testing.T) {
	// R3-S05-03: non-loopback http:// rejected without AllowInsecureControlPlane.
	if _, err := NewServer(Config{
		ControlPlaneURL: "http://agentmesh-control-plane.default.svc:8080",
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	}); err == nil {
		t.Fatal("NewServer with non-loopback http:// and AllowInsecureControlPlane=false: got nil, want error")
	}

	// R3-S05-08: non-200 /info fails startup rather than silently disabling OIDC.
	unhealthyCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer unhealthyCP.Close()
	if _, err := NewServer(Config{
		ControlPlaneURL: unhealthyCP.URL,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	}); err == nil {
		t.Fatal("NewServer with 503 /info: got nil, want error")
	}

	// R3-S05-08: unsafe non-loopback plaintext OIDC issuer is ignored (OIDC disabled).
	unsafeOIDCCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := proto.Marshal(&api.ControlPlaneInfoResponse{
			OidcIssuer: "http://idp.insecure.example",
			ClientId:   "cid",
		})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(data)
	}))
	defer unsafeOIDCCP.Close()
	srv, err := NewServer(Config{
		ControlPlaneURL: unsafeOIDCCP.URL,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	})
	if err != nil {
		t.Fatalf("NewServer(unsafe OIDC issuer): %v", err)
	}
	if srv.provider != nil {
		t.Fatal("expected OIDC provider to remain nil for plaintext non-loopback issuer")
	}

	// R3-S05-08: /vendor and /vendor/ must serve SPA index.html, not a directory listing.
	consoleSrv := httptest.NewServer(srv.Handler())
	defer consoleSrv.Close()
	for _, p := range []string{"/vendor", "/vendor/"} {
		resp, err := http.Get(consoleSrv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<html") || strings.Contains(string(body), "<pre>") {
			t.Errorf("GET %s returned status=%d body=%q (expected SPA index.html, no directory listing)", p, resp.StatusCode, string(body))
		}
	}
}

// TestConsoleOAuthCallbackRefusesTokenEndpointRedirect verifies R3-C01-11:
// HandleCallback disables redirects on oauth2Config.Exchange so auth codes and
// PKCE verifiers are never forwarded to a redirected host.
func TestConsoleOAuthCallbackRefusesTokenEndpointRedirect(t *testing.T) {
	var sinkHits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		data, _ := proto.Marshal(&api.ControlPlaneInfoResponse{
			OidcIssuer: idpURL,
			ClientId:   "console-client",
		})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/auth",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/steal", http.StatusTemporaryRedirect)
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	srv, err := NewServer(Config{
		ControlPlaneURL: idpURL,
		AdminToken:      "tok",
		StaticFS:        EmbeddedAssets(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://console.local/auth/callback?state=st1&code=secret-auth-code", nil)
	req.AddCookie(&http.Cookie{Name: "agentmesh_oidc_state", Value: "st1"})
	req.AddCookie(&http.Cookie{Name: "agentmesh_oidc_verifier", Value: "secret-pkce-verifier"})
	rec := httptest.NewRecorder()
	srv.HandleCallback(rec, req)
	if rec.Code == http.StatusFound {
		t.Fatalf("HandleCallback succeeded across 307 redirect (status %d), want error", rec.Code)
	}
	if hits := sinkHits.Load(); hits != 0 {
		t.Fatalf("token redirect sink received %d requests, want 0", hits)
	}
}
