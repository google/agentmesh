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

package standalone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestWsListenMultiaddr(t *testing.T) {
	cases := []struct {
		bind    string
		useTLS  bool
		want    string
		wantErr bool
	}{
		{bind: "0.0.0.0:8080", want: "/ip4/0.0.0.0/tcp/8080/ws"},
		{bind: "127.0.0.1:0", want: "/ip4/127.0.0.1/tcp/0/ws"},
		{bind: ":9090", want: "/ip4/0.0.0.0/tcp/9090/ws"},
		{bind: "[::1]:8080", want: "/ip6/::1/tcp/8080/ws"},
		{bind: "0.0.0.0:8443", useTLS: true, want: "/ip4/0.0.0.0/tcp/8443/tls/ws"},
		{bind: "127.0.0.1:0", useTLS: true, want: "/ip4/127.0.0.1/tcp/0/tls/ws"},
		{bind: "[::1]:8443", useTLS: true, want: "/ip6/::1/tcp/8443/tls/ws"},
		{bind: "example.com:8080", wantErr: true},
		{bind: "8080", wantErr: true},
	}
	for _, tc := range cases {
		got, err := wsListenMultiaddr(tc.bind, tc.useTLS)
		if tc.wantErr {
			if err == nil {
				t.Errorf("wsListenMultiaddr(%q, %v) = %q, want error", tc.bind, tc.useTLS, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("wsListenMultiaddr(%q, %v) failed: %v", tc.bind, tc.useTLS, err)
			continue
		}
		if got != tc.want {
			t.Errorf("wsListenMultiaddr(%q, %v) = %q, want %q", tc.bind, tc.useTLS, got, tc.want)
		}
	}
}

func TestExternalMultiaddr(t *testing.T) {
	cases := []struct {
		url     string
		want    string
		wantErr bool
	}{
		{url: "https://my-agentmesh.a.run.app", want: "/dns4/my-agentmesh.a.run.app/tcp/443/wss"},
		{url: "http://192-168-1-50.nip.io:8080", want: "/dns4/192-168-1-50.nip.io/tcp/8080/ws"},
		{url: "http://192.168.1.50:8080", want: "/ip4/192.168.1.50/tcp/8080/ws"},
		{url: "https://mesh.example:8443", want: "/dns4/mesh.example/tcp/8443/wss"},
		{url: "ftp://mesh.example", wantErr: true},
		{url: "http://", wantErr: true},
	}
	for _, tc := range cases {
		got, err := externalMultiaddr(tc.url)
		if tc.wantErr {
			if err == nil {
				t.Errorf("externalMultiaddr(%q) = %q, want error", tc.url, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("externalMultiaddr(%q) failed: %v", tc.url, err)
			continue
		}
		if got != tc.want {
			t.Errorf("externalMultiaddr(%q) = %q, want %q", tc.url, got, tc.want)
		}
	}
}

func TestEnsureRouterKeyDeterministic(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	key1 := filepath.Join(dir1, routerKeyFile)
	key2 := filepath.Join(dir2, routerKeyFile)

	if err := ensureRouterKey(key1, "mesh_adm_fixed_secret"); err != nil {
		t.Fatalf("ensureRouterKey(key1): %v", err)
	}
	if err := ensureRouterKey(key2, "mesh_adm_fixed_secret"); err != nil {
		t.Fatalf("ensureRouterKey(key2): %v", err)
	}

	b1, err := os.ReadFile(key1)
	if err != nil {
		t.Fatalf("ReadFile(key1): %v", err)
	}
	b2, err := os.ReadFile(key2)
	if err != nil {
		t.Fatalf("ReadFile(key2): %v", err)
	}
	p1, err := crypto.UnmarshalPrivateKey(b1)
	if err != nil {
		t.Fatalf("UnmarshalPrivateKey(b1): %v", err)
	}
	p2, err := crypto.UnmarshalPrivateKey(b2)
	if err != nil {
		t.Fatalf("UnmarshalPrivateKey(b2): %v", err)
	}
	id1, _ := peer.IDFromPrivateKey(p1)
	id2, _ := peer.IDFromPrivateKey(p2)
	if id1 != id2 {
		t.Fatalf("peer IDs differ for same adminToken: %s vs %s", id1, id2)
	}

	// Existing key file must not be overwritten by a different admin token.
	if err := ensureRouterKey(key1, "mesh_adm_other_secret"); err != nil {
		t.Fatalf("ensureRouterKey existing: %v", err)
	}
	b1After, err := os.ReadFile(key1)
	if err != nil {
		t.Fatalf("ReadFile(key1 after): %v", err)
	}
	if string(b1) != string(b1After) {
		t.Fatalf("ensureRouterKey overwrote an existing router.key")
	}
}

// A hub behind a reverse proxy that did not state --external-url advertises
// its own listener, which members behind the proxy cannot reach. The first
// proxied request says so, every proxied request is counted, and the
// request itself is served unchanged. With --external-url, or without
// forwarded headers, nothing is counted.
func TestWrapPublicHTTPHandlerCountsProxiedRequestsWithoutExternalURL(t *testing.T) {
	served := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		w.WriteHeader(http.StatusNoContent)
	})
	counter := func(t *testing.T) float64 {
		t.Helper()
		var m dto.Metric
		if err := proxiedWithoutExternalURL.Write(&m); err != nil {
			t.Fatal(err)
		}
		return m.GetCounter().GetValue()
	}
	serve := func(h http.Handler, forwardedProto, forwardedHost string) int {
		req := httptest.NewRequest(http.MethodGet, "http://0.0.0.0:8080/info", nil)
		if forwardedProto != "" {
			req.Header.Set("X-Forwarded-Proto", forwardedProto)
		}
		if forwardedHost != "" {
			req.Header.Set("X-Forwarded-Host", forwardedHost)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	inferring := (&Server{opts: Options{}}).wrapPublicHTTPHandler(next)
	before := counter(t)
	if code := serve(inferring, "", ""); code != http.StatusNoContent {
		t.Fatalf("plain request: status %d, want 204", code)
	}
	if got := counter(t); got != before {
		t.Errorf("plain request counted: %v, want %v", got, before)
	}
	if code := serve(inferring, "https", "agentmesh-one-xyz-uc.a.run.app"); code != http.StatusNoContent {
		t.Fatalf("proxied request: status %d, want 204 (served unchanged)", code)
	}
	if code := serve(inferring, "", "agentmesh-one-xyz-uc.a.run.app"); code != http.StatusNoContent {
		t.Fatalf("proxied request (host only): status %d, want 204", code)
	}
	if got := counter(t); got != before+2 {
		t.Errorf("two proxied requests counted as %v, want %v", got-before, 2)
	}

	explicit := (&Server{opts: Options{ExternalURL: "https://mesh.example.com"}}).wrapPublicHTTPHandler(next)
	before = counter(t)
	if code := serve(explicit, "https", "agentmesh-one-xyz-uc.a.run.app"); code != http.StatusNoContent {
		t.Fatalf("with --external-url: status %d, want 204", code)
	}
	if got := counter(t); got != before {
		t.Errorf("with --external-url a proxied request was counted: %v, want %v", got, before)
	}
	if served != 4 {
		t.Errorf("next handler served %d requests, want 4", served)
	}
}

func roleGrantsIngressMode(r *api.PolicyRole, mode api.IngressAuthMode) bool {
	for _, g := range r.GetAllowedIngress() {
		modes := g.GetAllowedAuthModes()
		if len(modes) == 0 {
			if mode == api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE {
				return true
			}
			continue
		}
		if slices.Contains(modes, mode) {
			return true
		}
	}
	return false
}

func TestDefaultDevPolicyRolesSafeIngressCeiling(t *testing.T) {
	roles := defaultDevPolicyRoles()
	var nodeRole *api.PolicyRole
	for _, r := range roles {
		if r.GetName() == api.RoleNode {
			nodeRole = r
			break
		}
	}
	if nodeRole == nil {
		t.Fatalf("defaultDevPolicyRoles missing %s", api.RoleNode)
	}
	if !roleGrantsIngressMode(nodeRole, api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE) {
		t.Errorf("default %s role denied INGRESS_AUTH_MODE_EDGE, want allowed", api.RoleNode)
	}
	if roleGrantsIngressMode(nodeRole, api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH) {
		t.Errorf("default %s role allowed INGRESS_AUTH_MODE_PASSTHROUGH, want denied by safe default", api.RoleNode)
	}
}

func TestStandaloneSinglePortIngressAndSeededPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv, err := New(Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	wantIngressURL := srv.PublicURL() + "/ingress"
	if got := srv.IngressURL(); got != wantIngressURL {
		t.Fatalf("srv.IngressURL() = %q, want %q", got, wantIngressURL)
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// Wait briefly for the embedded router's initial lease to be visible on /info.
	var leasedIngressURL string
	deadline := time.Now().Add(5 * time.Second)
	for {
		infoReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.PublicURL()+"/info", nil)
		infoReq.Header.Set("Accept", "application/x-protobuf")
		resp, err := client.Do(infoReq)
		if err == nil && resp.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var info api.ControlPlaneInfoResponse
			if proto.Unmarshal(body, &info) == nil && len(info.GetRouters()) == 1 {
				leasedIngressURL = info.GetRouters()[0].GetIngressUrl()
				if leasedIngressURL != "" {
					break
				}
			}
		} else if resp != nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("router lease on /info never advertised ingress_url (got %q)", leasedIngressURL)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if leasedIngressURL != wantIngressURL {
		t.Fatalf("/info router ingress_url = %q, want %q", leasedIngressURL, wantIngressURL)
	}

	// RFC 9728 metadata on /ingress/.well-known/oauth-protected-resource must
	// advertise the public single-port URL, not the internal loopback CP port.
	metaResp, err := client.Get(srv.IngressURL() + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatalf("GET oauth-protected-resource: %v", err)
	}
	defer func() { _ = metaResp.Body.Close() }()
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("oauth-protected-resource status = %d, want 200", metaResp.StatusCode)
	}
	var meta api.OAuthProtectedResourceMetadata
	if err := json.NewDecoder(metaResp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if meta.Resource != wantIngressURL {
		t.Fatalf("meta.Resource = %q, want %q", meta.Resource, wantIngressURL)
	}
	if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != srv.PublicURL() {
		t.Fatalf("meta.AuthorizationServers = %v, want [%s]", meta.AuthorizationServers, srv.PublicURL())
	}

	// Seeded dev policy includes allowed_ingress on mesh:role:node.
	polReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.PublicURL()+"/admin/policy", nil)
	polReq.Header.Set("Authorization", "Bearer "+srv.AdminToken())
	polResp, err := client.Do(polReq)
	if err != nil {
		t.Fatalf("GET /admin/policy: %v", err)
	}
	polBody, _ := io.ReadAll(polResp.Body)
	_ = polResp.Body.Close()
	if polResp.StatusCode != http.StatusOK {
		t.Fatalf("/admin/policy status = %d: %s", polResp.StatusCode, string(polBody))
	}
	var pol api.PolicyConfig
	if err := protojson.Unmarshal(polBody, &pol); err != nil {
		t.Fatalf("unmarshal PolicyConfig: %v", err)
	}
	var nodeRole *api.PolicyRole
	for _, role := range pol.GetRoles() {
		if role.GetName() == api.RoleNode {
			nodeRole = role
			break
		}
	}
	if nodeRole == nil || len(nodeRole.GetAllowedIngress()) == 0 {
		t.Fatalf("seeded PolicyConfig for %s lacks allowed_ingress: %+v", api.RoleNode, pol.GetRoles())
	}
	if !roleGrantsIngressMode(nodeRole, api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE) {
		t.Errorf("seeded %s role denied INGRESS_AUTH_MODE_EDGE, want allowed", api.RoleNode)
	}
	if roleGrantsIngressMode(nodeRole, api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH) {
		t.Errorf("seeded %s role allowed INGRESS_AUTH_MODE_PASSTHROUGH, want denied without explicit --policy-file", api.RoleNode)
	}
}

func makeStandaloneTestPKI(t *testing.T, serial int64, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "standalone-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM, keyPEM := signStandaloneTestLeaf(t, caCert, caKey, serial, notAfter)
	return caCert, caKey, caPEM, leafPEM, keyPEM
}

func signStandaloneTestLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "standalone-test-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestStandaloneTLSValidation(t *testing.T) {
	if _, err := New(Options{DataDir: t.TempDir(), TLSCertPath: "/tmp/only.pem"}); err == nil {
		t.Fatal("New with TLSCertPath only: got nil, want error")
	}
	if _, err := New(Options{DataDir: t.TempDir(), TLSKeyPath: "/tmp/only.key"}); err == nil {
		t.Fatal("New with TLSKeyPath only: got nil, want error")
	}
	if _, err := New(Options{
		DataDir:     t.TempDir(),
		TLSCertPath: "/tmp/cert.pem",
		TLSKeyPath:  "/tmp/key.pem",
		ExternalURL: "http://mesh.example:8080",
	}); err == nil {
		t.Fatal("New with TLS and http:// ExternalURL: got nil, want error")
	}
}

func TestStandaloneNativeTLSAndReload(t *testing.T) {
	dir := t.TempDir()
	exp1 := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	exp2 := time.Now().Add(6 * time.Hour).Truncate(time.Second)

	caCert, caKey, caPEM, leaf1, key1 := makeStandaloneTestPKI(t, 31, exp1)
	leaf2, key2 := signStandaloneTestLeaf(t, caCert, caKey, 42, exp2)

	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "server.pem")
	keyPath := filepath.Join(dir, "server.key")
	for p, b := range map[string][]byte{caPath: caPEM, certPath: leaf1, keyPath: key1} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	srv, err := New(Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     filepath.Join(dir, "data"),
		TLSCertPath: certPath,
		TLSKeyPath:  keyPath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if !strings.HasPrefix(srv.PublicURL(), "https://127.0.0.1:") {
		t.Fatalf("PublicURL() = %q, want https://127.0.0.1:<port>", srv.PublicURL())
	}
	wantIngressURL := srv.PublicURL() + "/ingress"
	if srv.IngressURL() != wantIngressURL {
		t.Fatalf("IngressURL() = %q, want %q", srv.IngressURL(), wantIngressURL)
	}

	clientTLS, err := tlsconfig.ClientTLSConfig(caPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	get := func(path string) (*http.Response, int64) {
		t.Helper()
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = clientTLS.Clone()
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(srv.PublicURL() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatalf("GET %s: missing TLS peer certs", path)
		}
		return resp, resp.TLS.PeerCertificates[0].SerialNumber.Int64()
	}

	// Verify /info over HTTPS/HTTP2 advertises /tls/ws router address and https:// ingress_url.
	var info api.ControlPlaneInfoResponse
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, serial := get("/info")
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/info status = %d: %s", resp.StatusCode, string(body))
		}
		if serial != 31 {
			t.Fatalf("initial cert serial = %d, want 31", serial)
		}
		if resp.Proto != "HTTP/2.0" {
			t.Fatalf("proto = %q, want HTTP/2.0", resp.Proto)
		}
		info.Reset()
		if err := proto.Unmarshal(body, &info); err != nil {
			t.Fatalf("unmarshal /info: %v", err)
		}
		if len(info.GetRouters()) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("router lease never appeared on /info: router_addresses=%v", info.GetRouterAddresses())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if fipsmode.Active() {
		var foundTCP bool
		for _, a := range info.GetRouterAddresses() {
			if strings.Contains(a, "/ws") || strings.Contains(a, "/wss") {
				t.Fatalf("FIPS mode router_addresses = %v unexpectedly contains WebSocket addr %q", info.GetRouterAddresses(), a)
			}
			if strings.Contains(a, "/tcp/") {
				foundTCP = true
			}
		}
		if !foundTCP {
			t.Fatalf("FIPS mode router_addresses = %v, want at least one /tcp/ address", info.GetRouterAddresses())
		}
	} else {
		var foundTLSWS bool
		for _, a := range info.GetRouterAddresses() {
			if strings.Contains(a, "/tls/ws") {
				foundTLSWS = true
			}
		}
		if !foundTLSWS {
			t.Fatalf("router_addresses = %v, want at least one /tls/ws address", info.GetRouterAddresses())
		}
	}
	if got := info.GetRouters()[0].GetIngressUrl(); got != wantIngressURL {
		t.Fatalf("/info router ingress_url = %q, want %q", got, wantIngressURL)
	}

	// Verify /.well-known/openid-configuration derives https:// issuer from r.TLS.
	discResp, _ := get("/.well-known/openid-configuration")
	var disc map[string]any
	if err := json.NewDecoder(discResp.Body).Decode(&disc); err != nil {
		_ = discResp.Body.Close()
		t.Fatalf("decode openid-configuration: %v", err)
	}
	_ = discResp.Body.Close()
	if disc["issuer"] != srv.PublicURL() {
		t.Fatalf("issuer = %v, want %q", disc["issuer"], srv.PublicURL())
	}

	// Verify RFC 9728 metadata advertises https:// URLs.
	metaResp, _ := get("/ingress/.well-known/oauth-protected-resource")
	var meta api.OAuthProtectedResourceMetadata
	if err := json.NewDecoder(metaResp.Body).Decode(&meta); err != nil {
		_ = metaResp.Body.Close()
		t.Fatalf("decode metadata: %v", err)
	}
	_ = metaResp.Body.Close()
	if meta.Resource != wantIngressURL {
		t.Fatalf("meta.Resource = %q, want %q", meta.Resource, wantIngressURL)
	}
	if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != srv.PublicURL() {
		t.Fatalf("meta.AuthorizationServers = %v, want [%s]", meta.AuthorizationServers, srv.PublicURL())
	}

	// Reject TLS 1.1 client.
	tls11 := clientTLS.Clone()
	tls11.MinVersion = tls.VersionTLS11
	tls11.MaxVersion = tls.VersionTLS11
	if conn, err := tls.Dial("tcp", srv.Addr(), tls11); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 client connected, want rejection")
	}

	// Mismatched reload keeps cert 31 and increments reload error counter.
	var beforeErr dto.Metric
	_ = standaloneTLSCertReloadErrors.Write(&beforeErr)
	if err := os.WriteFile(certPath, leaf2, 0o600); err != nil {
		t.Fatalf("write leaf2: %v", err)
	}
	if err := srv.ReloadTLSCertificate(); err == nil {
		t.Fatal("ReloadTLSCertificate with mismatched key: got nil, want error")
	}
	var afterErr dto.Metric
	_ = standaloneTLSCertReloadErrors.Write(&afterErr)
	if afterErr.GetCounter().GetValue() != beforeErr.GetCounter().GetValue()+1 {
		t.Fatalf("reload error counter = %v, want %v", afterErr.GetCounter().GetValue(), beforeErr.GetCounter().GetValue()+1)
	}
	resp, serial := get("/healthz")
	_ = resp.Body.Close()
	if serial != 31 {
		t.Fatalf("serial after failed reload = %d, want 31", serial)
	}

	// Complete rotation and verify new serial 42 is served without restarting.
	if err := os.WriteFile(keyPath, key2, 0o600); err != nil {
		t.Fatalf("write key2: %v", err)
	}
	if err := srv.ReloadTLSCertificate(); err != nil {
		t.Fatalf("ReloadTLSCertificate: %v", err)
	}
	resp, serial = get("/healthz")
	_ = resp.Body.Close()
	if serial != 42 {
		t.Fatalf("serial after reload = %d, want 42", serial)
	}
	var expGauge dto.Metric
	_ = standaloneTLSCertExpiryTimestampSeconds.Write(&expGauge)
	if expGauge.GetGauge().GetValue() != float64(exp2.Unix()) {
		t.Fatalf("expiry gauge = %v, want %v", expGauge.GetGauge().GetValue(), float64(exp2.Unix()))
	}
}

// TestPublicURLSubstitutesLoopbackForWildcardBind verifies R3-S05-04:
// default 0.0.0.0:0 bind yields a PublicURL/IngressURL on 127.0.0.1 that
// passes api.ValidateControlPlaneTransport (what agentmesh-node join checks).
func TestPublicURLSubstitutesLoopbackForWildcardBind(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	pub := srv.PublicURL()
	if !strings.HasPrefix(pub, "http://127.0.0.1:") {
		t.Fatalf("PublicURL() = %q, want http://127.0.0.1:<port>", pub)
	}
	if err := api.ValidateControlPlaneTransport(pub, false); err != nil {
		t.Fatalf("ValidateControlPlaneTransport(%q) failed: %v", pub, err)
	}
	if got := srv.IngressURL(); got != pub+"/ingress" {
		t.Fatalf("IngressURL() = %q, want %q", got, pub+"/ingress")
	}
}

// TestZeroRoleAndGatewayOnlyPolicySurviveRestart verifies R3-S05-01:
// saving a zero-role deny-all policy or a gateway_policy-only policy must not
// re-seed the open dev policy (or wipe gateway_policy) after restart.
func TestZeroRoleAndGatewayOnlyPolicySurviveRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *api.PolicyConfig
	}{
		{
			name: "empty deny-all policy",
			cfg:  &api.PolicyConfig{},
		},
		{
			name: "zero-role gateway_policy only",
			cfg: &api.PolicyConfig{
				GatewayPolicy: &api.GatewayPolicy{ForbidMeshDetach: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx := context.Background()

			// Boot 1: initial seed, then operator posts zero-role policy.
			srv1, err := New(Options{BindAddress: "127.0.0.1:0", DataDir: dir})
			if err != nil {
				t.Fatalf("New 1: %v", err)
			}
			if err := srv1.Start(ctx); err != nil {
				t.Fatalf("Start 1: %v", err)
			}
			if err := srv1.store.SavePolicyConfig(ctx, tc.cfg); err != nil {
				_ = srv1.Close()
				t.Fatalf("SavePolicyConfig: %v", err)
			}
			if err := srv1.Close(); err != nil {
				t.Fatalf("Close 1: %v", err)
			}

			// Boot 2: restart with a fresh ephemeral DataDir against the SAME SQLite DB
			// must still preserve the stored zero-role/gateway_policy document via the
			// database policy_seeded marker (Defect #9).
			ephemeralDir := t.TempDir()
			dbPath := filepath.Join(dir, "agentmesh.db")
			srv2, err := New(Options{
				BindAddress: "127.0.0.1:0",
				DataDir:     ephemeralDir,
				DBDriver:    "sqlite",
				DBDSN:       dbPath,
			})
			if err != nil {
				t.Fatalf("New 2: %v", err)
			}
			if err := srv2.Start(ctx); err != nil {
				t.Fatalf("Start 2: %v", err)
			}
			defer func() { _ = srv2.Close() }()

			roles, _, err := srv2.store.GetMeshPolicy(ctx)
			if err != nil {
				t.Fatalf("GetMeshPolicy: %v", err)
			}
			if len(roles) != 0 {
				t.Fatalf("after restart got %d roles (open dev policy re-seeded!), want 0", len(roles))
			}
			gp, err := srv2.store.GetGatewayPolicy(ctx)
			if err != nil {
				t.Fatalf("GetGatewayPolicy: %v", err)
			}
			if tc.cfg.GatewayPolicy == nil {
				if gp != nil {
					t.Fatalf("GatewayPolicy = %v, want nil", gp)
				}
			} else if !proto.Equal(gp, tc.cfg.GatewayPolicy) {
				t.Fatalf("GatewayPolicy after restart = %v, want %v", gp, tc.cfg.GatewayPolicy)
			}
		})
	}
}
