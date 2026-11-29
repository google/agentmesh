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

package controlplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/storage"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func metricValue(t *testing.T, m prometheus.Metric) float64 {
	t.Helper()
	var pb dto.Metric
	if err := m.Write(&pb); err != nil {
		t.Fatalf("metric Write: %v", err)
	}
	if pb.Gauge != nil {
		return pb.Gauge.GetValue()
	}
	if pb.Counter != nil {
		return pb.Counter.GetValue()
	}
	t.Fatalf("unsupported metric type in %+v", &pb)
	return 0
}

func generateTestPKI(t *testing.T, serial int64, notAfter time.Time) (caCert *x509.Certificate, caKey *ecdsa.PrivateKey, caPEM, leafPEM, keyPEM []byte) {
	t.Helper()
	var err error
	caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cp-test-ca"},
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
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM, keyPEM = signTestLeaf(t, caCert, caKey, serial, notAfter)
	return caCert, caKey, caPEM, leafPEM, keyPEM
}

func signTestLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, notAfter time.Time) (leafPEM, keyPEM []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "cp-test-server"},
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

func TestOptionsTLSValidation(t *testing.T) {
	store, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if _, err := NewServer(Options{ListenAddr: "127.0.0.1:0", TLSCertPath: "/tmp/only-cert.pem"}, store); err == nil {
		t.Fatal("NewServer with TLSCertPath only: got nil, want error")
	}
	if _, err := NewServer(Options{ListenAddr: "127.0.0.1:0", TLSKeyPath: "/tmp/only-key.pem"}, store); err == nil {
		t.Fatal("NewServer with TLSKeyPath only: got nil, want error")
	}
	if _, err := NewServer(Options{ListenAddr: "127.0.0.1:0", TLSCertPath: "/nonexistent/cert.pem", TLSKeyPath: "/nonexistent/key.pem"}, store); err == nil {
		t.Fatal("NewServer with missing cert/key: got nil, want error")
	}
}

func TestServerNativeTLSAndReload(t *testing.T) {
	dir := t.TempDir()
	exp1 := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	exp2 := time.Now().Add(6 * time.Hour).Truncate(time.Second)

	caCert, caKey, caPEM, leaf1, key1 := generateTestPKI(t, 11, exp1)
	leaf2, key2 := signTestLeaf(t, caCert, caKey, 22, exp2)

	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "server.pem")
	keyPath := filepath.Join(dir, "server.key")
	for p, b := range map[string][]byte{caPath: caPEM, certPath: leaf1, keyPath: key1} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	store, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Options{
		ListenAddr:  "127.0.0.1:0",
		TLSCertPath: certPath,
		TLSKeyPath:  keyPath,
	}, store)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// oidcIssuerURL fallback without request should report https://.
	if got := srv.oidcIssuerURL(nil); !strings.HasPrefix(got, "https://") {
		t.Fatalf("oidcIssuerURL(nil) = %q, want https:// prefix", got)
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
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + srv.Addr() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatalf("GET %s: missing TLS state", path)
		}
		return resp, resp.TLS.PeerCertificates[0].SerialNumber.Int64()
	}

	// Verify /healthz and HTTP/2.
	resp, serial := get("/healthz")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}
	if serial != 11 {
		t.Fatalf("initial cert serial = %d, want 11", serial)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", resp.Proto)
	}

	// Verify /.well-known/openid-configuration derives https:// issuer automatically.
	discResp, _ := get("/.well-known/openid-configuration")
	var disc map[string]any
	if err := json.NewDecoder(discResp.Body).Decode(&disc); err != nil {
		_ = discResp.Body.Close()
		t.Fatalf("decode openid-configuration: %v", err)
	}
	_ = discResp.Body.Close()
	wantIssuer := "https://" + srv.Addr()
	if disc["issuer"] != wantIssuer {
		t.Fatalf("issuer = %v, want %q", disc["issuer"], wantIssuer)
	}

	// Verify initial expiry gauge.
	if got := metricValue(t, tlsCertExpiryTimestampSeconds); got != float64(exp1.Unix()) {
		t.Fatalf("expiry gauge = %v, want %v", got, float64(exp1.Unix()))
	}

	// Verify TLS 1.1 is rejected.
	tls11 := clientTLS.Clone()
	tls11.MinVersion = tls.VersionTLS11
	tls11.MaxVersion = tls.VersionTLS11
	if conn, err := tls.Dial("tcp", srv.Addr(), tls11); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 client connected, want rejection")
	}

	// Partial/mismatched reload must fail, increment error counter, and keep serial 11.
	beforeErrs := metricValue(t, tlsCertReloadErrors)
	if err := os.WriteFile(certPath, leaf2, 0o600); err != nil {
		t.Fatalf("write leaf2: %v", err)
	}
	if err := srv.ReloadTLSCertificate(); err == nil {
		t.Fatal("ReloadTLSCertificate with mismatched key: got nil, want error")
	}
	if got := metricValue(t, tlsCertReloadErrors); got != beforeErrs+1 {
		t.Fatalf("reload errors counter = %v, want %v", got, beforeErrs+1)
	}
	resp, serial = get("/healthz")
	_ = resp.Body.Close()
	if serial != 11 {
		t.Fatalf("serial after failed reload = %d, want 11", serial)
	}

	// Complete rotation and reload: serial switches to 22 and expiry gauge updates.
	if err := os.WriteFile(keyPath, key2, 0o600); err != nil {
		t.Fatalf("write key2: %v", err)
	}
	if err := srv.ReloadTLSCertificate(); err != nil {
		t.Fatalf("ReloadTLSCertificate: %v", err)
	}
	resp, serial = get("/healthz")
	_ = resp.Body.Close()
	if serial != 22 {
		t.Fatalf("serial after reload = %d, want 22", serial)
	}
	if got := metricValue(t, tlsCertExpiryTimestampSeconds); got != float64(exp2.Unix()) {
		t.Fatalf("expiry gauge after reload = %v, want %v", got, float64(exp2.Unix()))
	}
}
