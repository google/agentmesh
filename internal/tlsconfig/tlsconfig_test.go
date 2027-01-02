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

package tlsconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/fipsmode"
)

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &testCA{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (ca *testCA) issueLeaf(t *testing.T, serial int64, cn string, ips []net.IP, dnsNames []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestValidatePair(t *testing.T) {
	cases := []struct {
		name    string
		cert    string
		key     string
		wantErr bool
	}{
		{"both empty", "", "", false},
		{"both set", "cert.pem", "key.pem", false},
		{"cert only", "cert.pem", "", true},
		{"key only", "", "key.pem", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePair(tc.cert, tc.key)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidatePair(%q, %q) = %v, wantErr=%v", tc.cert, tc.key, err, tc.wantErr)
			}
		})
	}
}

func TestValidateCACertURL(t *testing.T) {
	cases := []struct {
		name    string
		ca      string
		rawURL  string
		wantErr bool
	}{
		{"empty ca http", "", "http://10.0.0.1:8080", false},
		{"empty url", "ca.pem", "", false},
		{"https url", "ca.pem", "https://10.0.0.1:8443", false},
		{"http loopback", "ca.pem", "http://127.0.0.1:8080", true},
		{"http remote", "ca.pem", "http://10.0.0.1:8080", true},
		{"uppercase HTTP", "ca.pem", "HTTP://10.0.0.1:8080", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCACertURL(tc.ca, tc.rawURL)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateCACertURL(%q, %q) = %v, wantErr=%v", tc.ca, tc.rawURL, err, tc.wantErr)
			}
		})
	}
}

func TestLoadCACertPoolAndClientTLSConfig(t *testing.T) {
	dir := t.TempDir()
	ca1 := newTestCA(t, "test-ca-1")
	ca2 := newTestCA(t, "test-ca-2")

	singlePath := filepath.Join(dir, "ca1.pem")
	writeFile(t, singlePath, ca1.certPEM)

	bundlePath := filepath.Join(dir, "bundle.pem")
	writeFile(t, bundlePath, append(append([]byte(nil), ca1.certPEM...), ca2.certPEM...))

	emptyPath := filepath.Join(dir, "empty.pem")
	writeFile(t, emptyPath, []byte("not a pem\n"))

	if cfg, err := ClientTLSConfig(""); err != nil || cfg != nil {
		t.Fatalf("ClientTLSConfig(\"\") = (%v, %v), want (nil, nil)", cfg, err)
	}
	if _, err := LoadCACertPool(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("LoadCACertPool(missing): got nil error, want error")
	}
	if _, err := LoadCACertPool(emptyPath); err == nil {
		t.Fatal("LoadCACertPool(invalid PEM): got nil error, want error")
	}

	cfg, err := ClientTLSConfig(singlePath)
	if err != nil {
		t.Fatalf("ClientTLSConfig(single): %v", err)
	}
	wantMin := uint16(tls.VersionTLS12)
	if fipsmode.Active() {
		wantMin = tls.VersionTLS13
	}
	if cfg.MinVersion != wantMin {
		t.Fatalf("MinVersion = %#x, want %#x (fipsActive=%v)", cfg.MinVersion, wantMin, fipsmode.Active())
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs is nil")
	}

	// Verify multi-CA bundle verifies leaves signed by both CAs.
	bundlePool, err := LoadCACertPool(bundlePath)
	if err != nil {
		t.Fatalf("LoadCACertPool(bundle): %v", err)
	}
	for i, ca := range []*testCA{ca1, ca2} {
		leafPEM, _ := ca.issueLeaf(t, int64(10+i), "leaf", []net.IP{net.ParseIP("127.0.0.1")}, nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		blk, _ := pem.Decode(leafPEM)
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatalf("parse leaf: %v", err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: bundlePool, DNSName: "127.0.0.1"}); err != nil {
			t.Fatalf("bundle failed to verify CA %d leaf: %v", i+1, err)
		}
	}

	// Comments before and between PEM blocks must continue to load cleanly.
	commentedPath := filepath.Join(dir, "commented.pem")
	commented := append([]byte("# CA 1\n"), ca1.certPEM...)
	commented = append(commented, []byte("\n# CA 2\n")...)
	commented = append(commented, ca2.certPEM...)
	commented = append(commented, []byte("\n  \t\n")...)
	writeFile(t, commentedPath, commented)
	if _, err := LoadCACertPool(commentedPath); err != nil {
		t.Fatalf("LoadCACertPool(commented bundle): %v", err)
	}

	// Damaged, truncated, non-CERTIFICATE, sandwiched, or trailing garbage PEM blocks must fail closed.
	blk2, _ := pem.Decode(ca2.certPEM)
	truncatedDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk2.Bytes[:len(blk2.Bytes)/2]})
	nonCertBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	corruptEnd := []byte(strings.Replace(string(ca2.certPEM), "END CERTIFICATE", "END CORRUPT", 1))
	unclosed := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n")

	badBundles := []struct {
		name string
		data []byte
	}{
		{"valid CA + truncated DER CA", append(append([]byte(nil), ca1.certPEM...), truncatedDER...)},
		{"valid CA + non-CERTIFICATE block", append(append([]byte(nil), ca1.certPEM...), nonCertBlock...)},
		{"valid CA + corrupted END line", append(append([]byte(nil), ca1.certPEM...), corruptEnd...)},
		{"valid CA + trailing garbage", append(append([]byte(nil), ca1.certPEM...), []byte("trailing garbage\n")...)},
		{"damaged block sandwiched between two valid CAs", append(append(append([]byte(nil), ca1.certPEM...), unclosed...), ca2.certPEM...)},
	}
	for _, tc := range badBundles {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".pem")
			writeFile(t, p, tc.data)
			if _, err := LoadCACertPool(p); err == nil {
				t.Fatalf("LoadCACertPool(%s) = nil, want fail-closed error", tc.name)
			}
		})
	}
}

func TestCertReloaderFailFastAndWarnings(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")

	cert1, key1 := ca.issueLeaf(t, 1, "leaf1", []net.IP{net.ParseIP("127.0.0.1")}, nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	_, key2 := ca.issueLeaf(t, 2, "leaf2", []net.IP{net.ParseIP("127.0.0.1")}, nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	certPath := filepath.Join(dir, "server.pem")
	keyPath := filepath.Join(dir, "server.key")
	writeFile(t, certPath, cert1)
	writeFile(t, keyPath, key2) // mismatched key

	if _, err := NewCertReloader(certPath, "", ReloaderOptions{}); err == nil {
		t.Fatal("half-configured pair: got nil, want error")
	}
	if _, err := NewCertReloader("", "", ReloaderOptions{}); err == nil {
		t.Fatal("empty pair: got nil, want error")
	}
	if _, err := NewCertReloader(filepath.Join(dir, "missing.pem"), keyPath, ReloaderOptions{}); err == nil {
		t.Fatal("missing cert: got nil, want error")
	}
	if _, err := NewCertReloader(certPath, keyPath, ReloaderOptions{}); err == nil {
		t.Fatal("mismatched keypair: got nil, want error")
	}

	// Missing SANs and expired certificate should trigger OnWarn without failing load.
	noSANExpired, noSANKey := ca.issueLeaf(t, 3, "cn-only", nil, nil, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	writeFile(t, certPath, noSANExpired)
	writeFile(t, keyPath, noSANKey)
	var warnings []string
	r, err := NewCertReloader(certPath, keyPath, ReloaderOptions{
		OnWarn: func(msg string) { warnings = append(warnings, msg) },
	})
	if err != nil {
		t.Fatalf("NewCertReloader(expired CN-only): %v", err)
	}
	if r.Leaf() == nil || r.Leaf().SerialNumber.Int64() != 3 {
		t.Fatalf("Leaf serial = %v, want 3", r.Leaf())
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "Subject Alternative Names") || !strings.Contains(joined, "expired") {
		t.Fatalf("warnings = %q, want SAN and expired warnings", joined)
	}

	// Valid keypair should emit zero warnings.
	writeFile(t, certPath, cert1)
	writeFile(t, keyPath, key1)
	warnings = nil
	if _, err := NewCertReloader(certPath, keyPath, ReloaderOptions{
		OnWarn: func(msg string) { warnings = append(warnings, msg) },
	}); err != nil {
		t.Fatalf("NewCertReloader(valid): %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("valid cert emitted unexpected warnings: %v", warnings)
	}
}

func TestCertReloaderServeReloadAndKeepLastGood(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")
	otherCA := newTestCA(t, "other-ca")

	caPath := filepath.Join(dir, "ca.pem")
	writeFile(t, caPath, ca.certPEM)
	otherCAPath := filepath.Join(dir, "other-ca.pem")
	writeFile(t, otherCAPath, otherCA.certPEM)

	cert1, key1 := ca.issueLeaf(t, 101, "leaf-1", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cert2, key2 := ca.issueLeaf(t, 202, "leaf-2", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"}, time.Now().Add(-time.Hour), time.Now().Add(2*time.Hour))

	certPath := filepath.Join(dir, "server.pem")
	keyPath := filepath.Join(dir, "server.key")
	writeFile(t, certPath, cert1)
	writeFile(t, keyPath, key1)

	var reloads atomic.Int32
	var reloadErrs atomic.Int32
	reloader, err := NewCertReloader(certPath, keyPath, ReloaderOptions{
		Interval: 20 * time.Millisecond,
		OnReload: func(*x509.Certificate) { reloads.Add(1) },
		OnError:  func(error) { reloadErrs.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
		TLSConfig:         reloader.ServerTLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	fetchSerial := func(t *testing.T, clientTLS *tls.Config) (int64, string) {
		t.Helper()
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = clientTLS.Clone()
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + ln.Addr().String())
		if err != nil {
			t.Fatalf("GET https: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("response missing TLS peer certificate")
		}
		return resp.TLS.PeerCertificates[0].SerialNumber.Int64(), resp.Proto
	}

	clientTLS, err := ClientTLSConfig(caPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	serial, proto := fetchSerial(t, clientTLS)
	if serial != 101 {
		t.Fatalf("initial cert serial = %d, want 101", serial)
	}
	if proto != "HTTP/2.0" {
		t.Fatalf("negotiated protocol = %q, want HTTP/2.0", proto)
	}

	// Wrong CA must fail TLS verification (proves custom-only pinning).
	otherTLS, err := ClientTLSConfig(otherCAPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig(other): %v", err)
	}
	badTr := &http.Transport{TLSClientConfig: otherTLS}
	defer badTr.CloseIdleConnections()
	if _, err := (&http.Client{Transport: badTr, Timeout: 5 * time.Second}).Get("https://" + ln.Addr().String()); err == nil {
		t.Fatal("client with wrong CA succeeded, want TLS verification error")
	}

	// TLS 1.1 client must be rejected by MinVersion: TLS 1.2.
	tls11 := clientTLS.Clone()
	tls11.MinVersion = tls.VersionTLS11
	tls11.MaxVersion = tls.VersionTLS11
	if conn, err := tls.Dial("tcp", ln.Addr().String(), tls11); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 client succeeded, want handshake error")
	}

	// Unchanged files: Reload is a no-op and does not fire OnReload.
	if err := reloader.Reload(); err != nil {
		t.Fatalf("Reload(unchanged): %v", err)
	}
	if got := reloads.Load(); got != 0 {
		t.Fatalf("reloads after unchanged Reload = %d, want 0", got)
	}

	// Partial/mismatched update: Reload returns error, calls OnError, and keeps cert 101.
	writeFile(t, certPath, cert2) // keyPath still holds key1
	if err := reloader.Reload(); err == nil {
		t.Fatal("Reload(mismatched): got nil, want error")
	}
	if got := reloadErrs.Load(); got != 1 {
		t.Fatalf("reloadErrs = %d, want 1", got)
	}
	if serial, _ = fetchSerial(t, clientTLS); serial != 101 {
		t.Fatalf("serial after failed reload = %d, want 101 (previous valid cert kept)", serial)
	}

	// Complete the rotation and verify Start(ctx) picks it up automatically.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reloader.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	writeFile(t, keyPath, key2)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if reloader.Leaf().SerialNumber.Int64() == 202 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := reloader.Leaf().SerialNumber.Int64(); got != 202 {
		t.Fatalf("reloaded leaf serial = %d, want 202", got)
	}
	if serial, _ = fetchSerial(t, clientTLS); serial != 202 {
		t.Fatalf("served cert serial after rotation = %d, want 202", serial)
	}
	if got := reloads.Load(); got != 1 {
		t.Fatalf("reloads = %d, want 1", got)
	}
}
