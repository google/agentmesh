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

package node

import (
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
	"testing"
	"time"

	"github.com/google/agentmesh/internal/tlsconfig"
)

func TestSidecarTLSFailFastAndHardening(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(601),
		Subject:               pkix.Name{CommonName: "sidecar-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, "sidecar.pem")
	keyPath := filepath.Join(dir, "sidecar.key")
	badCAPath := filepath.Join(dir, "bad-ca.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.WriteFile(badCAPath, []byte("not-a-pem\n"), 0o600); err != nil {
		t.Fatalf("write bad-ca: %v", err)
	}

	n := &AgentMeshNode{BiscuitTimeout: 500 * time.Millisecond}

	// Missing cert fails fast.
	if _, err := StartSidecarServer(n, "127.0.0.1:0", "", "tok", filepath.Join(dir, "missing.pem"), keyPath, ""); err == nil {
		t.Fatal("StartSidecarServer with missing cert: got nil, want error")
	}
	if _, err := StartUnauthSidecarServer("https://cp.example", "127.0.0.1:0", "", filepath.Join(dir, "missing.pem"), keyPath); err == nil {
		t.Fatal("StartUnauthSidecarServer with missing cert: got nil, want error")
	}
	// --tls-ca without --tls-cert/--tls-key fails fast.
	if _, err := StartSidecarServer(n, "127.0.0.1:0", "", "tok", "", "", certPath); err == nil {
		t.Fatal("StartSidecarServer with caFile but no cert/key: got nil, want error")
	}
	// Corrupt --tls-ca PEM fails fast (previously ignored AppendCertsFromPEM return).
	if _, err := StartSidecarServer(n, "127.0.0.1:0", "", "", certPath, keyPath, badCAPath); err == nil {
		t.Fatal("StartSidecarServer with invalid mTLS CA PEM: got nil, want error")
	}

	// Valid TLS sidecar serves HTTPS and enforces TLS 1.2 minimum.
	srv, err := StartSidecarServer(n, "127.0.0.1:0", "", "tok", certPath, keyPath, "")
	if err != nil {
		t.Fatalf("StartSidecarServer(TLS): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	clientTLS, err := tlsconfig.ClientTLSConfig(certPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = clientTLS
	defer tr.CloseIdleConnections()

	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + n.BoundHTTPAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	tls11 := clientTLS.Clone()
	tls11.MinVersion = tls.VersionTLS11
	tls11.MaxVersion = tls.VersionTLS11
	if conn, err := tls.Dial("tcp", n.BoundHTTPAddr, tls11); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 client connected to sidecar, want rejection")
	}

	// Unauth sidecar also serves TLS via CertReloader.
	unauthSrv, err := StartUnauthSidecarServer("https://cp.example", "127.0.0.1:0", "", certPath, keyPath)
	if err != nil {
		t.Fatalf("StartUnauthSidecarServer(TLS): %v", err)
	}
	t.Cleanup(func() { _ = unauthSrv.Close() })
}
