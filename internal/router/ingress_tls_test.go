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

package router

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
	"testing"
	"time"

	"github.com/google/agentmesh/internal/tlsconfig"
)

func TestServeIngressUsesTLSConfigReloader(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(501),
		Subject:               pkix.Name{CommonName: "ingress-test"},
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
	certPath := filepath.Join(dir, "ingress.pem")
	keyPath := filepath.Join(dir, "ingress.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	// Missing cert/key must fail fast in serveIngress instead of dying asynchronously.
	badRouter, err := NewRouter(context.Background(), Options{
		ControlPlaneURL:    "http://127.0.0.1:8080",
		IngressAddr:        "127.0.0.1:0",
		IngressTLSCertPath: filepath.Join(dir, "missing.pem"),
		IngressTLSKeyPath:  keyPath,
	})
	if err != nil {
		t.Fatalf("NewRouter(bad ingress cert): %v", err)
	}
	t.Cleanup(func() { _ = badRouter.Close() })
	if err := badRouter.serveIngress("127.0.0.1:0"); err == nil {
		t.Fatal("serveIngress with missing cert: got nil, want error")
	}

	// Valid cert/key serves HTTPS with TLS 1.2+ floor.
	r, err := NewRouter(context.Background(), Options{
		ControlPlaneURL:    "http://127.0.0.1:8080",
		IngressAddr:        "127.0.0.1:0",
		IngressTLSCertPath: certPath,
		IngressTLSKeyPath:  keyPath,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.serveIngress("127.0.0.1:0"); err != nil {
		t.Fatalf("serveIngress: %v", err)
	}

	clientTLS, err := tlsconfig.ClientTLSConfig(certPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = clientTLS
	defer tr.CloseIdleConnections()

	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + r.IngressAddr().String() + "/ingress/healthz")
	if err != nil {
		t.Fatalf("GET /ingress/healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Reject TLS 1.1 client.
	tls11 := clientTLS.Clone()
	tls11.MinVersion = tls.VersionTLS11
	tls11.MaxVersion = tls.VersionTLS11
	if conn, err := tls.Dial("tcp", r.IngressAddr().String(), tls11); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 client connected to ingress, want rejection")
	}
}
