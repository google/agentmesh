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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/fipsmode"
)

func TestTLSConfigFIPSEnforcement(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fips-tlsconfig-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("WriteFile(cert): %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("WriteFile(key): %v", err)
	}

	wantMin := uint16(tls.VersionTLS12)
	if fipsmode.Active() {
		wantMin = tls.VersionTLS13
	}

	t.Run("ClientTLSConfig", func(t *testing.T) {
		cfg, err := ClientTLSConfig(certPath)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		if cfg.MinVersion != wantMin {
			t.Fatalf("ClientTLSConfig().MinVersion = %#04x, want %#04x (fipsActive=%v)", cfg.MinVersion, wantMin, fipsmode.Active())
		}
	})

	t.Run("ServerTLSConfig", func(t *testing.T) {
		reloader, err := NewCertReloader(certPath, keyPath, ReloaderOptions{})
		if err != nil {
			t.Fatalf("NewCertReloader: %v", err)
		}
		cfg := reloader.ServerTLSConfig()
		if cfg.MinVersion != wantMin {
			t.Fatalf("ServerTLSConfig().MinVersion = %#04x, want %#04x (fipsActive=%v)", cfg.MinVersion, wantMin, fipsmode.Active())
		}
	})
}
