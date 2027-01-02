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

package fipsmode

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func generateTestServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, pool
}

func TestTLSConfigLiveHandshake(t *testing.T) {
	cert, pool := generateTestServerCert(t)
	srvCfg, err := TLSConfigForMode(&tls.Config{Certificates: []tls.Certificate{cert}}, true)
	if err != nil {
		t.Fatalf("TLSConfigForMode(server): %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	t.Run("fips client negotiates TLS 1.3 AES-GCM", func(t *testing.T) {
		clientCfg, err := TLSConfigForMode(&tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
		}, true)
		if err != nil {
			t.Fatalf("TLSConfigForMode(client): %v", err)
		}
		conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer func() { _ = conn.Close() }()

		state := conn.ConnectionState()
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("TLS Version = %#04x, want TLS 1.3 (%#04x)", state.Version, tls.VersionTLS13)
		}
		if state.CipherSuite == tls.TLS_CHACHA20_POLY1305_SHA256 {
			t.Fatalf("negotiated forbidden ChaCha20 cipher suite %s", tls.CipherSuiteName(state.CipherSuite))
		}
		if state.CipherSuite != tls.TLS_AES_128_GCM_SHA256 && state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
			t.Fatalf("negotiated non-AES-GCM cipher suite %s (%#04x)", tls.CipherSuiteName(state.CipherSuite), state.CipherSuite)
		}
	})

	t.Run("TLS 1.2 only client rejected", func(t *testing.T) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			MaxVersion: tls.VersionTLS12,
		})
		if err == nil {
			_ = conn.Close()
			t.Fatal("TLS 1.2-only client succeeded against FIPS TLS 1.3 server; want failure")
		}
	})
}
