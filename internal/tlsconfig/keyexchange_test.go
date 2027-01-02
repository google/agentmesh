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
	"crypto/rand"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// TestDefaultKeyExchangeIsPostQuantum guards a property that no code here asks
// for: the hybrid X25519MLKEM768 key exchange comes from the crypto/tls
// defaults. A CurvePreferences setting, a tlsmlkem=0 godebug line in go.mod or
// a dependency update can turn it off, and every connection would still succeed.
func TestDefaultKeyExchangeIsPostQuantum(t *testing.T) {
	cases := []struct {
		name    string
		configs func(t *testing.T) (server, client *tls.Config)
	}{
		{"HTTPS", httpsConfigs},
		// The libp2p TCP, WebSocket and QUIC transports all take their TLS
		// config from libp2ptls.Identity.
		{"libp2p TLS", libp2pConfigs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := tc.configs(t)
			if got, want := negotiatedGroup(t, server, client), tls.X25519MLKEM768; got != want {
				t.Errorf("negotiated key exchange = %v, want %v", got, want)
			}
		})
	}
}

func httpsConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	ca := newTestCA(t, "test-ca")
	certPEM, keyPEM := ca.issueLeaf(t, 2, "server", []net.IP{net.IPv4(127, 0, 0, 1)}, nil,
		time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	writeFile(t, caPath, ca.certPEM)
	writeFile(t, certPath, certPEM)
	writeFile(t, keyPath, keyPEM)

	reloader, err := NewCertReloader(certPath, keyPath, ReloaderOptions{})
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	client, err = ClientTLSConfig(caPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	return reloader.ServerTLSConfig(), client
}

func libp2pConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	serverIdentity, serverID := newLibp2pIdentity(t)
	clientIdentity, clientID := newLibp2pIdentity(t)
	server, _ = serverIdentity.ConfigForPeer(clientID)
	client, _ = clientIdentity.ConfigForPeer(serverID)
	return server, client
}

func newLibp2pIdentity(t *testing.T) (*libp2ptls.Identity, peer.ID) {
	t.Helper()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate peer key: %v", err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatalf("derive peer ID: %v", err)
	}
	identity, err := libp2ptls.NewIdentity(key)
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	return identity, id
}

// negotiatedGroup completes one handshake over loopback and returns the key
// exchange group both sides settled on.
func negotiatedGroup(t *testing.T, server, client *tls.Config) tls.CurveID {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = conn.Close() }()
		serverErr <- conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), client)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return conn.ConnectionState().CurveID
}
