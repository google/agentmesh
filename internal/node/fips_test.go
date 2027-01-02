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
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
)

func TestNodeOptionsFIPSValidation(t *testing.T) {
	edPriv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	ecPriv, _, err := crypto.GenerateKeyPair(crypto.ECDSA, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(ECDSA): %v", err)
	}
	secpPriv, _, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	tests := []struct {
		name        string
		priv        crypto.PrivKey
		listenAddrs []string
		wantErr     bool
	}{
		{name: "Ed25519 + TCP/QUIC allowed", priv: edPriv, listenAddrs: []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"}},
		{name: "ECDSA P-256 allowed", priv: ecPriv, listenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}},
		{name: "Secp256k1 rejected", priv: secpPriv, listenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}, wantErr: true},
		{name: "WebTransport rejected", priv: edPriv, listenAddrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1/webtransport"}, wantErr: true},
		{name: "WebRTC rejected", priv: edPriv, listenAddrs: []string{"/ip4/127.0.0.1/udp/0/webrtc-direct"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := Options{
				PrivKey:      tc.priv,
				Store:        store,
				RequiredRole: api.RoleNode,
				ListenAddrs:  tc.listenAddrs,
				FIPS:         true,
			}
			err := o.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Options.Validate() = nil, want FIPS rejection")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Options.Validate() unexpected error: %v", err)
			}
		})
	}
}

func TestNodeConnGateFIPSKeyCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	n, err := NewAgentMeshNode(Options{
		PrivKey:                  priv,
		Store:                    store,
		ListenAddrs:              []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:            true,
		ControlPlaneSyncInterval: -1,
		FIPS:                     true,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode: %v", err)
	}
	if err := n.Start(ctx); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	t.Cleanup(func() { _ = n.Teardown() })

	nodeInfo := peer.AddrInfo{ID: n.Host.ID(), Addrs: n.Host.Addrs()}

	tests := []struct {
		name    string
		keyType int
		wantErr bool
	}{
		{name: "Ed25519 peer allowed", keyType: crypto.Ed25519, wantErr: false},
		{name: "ECDSA P-256 peer allowed", keyType: crypto.ECDSA, wantErr: false},
		{name: "Secp256k1 peer rejected", keyType: crypto.Secp256k1, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			peerPriv, _, err := crypto.GenerateKeyPair(tc.keyType, -1)
			if err != nil {
				t.Fatalf("GenerateKeyPair(%d): %v", tc.keyType, err)
			}
			dialer, err := libp2p.New(
				libp2p.Identity(peerPriv),
				libp2p.NoListenAddrs,
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.Security(libp2ptls.ID, libp2ptls.New),
			)
			if err != nil {
				t.Fatalf("libp2p.New: %v", err)
			}
			t.Cleanup(func() { _ = dialer.Close() })

			dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
			defer dialCancel()
			err = dialer.Connect(dialCtx, nodeInfo)
			if tc.wantErr {
				// InterceptUpgraded runs on the server right after TLS handshake,
				// so the dialer either fails Connect or loses the connection as soon
				// as the server drops it.
				if err == nil {
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					deadline := time.NewTimer(2 * time.Second)
					defer deadline.Stop()
					for len(n.Host.Network().ConnsToPeer(dialer.ID())) > 0 {
						select {
						case <-ticker.C:
						case <-deadline.C:
							t.Fatalf("FIPS node retained connection from %s", tc.name)
						}
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("dialer.Connect(%s) unexpected error: %v", tc.name, err)
			}
			if len(n.Host.Network().ConnsToPeer(dialer.ID())) == 0 {
				t.Fatalf("FIPS node dropped valid %s connection", tc.name)
			}
		})
	}
}

func TestNodeFIPSRejectsNoiseAndNegotiatesTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	n, err := NewAgentMeshNode(Options{
		PrivKey:                  priv,
		Store:                    store,
		ListenAddrs:              []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:            true,
		ControlPlaneSyncInterval: -1,
		FIPS:                     true,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode: %v", err)
	}
	if err := n.Start(ctx); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	t.Cleanup(func() { _ = n.Teardown() })

	nodeInfo := peer.AddrInfo{ID: n.Host.ID(), Addrs: n.Host.Addrs()}

	// True Noise-only peer (TCP + WebSocket with Noise only, no QUIC TLS 1.3)
	// MUST be rejected (zero silent fallback to Noise).
	noisePeer, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(ws.New),
		libp2p.Security(noise.ID, noise.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(noise): %v", err)
	}
	t.Cleanup(func() { _ = noisePeer.Close() })

	if err := noisePeer.Connect(ctx, nodeInfo); err == nil {
		t.Fatal("Noise-only peer connected to FIPS node; expected rejection")
	}

	// TLS peer MUST connect and negotiate libp2ptls.
	tlsPeer, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(tls): %v", err)
	}
	t.Cleanup(func() { _ = tlsPeer.Close() })

	if err := tlsPeer.Connect(ctx, nodeInfo); err != nil {
		t.Fatalf("TLS peer failed to connect to FIPS node: %v", err)
	}
	conns := tlsPeer.Network().ConnsToPeer(n.Host.ID())
	if len(conns) == 0 {
		t.Fatal("no connection recorded to FIPS node")
	}
	if got := string(conns[0].ConnState().Security); !strings.HasPrefix(got, "/tls/") {
		t.Fatalf("negotiated security = %q, want /tls/...", got)
	}
}
