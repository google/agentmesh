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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
)

func TestRouterOptionsFIPSValidation(t *testing.T) {
	tests := []struct {
		name        string
		listenAddrs []string
		wantErr     bool
	}{
		{name: "TCP and QUIC allowed", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"}},
		{name: "WebSocket allowed", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"}},
		{name: "WebTransport rejected", listenAddrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1/webtransport"}, wantErr: true},
		{name: "WebRTC rejected", listenAddrs: []string{"/ip4/127.0.0.1/udp/0/webrtc-direct"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := Options{
				ControlPlaneURL: "http://127.0.0.1:8080",
				ListenAddrs:     tc.listenAddrs,
				FIPS:            true,
			}
			o.Default()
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

func TestRouterConnGateFIPSKeyCheck(t *testing.T) {
	_, edPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	edPeer, err := peer.IDFromPublicKey(edPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Ed25519): %v", err)
	}
	_, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	secpPeer, err := peer.IDFromPublicKey(secpPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Secp256k1): %v", err)
	}

	g := &routerConnGate{r: &Router{config: Options{FIPS: true}}}
	if !g.InterceptSecured(network.DirInbound, edPeer, nil) {
		t.Fatal("InterceptSecured denied Ed25519 peer in FIPS mode")
	}
	if g.InterceptSecured(network.DirInbound, secpPeer, nil) {
		t.Fatal("InterceptSecured allowed Secp256k1 peer in FIPS mode")
	}
}

func TestRouterFIPSRejectsNoiseAndNegotiatesTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	oidcIssuer, mintToken := startCustomMockOIDC(t)
	cpSrv, store, cpURL := setupControlPlane(t, oidcIssuer)
	t.Cleanup(func() {
		_ = cpSrv.Close()
		_ = store.Close()
	})

	routerJWT := mintToken(map[string]any{
		"sub":            "fips-router-1",
		"email":          "router@example.com",
		"email_verified": true,
		"groups":         []string{"routers"},
	})

	r, err := NewRouter(ctx, Options{
		ControlPlaneURL: cpURL,
		ListenAddrs:     []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"},
		OIDCToken:       routerJWT,
		KeysDBPath:      filepath.Join(t.TempDir(), "router.key"),
		AllowLoopback:   true,
		FIPS:            true,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	if err := r.Start(); err != nil {
		t.Fatalf("router.Start: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	routerInfo := peer.AddrInfo{ID: r.Host.ID(), Addrs: r.Host.Addrs()}

	// True Noise-only peer (TCP + WebSocket with Noise only, no QUIC TLS 1.3)
	// MUST fail to connect to the FIPS router.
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

	if err := noisePeer.Connect(ctx, routerInfo); err == nil {
		t.Fatal("Noise-only peer connected to FIPS router; expected rejection")
	}

	// TCP TLS peer MUST connect and negotiate libp2ptls (/tls/1.0.0).
	tlsPeer, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(tls): %v", err)
	}
	t.Cleanup(func() { _ = tlsPeer.Close() })

	if err := tlsPeer.Connect(ctx, routerInfo); err != nil {
		t.Fatalf("TLS peer failed to connect to FIPS router: %v", err)
	}
	conns := tlsPeer.Network().ConnsToPeer(r.Host.ID())
	if len(conns) == 0 {
		t.Fatal("no connection recorded to FIPS router")
	}
	if got := string(conns[0].ConnState().Security); !strings.HasPrefix(got, "/tls/") {
		t.Fatalf("negotiated security = %q, want /tls/...", got)
	}
}
