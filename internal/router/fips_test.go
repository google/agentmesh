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
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
)

func TestRouterOptionsFIPSValidation(t *testing.T) {
	tests := []struct {
		name          string
		listenAddrs   []string
		externalAddrs []string
		wantErr       bool
	}{
		{name: "TCP and QUIC allowed", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"}},
		{name: "WebSocket listen rejected", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws"}, wantErr: true},
		{name: "WebTransport listen rejected", listenAddrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1/webtransport"}, wantErr: true},
		{name: "WebRTC listen rejected", listenAddrs: []string{"/ip4/127.0.0.1/udp/0/webrtc-direct"}, wantErr: true},
		{name: "WSS external addr rejected", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}, externalAddrs: []string{"/dns4/router.example/tcp/443/wss"}, wantErr: true},
		{name: "WebTransport external addr rejected", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}, externalAddrs: []string{"/dns4/router.example/udp/443/quic-v1/webtransport"}, wantErr: true},
		{name: "TCP external addr allowed", listenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}, externalAddrs: []string{"/dns4/router.example/tcp/5001"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := Options{
				ControlPlaneURL: "http://127.0.0.1:8080",
				ListenAddrs:     tc.listenAddrs,
				ExternalAddrs:   tc.externalAddrs,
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
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	oidcIssuer, mintToken := startCustomMockOIDC(t)
	cpSrv, store, cpURL := setupControlPlane(t, oidcIssuer)
	t.Cleanup(func() {
		_ = cpSrv.Close()
		_ = store.Close()
	})

	routerJWT := mintToken(map[string]any{
		"sub":            "fips-router-gater",
		"email":          "router@example.com",
		"email_verified": true,
		"groups":         []string{"routers"},
	})

	r, err := NewRouter(ctx, Options{
		ControlPlaneURL: cpURL,
		ListenAddrs:     []string{"/ip4/127.0.0.1/tcp/0"},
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
			err = dialer.Connect(dialCtx, routerInfo)
			if tc.wantErr {
				if err == nil {
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					deadline := time.NewTimer(2 * time.Second)
					defer deadline.Stop()
					for len(r.Host.Network().ConnsToPeer(dialer.ID())) > 0 {
						select {
						case <-ticker.C:
						case <-deadline.C:
							t.Fatalf("FIPS router retained connection from %s", tc.name)
						}
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("dialer.Connect(%s) unexpected error: %v", tc.name, err)
			}
			if len(r.Host.Network().ConnsToPeer(dialer.ID())) == 0 {
				t.Fatalf("FIPS router dropped valid %s connection", tc.name)
			}
		})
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
