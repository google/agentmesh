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

package p2p

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
)

func TestValidatePublicKey(t *testing.T) {
	_, edPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	_, ecPub, err := crypto.GenerateKeyPair(crypto.ECDSA, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(ECDSA): %v", err)
	}
	_, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	_, rsaPub, err := crypto.GenerateKeyPair(crypto.RSA, 2048)
	if err != nil {
		t.Fatalf("GenerateKeyPair(RSA): %v", err)
	}
	p224Raw, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil && !Active() {
		t.Fatalf("GenerateKey(P224): %v", err)
	}
	var p224Pub crypto.PubKey
	if p224Raw != nil {
		_, p224Pub, err = crypto.ECDSAKeyPairFromKey(p224Raw)
		if err != nil {
			t.Fatalf("ECDSAKeyPairFromKey(P224): %v", err)
		}
	}

	tests := []struct {
		name       string
		pub        crypto.PubKey
		fipsActive bool
		wantErr    bool
	}{
		{name: "non-fips allows secp256k1", pub: secpPub, fipsActive: false, wantErr: false},
		{name: "fips allows ed25519", pub: edPub, fipsActive: true, wantErr: false},
		{name: "fips allows ecdsa p256", pub: ecPub, fipsActive: true, wantErr: false},
		{name: "fips rejects secp256k1", pub: secpPub, fipsActive: true, wantErr: true},
		{name: "fips rejects rsa", pub: rsaPub, fipsActive: true, wantErr: true},
		{name: "fips rejects nil", pub: nil, fipsActive: true, wantErr: true},
	}
	if p224Pub != nil {
		tests = append(tests, struct {
			name       string
			pub        crypto.PubKey
			fipsActive bool
			wantErr    bool
		}{name: "fips rejects ecdsa p224", pub: p224Pub, fipsActive: true, wantErr: true})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePublicKey(tc.pub, tc.fipsActive)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidatePublicKey(%s, %t) = nil, want error", tc.name, tc.fipsActive)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidatePublicKey(%s, %t) unexpected error: %v", tc.name, tc.fipsActive, err)
			}
		})
	}
}

func TestValidatePrivateKey(t *testing.T) {
	edPriv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	secpPriv, _, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	tests := []struct {
		name       string
		priv       crypto.PrivKey
		fipsActive bool
		wantErr    bool
	}{
		{name: "non-fips allows secp256k1", priv: secpPriv, fipsActive: false},
		{name: "fips allows ed25519", priv: edPriv, fipsActive: true},
		{name: "fips rejects secp256k1", priv: secpPriv, fipsActive: true, wantErr: true},
		{name: "fips rejects nil", priv: nil, fipsActive: true, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePrivateKey(tc.priv, tc.fipsActive)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidatePrivateKey(%s) = nil, want error", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidatePrivateKey(%s) unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestValidatePeerID(t *testing.T) {
	_, edPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	edID, err := peer.IDFromPublicKey(edPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Ed25519): %v", err)
	}
	_, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	secpID, err := peer.IDFromPublicKey(secpPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Secp256k1): %v", err)
	}

	if err := ValidatePeerID(edID, nil, true); err != nil {
		t.Fatalf("ValidatePeerID(Ed25519, true) unexpected error: %v", err)
	}
	if err := ValidatePeerID(secpID, nil, true); err == nil {
		t.Fatal("ValidatePeerID(Secp256k1, true) = nil, want error")
	}
	if err := ValidatePeerID(secpID, nil, false); err != nil {
		t.Fatalf("ValidatePeerID(Secp256k1, false) unexpected error: %v", err)
	}
}

func TestValidateListenAddrs(t *testing.T) {
	tests := []struct {
		name              string
		addrs             []string
		fipsActive        bool
		allowHTTPFallback bool
		wantErr           bool
	}{
		{name: "fips allows tcp/quic", addrs: []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"}, fipsActive: true},
		{name: "fips rejects ws without HTTP fallback", addrs: []string{"/ip4/127.0.0.1/tcp/0/ws"}, fipsActive: true, wantErr: true},
		{name: "fips rejects wss without HTTP fallback", addrs: []string{"/ip4/127.0.0.1/tcp/0/wss"}, fipsActive: true, wantErr: true},
		{name: "fips allows ws when HTTP fallback is mounted", addrs: []string{"/ip4/127.0.0.1/tcp/0/ws"}, fipsActive: true, allowHTTPFallback: true},
		{name: "fips rejects webtransport", addrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1/webtransport"}, fipsActive: true, wantErr: true},
		{name: "fips rejects webrtc-direct", addrs: []string{"/ip4/127.0.0.1/udp/0/webrtc-direct"}, fipsActive: true, wantErr: true},
		{name: "non-fips allows webtransport and ws", addrs: []string{"/ip4/127.0.0.1/udp/0/quic-v1/webtransport", "/ip4/127.0.0.1/tcp/0/ws"}, fipsActive: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.allowHTTPFallback {
				err = ValidateListenAddrsWithHTTPFallback(tc.addrs, tc.fipsActive, true)
			} else {
				err = ValidateListenAddrs(tc.addrs, tc.fipsActive)
			}
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateListenAddrs(%v, %t, fallback=%t) = nil, want error", tc.addrs, tc.fipsActive, tc.allowHTTPFallback)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateListenAddrs(%v, %t, fallback=%t) unexpected error: %v", tc.addrs, tc.fipsActive, tc.allowHTTPFallback, err)
			}
		})
	}
}

func TestSecurityAndTransportsFIPSMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// FIPS host: TLS only, explicit FIPS transports.
	server, err := libp2p.New(
		TransportOptions(true, nil),
		SecurityOptions(true),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	if err != nil {
		t.Fatalf("libp2p.New(fips server): %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	// True Noise-only peer (TCP + WebSocket with Noise only, no QUIC TLS 1.3)
	// MUST fail to connect to the FIPS host.
	noiseClient, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(ws.New),
		libp2p.Security(noise.ID, noise.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(noise client): %v", err)
	}
	t.Cleanup(func() { _ = noiseClient.Close() })

	if err := noiseClient.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}); err == nil {
		t.Fatal("Noise-only client connected to FIPS host; expected rejection")
	}

	// FIPS TLS client MUST connect and negotiate libp2ptls.
	fipsClient, err := libp2p.New(
		libp2p.NoListenAddrs,
		TransportOptions(true, nil),
		SecurityOptions(true),
	)
	if err != nil {
		t.Fatalf("libp2p.New(fips client): %v", err)
	}
	t.Cleanup(func() { _ = fipsClient.Close() })

	if err := fipsClient.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}); err != nil {
		t.Fatalf("FIPS client connect failed: %v", err)
	}
	conns := fipsClient.Network().ConnsToPeer(server.ID())
	if len(conns) == 0 {
		t.Fatal("no connection recorded to FIPS server")
	}
	if got := conns[0].ConnState().Security; got != libp2ptls.ID {
		t.Fatalf("negotiated security = %q, want %q", got, libp2ptls.ID)
	}
}

func TestQUICLiveHandshakeAndTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const echoProto = "/agentmesh/fips-quic-probe/1.0.0"

	server, err := libp2p.New(
		libp2p.Transport(libp2pquic.NewTransport),
		SecurityOptions(true),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
	)
	if err != nil {
		t.Fatalf("libp2p.New(quic server): %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	server.SetStreamHandler(echoProto, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		_, _ = io.Copy(s, s)
	})

	client, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(libp2pquic.NewTransport),
		SecurityOptions(true),
	)
	if err != nil {
		t.Fatalf("libp2p.New(quic client): %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if err := client.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}); err != nil {
		t.Fatalf("QUIC Connect failed: %v", err)
	}
	stream, err := client.NewStream(ctx, server.ID(), echoProto)
	if err != nil {
		t.Fatalf("QUIC NewStream failed: %v", err)
	}
	defer func() { _ = stream.Close() }()

	want := "fips-140-3-quic-live-payload"
	if _, err := io.WriteString(stream, want); err != nil {
		t.Fatalf("QUIC stream write: %v", err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatalf("QUIC stream CloseWrite: %v", err)
	}
	gotBytes, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("QUIC stream read: %v", err)
	}
	if string(gotBytes) != want {
		t.Fatalf("QUIC echo = %q, want %q", string(gotBytes), want)
	}
}

func TestConnGaterECDSAAndSecp256k1Live(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	server, err := libp2p.New(
		TransportOptions(true, nil),
		SecurityOptions(true),
		libp2p.ConnectionGater(NewConnGater(true)),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	if err != nil {
		t.Fatalf("libp2p.New(server): %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	const testProto = protocol.ID("/agentmesh/fips-gater-test/1.0.0")
	server.SetStreamHandler(testProto, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		_, _ = s.Write([]byte("ok"))
	})

	tests := []struct {
		name    string
		keyType int
		bits    int
		wantOK  bool
	}{
		{name: "Ed25519 accepted", keyType: crypto.Ed25519, bits: -1, wantOK: true},
		{name: "ECDSA P-256 accepted", keyType: crypto.ECDSA, bits: -1, wantOK: true},
		{name: "Secp256k1 rejected (inline InterceptSecured)", keyType: crypto.Secp256k1, bits: -1, wantOK: false},
		{name: "RSA-2048 rejected (non-inline InterceptUpgraded)", keyType: crypto.RSA, bits: 2048, wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			priv, _, err := crypto.GenerateKeyPair(tc.keyType, tc.bits)
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			client, err := libp2p.New(
				libp2p.Identity(priv),
				libp2p.NoListenAddrs,
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.Security(libp2ptls.ID, libp2ptls.New),
			)
			if err != nil {
				t.Fatalf("libp2p.New(client): %v", err)
			}
			t.Cleanup(func() { _ = client.Close() })

			dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
			defer dialCancel()
			connErr := client.Connect(dialCtx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()})
			if tc.wantOK {
				if connErr != nil {
					t.Fatalf("Connect(%s) failed: %v", tc.name, connErr)
				}
				s, err := client.NewStream(dialCtx, server.ID(), testProto)
				if err != nil {
					t.Fatalf("NewStream(%s) failed: %v", tc.name, err)
				}
				body, err := io.ReadAll(s)
				_ = s.Close()
				if err != nil || string(body) != "ok" {
					t.Fatalf("stream read = (%q, %v), want (\"ok\", nil)", string(body), err)
				}
				return
			}

			// For rejected peers, yamux client Connect() may return before the
			// server's RST arrives, so verify that opening/reading a stream fails
			// and the server retains zero connections to the rejected peer.
			if connErr == nil {
				s, err := client.NewStream(dialCtx, server.ID(), testProto)
				if err == nil {
					body, readErr := io.ReadAll(s)
					_ = s.Close()
					if readErr == nil && string(body) == "ok" {
						t.Fatalf("%s unexpectedly completed stream exchange against FIPS server", tc.name)
					}
				}
			}
			if got := len(server.Network().ConnsToPeer(client.ID())); got != 0 {
				t.Fatalf("FIPS server retained %d connection(s) from rejected peer %s", got, tc.name)
			}
		})
	}
}

func TestValidateInlinePeerID(t *testing.T) {
	_, edPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	edPeer, err := peer.IDFromPublicKey(edPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Ed25519): %v", err)
	}
	_, ecPub, err := crypto.GenerateKeyPair(crypto.ECDSA, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(ECDSA): %v", err)
	}
	ecPeer, err := peer.IDFromPublicKey(ecPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(ECDSA): %v", err)
	}
	_, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	secpPeer, err := peer.IDFromPublicKey(secpPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Secp256k1): %v", err)
	}

	tests := []struct {
		name       string
		peerID     peer.ID
		fipsActive bool
		wantErr    bool
	}{
		{name: "Ed25519 inline allowed in FIPS", peerID: edPeer, fipsActive: true, wantErr: false},
		{name: "ECDSA SHA-256 multihash deferred to InterceptUpgraded", peerID: ecPeer, fipsActive: true, wantErr: false},
		{name: "Secp256k1 inline rejected in FIPS", peerID: secpPeer, fipsActive: true, wantErr: true},
		{name: "Secp256k1 inline allowed when FIPS inactive", peerID: secpPeer, fipsActive: false, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateInlinePeerID(tc.peerID, tc.fipsActive)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateInlinePeerID(%s, %v) = nil, want error", tc.name, tc.fipsActive)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateInlinePeerID(%s, %v) unexpected error: %v", tc.name, tc.fipsActive, err)
			}
		})
	}
}

func TestTransportOptionsWithTLS(t *testing.T) {
	tests := []struct {
		name        string
		fipsActive  bool
		wsTLSServer *tls.Config
		wsTLSClient *tls.Config
		wantErr     bool
	}{
		{
			name:        "FIPS rejects InsecureSkipVerify on WSS client TLS",
			fipsActive:  true,
			wsTLSClient: &tls.Config{InsecureSkipVerify: true},
			wantErr:     true,
		},
		{
			name:        "FIPS rejects MaxVersion below TLS 1.3 on WSS server TLS",
			fipsActive:  true,
			wsTLSServer: &tls.Config{MaxVersion: tls.VersionTLS12},
			wantErr:     true,
		},
		{
			name:        "FIPS accepts valid WSS TLS 1.3 configs",
			fipsActive:  true,
			wsTLSServer: &tls.Config{MinVersion: tls.VersionTLS12},
			wsTLSClient: &tls.Config{MinVersion: tls.VersionTLS12},
			wantErr:     false,
		},
		{
			name:        "Non-FIPS accepts custom client TLS config",
			fipsActive:  false,
			wsTLSClient: &tls.Config{MinVersion: tls.VersionTLS12},
			wantErr:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := libp2p.New(
				libp2p.NoListenAddrs,
				TransportOptionsWithTLS(tc.fipsActive, nil, tc.wsTLSServer, tc.wsTLSClient),
				SecurityOptions(tc.fipsActive),
			)
			if h != nil {
				t.Cleanup(func() { _ = h.Close() })
			}
			if tc.wantErr && err == nil {
				t.Fatalf("libp2p.New(%s) = nil, want error", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("libp2p.New(%s) unexpected error: %v", tc.name, err)
			}
		})
	}
}
