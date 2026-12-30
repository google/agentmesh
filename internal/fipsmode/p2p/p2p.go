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

// Package p2p provides FIPS 140-3 hardened libp2p security, transport, and peer
// identity key validation helpers shared across node, router, and control plane.
package p2p

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	libp2pwebrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	libp2pwebtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	"github.com/multiformats/go-multiaddr"
)

// SecurityOptions returns the libp2p security transport options for the current
// FIPS state. In FIPS mode, Noise is disabled completely and only libp2p TLS
// 1.3 (backed by Go's FIPS 140-3 crypto/tls) is registered.
func SecurityOptions(fipsActive bool) libp2p.Option {
	if fipsActive {
		return libp2p.Security(libp2ptls.ID, libp2ptls.New)
	}
	return libp2p.ChainOptions(
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.Security(noise.ID, noise.New),
	)
}

// TransportOptions returns the libp2p transport options for the current FIPS
// state. When fipsActive is true, WebRTC (pion/dtls, pion/srtp) and
// WebTransport are omitted, and only FIPS-validated transports (TCP, WebSocket
// over libp2p TLS 1.3, and QUIC if verified under fips140=only) are registered.
func TransportOptions(fipsActive bool, httpFallback http.Handler) libp2p.Option {
	return TransportOptionsWithTLS(fipsActive, httpFallback, nil, nil)
}

// TransportOptionsWithTLS is like TransportOptions, additionally configuring
// optional WebSocket server TLS (wsTLSServer) and outbound WSS client TLS
// (wsTLSClient, e.g. for private CA pools). When fipsActive is true, both TLS
// configs are hardened through fipsmode.TLSConfigForMode (with wsTLSClient
// always created to enforce TLS 1.3 on outbound /wss dials).
func TransportOptionsWithTLS(fipsActive bool, httpFallback http.Handler, wsTLSServer, wsTLSClient *tls.Config) libp2p.Option {
	if !fipsActive {
		var wsOpts []any
		if httpFallback != nil {
			wsOpts = append(wsOpts, ws.WithHTTPHandler(httpFallback))
		}
		if wsTLSServer != nil {
			wsOpts = append(wsOpts, ws.WithTLSConfig(wsTLSServer.Clone()))
		}
		if wsTLSClient != nil {
			wsOpts = append(wsOpts, ws.WithTLSClientConfig(wsTLSClient.Clone()))
		}
		if len(wsOpts) == 0 {
			return libp2p.DefaultTransports
		}
		return libp2p.ChainOptions(
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.Transport(libp2pquic.NewTransport),
			libp2p.Transport(ws.New, wsOpts...),
			libp2p.Transport(libp2pwebtransport.New),
			libp2p.Transport(libp2pwebrtc.New),
		)
	}

	clientTLS, err := fipsmode.TLSConfigForMode(wsTLSClient, true)
	if err != nil {
		return func(*libp2p.Config) error { return err }
	}
	var serverTLS *tls.Config
	if wsTLSServer != nil {
		serverTLS, err = fipsmode.TLSConfigForMode(wsTLSServer, true)
		if err != nil {
			return func(*libp2p.Config) error { return err }
		}
	}
	// RFC 6455 WebSocket handshakes mandate SHA-1 (Sec-WebSocket-Accept), which
	// Go's GODEBUG=fips140=only runtime forbids (gorilla/websocket panics on
	// crypto/sha1). Omit ws.New for pure P2P hosts in FIPS mode; keep it ONLY
	// when httpFallback is set so agentmesh-one can continue serving plain HTTP
	// (non-WebSocket) API traffic on its single-port listener.
	if httpFallback == nil {
		return libp2p.ChainOptions(
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.Transport(libp2pquic.NewTransport),
		)
	}
	wsOpts := []any{ws.WithTLSClientConfig(clientTLS), ws.WithHTTPHandler(httpFallback)}
	if serverTLS != nil {
		wsOpts = append(wsOpts, ws.WithTLSConfig(serverTLS))
	}
	return libp2p.ChainOptions(
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(ws.New, wsOpts...),
	)
}

// ValidatePublicKey verifies that pub is a FIPS 140-3 approved libp2p peer
// identity key (Ed25519 or ECDSA on NIST P-256/P-384/P-521) when fipsActive
// is true. Non-FIPS key types such as Secp256k1 and unapproved curves are
// rejected fail-closed.
func ValidatePublicKey(pub crypto.PubKey, fipsActive bool) error {
	if !fipsActive {
		return nil
	}
	if pub == nil {
		return errors.New("FIPS 140-3 mode requires a non-nil peer public key")
	}
	switch pub.Type() {
	case pb.KeyType_Ed25519:
		return nil
	case pb.KeyType_ECDSA:
		raw, err := pub.Raw()
		if err != nil {
			return fmt.Errorf("FIPS 140-3 mode: failed to read ECDSA public key: %w", err)
		}
		parsed, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return fmt.Errorf("FIPS 140-3 mode: invalid ECDSA public key: %w", err)
		}
		ecKey, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("FIPS 140-3 mode: unexpected ECDSA key representation %T", parsed)
		}
		switch ecKey.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			return fmt.Errorf("FIPS 140-3 mode forbids ECDSA curve %s (require P-256/P-384/P-521)", ecKey.Curve.Params().Name)
		}
	default:
		return fmt.Errorf("FIPS 140-3 mode forbids peer identity key type %s (require Ed25519 or ECDSA P-256)", pub.Type())
	}
}

// ValidatePrivateKey verifies that priv is a FIPS 140-3 approved peer identity
// private key when fipsActive is true.
func ValidatePrivateKey(priv crypto.PrivKey, fipsActive bool) error {
	if !fipsActive {
		return nil
	}
	if priv == nil {
		return errors.New("FIPS 140-3 mode requires a non-nil peer private key")
	}
	return ValidatePublicKey(priv.GetPublic(), true)
}

// ValidateInlinePeerID checks an inline-embedded public key (such as Ed25519
// or Secp256k1) during InterceptSecured before stream muxing begins. Non-inline
// peer IDs (such as SHA-256 multihash ECDSA P-256/384/521 keys) return nil here
// and MUST be verified via ValidatePublicKey(conn.RemotePublicKey(), true) in
// InterceptUpgraded.
func ValidateInlinePeerID(p peer.ID, fipsActive bool) error {
	if !fipsActive {
		return nil
	}
	pub, err := p.ExtractPublicKey()
	if err != nil || pub == nil {
		return nil
	}
	return ValidatePublicKey(pub, true)
}

// ValidatePeerID checks the remote peer's identity key (extracted inline from
// peer.ID or looked up in ps) when fipsActive is true.
func ValidatePeerID(p peer.ID, ps peerstore.Peerstore, fipsActive bool) error {
	if !fipsActive {
		return nil
	}
	pub, err := p.ExtractPublicKey()
	if err != nil && ps != nil {
		pub = ps.PubKey(p)
	}
	if pub == nil {
		return fmt.Errorf("FIPS 140-3 mode: unable to resolve public key for peer %s", p)
	}
	return ValidatePublicKey(pub, true)
}

// ValidateListenAddrs rejects non-FIPS listen multiaddrs (WebRTC, WebTransport,
// and WebSocket, whose RFC 6455 handshake requires SHA-1) when fipsActive is true.
func ValidateListenAddrs(addrs []string, fipsActive bool) error {
	return ValidateListenAddrsWithHTTPFallback(addrs, fipsActive, false)
}

// ValidateListenAddrsWithHTTPFallback is like ValidateListenAddrs, permitting
// /ws and /wss when allowHTTPFallback is true (used by agentmesh-one to serve
// ordinary non-WebSocket HTTP traffic on a shared port).
func ValidateListenAddrsWithHTTPFallback(addrs []string, fipsActive, allowHTTPFallback bool) error {
	if !fipsActive {
		return nil
	}
	for _, s := range addrs {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			continue
		}
		for _, p := range ma.Protocols() {
			switch p.Code {
			case multiaddr.P_WEBRTC, multiaddr.P_WEBRTC_DIRECT, multiaddr.P_WEBTRANSPORT:
				return fmt.Errorf("FIPS 140-3 mode forbids non-FIPS transport %s in listen address %q", p.Name, s)
			case multiaddr.P_WS, multiaddr.P_WSS:
				if !allowHTTPFallback {
					return fmt.Errorf("FIPS 140-3 mode forbids WebSocket transport %s in listen address %q (RFC 6455 Sec-WebSocket-Accept requires SHA-1, which fips140=only forbids; use TCP or QUIC)", p.Name, s)
				}
			}
		}
	}
	return nil
}

// Active reports whether process-wide FIPS 140-3 mode is active.
func Active() bool {
	return fipsmode.Active()
}

// NewConnGater returns a libp2p ConnectionGater that enforces FIPS peer
// identity key policy on every secured and upgraded connection when fipsActive
// is true.
func NewConnGater(fipsActive bool) connmgr.ConnectionGater {
	return &fipsConnGate{fipsActive: fipsActive}
}

type fipsConnGate struct {
	fipsActive bool
}

func (*fipsConnGate) InterceptPeerDial(peer.ID) bool                      { return true }
func (*fipsConnGate) InterceptAddrDial(peer.ID, multiaddr.Multiaddr) bool { return true }
func (*fipsConnGate) InterceptAccept(network.ConnMultiaddrs) bool         { return true }
func (g *fipsConnGate) InterceptSecured(_ network.Direction, p peer.ID, _ network.ConnMultiaddrs) bool {
	if g.fipsActive {
		if err := ValidateInlinePeerID(p, true); err != nil {
			return false
		}
	}
	return true
}
func (g *fipsConnGate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	if g.fipsActive {
		if err := ValidatePublicKey(c.RemotePublicKey(), true); err != nil {
			return false, 0
		}
	}
	return true, 0
}
