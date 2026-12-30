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

package standalone

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/multiformats/go-multiaddr"
)

func TestStandaloneFIPSDisablesWebSocketAndServesTCPQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, err := New(Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
		FIPS:        true,
	})
	if err != nil {
		t.Fatalf("standalone.New(FIPS): %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("standalone.Start(FIPS): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Public HTTP API responds cleanly.
	resp, err := http.Get(srv.PublicURL() + "/info")
	if err != nil {
		t.Fatalf("GET /info: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /info status = %d, want 200", resp.StatusCode)
	}

	// 2. HTTP WebSocket upgrade request MUST be rejected cleanly with 426 (zero SHA-1 panic).
	wsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.PublicURL()+"/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsResp, err := http.DefaultClient.Do(wsReq)
	if err != nil {
		t.Fatalf("WebSocket upgrade request failed with transport error (possible panic): %v", err)
	}
	_ = wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("WebSocket upgrade status = %d, want 426 Upgrade Required", wsResp.StatusCode)
	}

	// 3. Embedded router MUST NOT listen on /ws or /wss.
	routerAddrs := srv.router.Host.Addrs()
	if len(routerAddrs) == 0 {
		t.Fatal("standalone FIPS router has no listen addresses")
	}
	for _, a := range routerAddrs {
		for _, p := range a.Protocols() {
			if p.Code == multiaddr.P_WS || p.Code == multiaddr.P_WSS {
				t.Fatalf("standalone FIPS router unexpectedly listens on WebSocket addr %s", a)
			}
		}
	}

	routerInfo := peer.AddrInfo{ID: srv.router.Host.ID(), Addrs: routerAddrs}

	// 4. Noise-only peer MUST be rejected.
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
		t.Fatal("Noise-only peer connected to FIPS standalone router; expected rejection")
	}

	// 5. FIPS TLS 1.3 peer MUST connect cleanly over TCP/QUIC.
	fipsPeer, err := libp2p.New(
		libp2p.NoListenAddrs,
		fipsp2p.TransportOptions(true, nil),
		fipsp2p.SecurityOptions(true),
	)
	if err != nil {
		t.Fatalf("libp2p.New(fips): %v", err)
	}
	t.Cleanup(func() { _ = fipsPeer.Close() })
	if err := fipsPeer.Connect(ctx, routerInfo); err != nil {
		t.Fatalf("FIPS peer failed to connect to standalone FIPS router: %v", err)
	}
	conns := fipsPeer.Network().ConnsToPeer(srv.router.Host.ID())
	if len(conns) == 0 {
		t.Fatal("no connection recorded to standalone FIPS router")
	}
	st := conns[0].ConnState()
	if st.Transport != "quic-v1" && !strings.HasPrefix(string(st.Security), "/tls/") {
		t.Fatalf("negotiated transport=%q security=%q, want quic-v1 or /tls/...", st.Transport, st.Security)
	}
}
