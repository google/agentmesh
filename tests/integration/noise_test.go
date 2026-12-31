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

package integration_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/multiformats/go-multiaddr"
)

// TestNoiseOnlyPeer pins what a browser member is on the wire: a peer that
// speaks Noise and no libp2p TLS. It authenticates with the router over
// Noise, is relayed to a agentmesh-node, and the relayed connection, upgraded end
// to end between the two of them, is Noise as well, so the node's auth
// handshake and a service call go through. A peer that speaks TLS still
// lands on TLS: it is offered first.
func TestNoiseOnlyPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	mesh := startSDKMesh(t)

	h, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Security(noise.ID, noise.New),
		libp2p.EnableRelay(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	biscuit := goHostBiscuit(t, mesh.cpPriv, h.ID())

	router, err := peer.AddrInfoFromString(mesh.routerAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Connect(ctx, *router); err != nil {
		t.Fatalf("noise-only peer could not connect to the router: %v", err)
	}
	if got := securityOf(h, router.ID); got != noise.ID {
		t.Fatalf("connection to the router is %q, want %q", got, noise.ID)
	}
	routerBiscuit := authHandshake(t, ctx, h, router.ID, biscuit)
	if err := identity.VerifyBiscuitRole(routerBiscuit, mesh.cpPriv.Public().(ed25519.PublicKey), api.RoleRouter, 5*time.Second); err != nil {
		t.Fatalf("router credential lacks the router role: %v", err)
	}

	nodeID := mesh.samNode.peerID
	// A relayed connection reports no security protocol in its ConnState, so
	// that this peer, which has Noise alone, gets one at all is the check. The
	// peer must have passed the handshake with the router it dials through, so
	// it runs it with every router first. The node reserves on a router of its
	// choosing a moment after it starts, and until then the router refuses a
	// circuit to it with NO_RESERVATION: the peer dials through each router in
	// turn until one carries the circuit, as a member reaching a peer that has
	// just joined would.
	for _, routerAddr := range mesh.routerAddrs {
		via, err := peer.AddrInfoFromString(routerAddr)
		if err != nil {
			t.Fatal(err)
		}
		if via.ID == router.ID {
			continue
		}
		if err := h.Connect(ctx, *via); err != nil {
			t.Fatalf("noise-only peer could not connect to router %s: %v", routerAddr, err)
		}
		authHandshake(t, ctx, h, via.ID, biscuit)
	}
	var relayErrs []string
	dialCtx, cancelDial := context.WithTimeout(ctx, 10*time.Second)
	defer cancelDial()
dial:
	for {
		relayErrs = relayErrs[:0]
		for _, routerAddr := range mesh.routerAddrs {
			relayed := multiaddr.StringCast(routerAddr + "/p2p-circuit/p2p/" + nodeID.String())
			if err := h.Connect(network.WithAllowLimitedConn(dialCtx, "test"), peer.AddrInfo{ID: nodeID, Addrs: []multiaddr.Multiaddr{relayed}}); err != nil {
				relayErrs = append(relayErrs, fmt.Sprintf("%s: %v", routerAddr, err))
				continue
			}
			break dial
		}
		// A failed dial puts the node's circuit addresses in backoff, which
		// would refuse the next attempt without asking the router.
		h.Network().(*swarm.Swarm).Backoff().Clear(nodeID)
		select {
		case <-dialCtx.Done():
			t.Fatalf("noise-only peer could not reach the node through any router: %v\n  %s", dialCtx.Err(), strings.Join(relayErrs, "\n  "))
		case <-time.After(200 * time.Millisecond):
		}
	}
	nodeBiscuit := authHandshake(t, ctx, h, nodeID, biscuit)
	if err := identity.VerifyBiscuitRole(nodeBiscuit, mesh.cpPriv.Public().(ed25519.PublicKey), api.RoleNode, 5*time.Second); err != nil {
		t.Fatalf("node credential lacks the node role: %v", err)
	}
	// The MCP service answers a bare GET with its own 400 (the streamable
	// HTTP transport wants an SSE Accept); an answer from the service is what
	// shows the request crossed the noise connection into the node.
	if status, body := libp2pHTTPGet(t, ctx, h, nodeID, biscuit, "/mcp/calc"); status != 200 && (status != 400 || !strings.Contains(body, "text/event-stream")) {
		t.Fatalf("service call over the noise connection: %d %s", status, body)
	}

	// The TLS peer of the other tests is unchanged: TLS is offered first.
	tlsPeer := newAdmittedGoPeer(t, ctx, mesh.cpPriv, mesh.routerAddrs)
	if got := securityOf(tlsPeer, router.ID); !strings.HasPrefix(got, "/tls/") {
		t.Fatalf("TLS peer's connection to the router is %q, want /tls/...", got)
	}
}

// securityOf is the security protocol of h's connection to p.
func securityOf(h host.Host, p peer.ID) string {
	conns := h.Network().ConnsToPeer(p)
	if len(conns) == 0 {
		return ""
	}
	return string(conns[0].ConnState().Security)
}
