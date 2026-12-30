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
	"errors"
	"testing"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// fakeAttacher scripts a node for the monitor: how many routers it holds,
// how many it wants, how many each top-up yields, and whether the control
// plane answers.
type fakeAttacher struct {
	attached   int
	want       int
	topUps     []int // what AttachedRouters reads after each TopUp, in order
	refreshErr error
	refreshed  bool
	topUpCalls int
	reconciles int
}

func (f *fakeAttacher) AttachedRouters() int { return f.attached }
func (f *fakeAttacher) WantRouters() int     { return f.want }
func (f *fakeAttacher) TopUp(context.Context) int {
	if f.topUpCalls < len(f.topUps) {
		f.attached = f.topUps[f.topUpCalls]
	}
	f.topUpCalls++
	return f.attached
}
func (f *fakeAttacher) RefreshRouters(context.Context) error {
	f.refreshed = true
	return f.refreshErr
}

func (f *fakeAttacher) ReconcilePubSub() int {
	f.reconciles++
	return 1
}

func TestCheckRouterConnection(t *testing.T) {
	cases := []struct {
		name          string
		mgr           *fakeAttacher
		wantStable    bool
		wantReconn    bool
		wantTopUps    int
		wantGossip    int // ReconcilePubSub calls
		wantRefreshed bool
	}{
		{
			name:       "holds every router it wants",
			mgr:        &fakeAttacher{attached: 2, want: 2},
			wantStable: true,
			wantGossip: 1,
		},
		{
			// On the mesh with one router short: the margin is restored,
			// and this is not a failure of the mesh.
			name:       "short of its count tops up and stays stable",
			mgr:        &fakeAttacher{attached: 1, want: 2, topUps: []int{2}},
			wantStable: true,
			wantTopUps: 1,
			wantGossip: 1,
		},
		{
			name:       "no router, reattaches from what it knows",
			mgr:        &fakeAttacher{attached: 0, want: 2, topUps: []int{1}},
			wantReconn: true,
			wantTopUps: 1,
		},
		{
			name:          "no router, reattaches after re-reading the control plane",
			mgr:           &fakeAttacher{attached: 0, want: 2, topUps: []int{0, 2}},
			wantReconn:    true,
			wantTopUps:    2,
			wantRefreshed: true,
		},
		{
			name:          "no router, control plane unreachable",
			mgr:           &fakeAttacher{attached: 0, want: 2, topUps: []int{0}, refreshErr: errors.New("dial tcp: connection refused")},
			wantTopUps:    1,
			wantRefreshed: true,
		},
		{
			name:          "no router admits it even after re-reading",
			mgr:           &fakeAttacher{attached: 0, want: 2, topUps: []int{0, 0}},
			wantTopUps:    2,
			wantRefreshed: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stable, reconnected := checkRouterConnection(context.Background(), tc.mgr)
			if stable != tc.wantStable {
				t.Errorf("stable = %v, want %v", stable, tc.wantStable)
			}
			if reconnected != tc.wantReconn {
				t.Errorf("reconnected = %v, want %v", reconnected, tc.wantReconn)
			}
			if tc.mgr.topUpCalls != tc.wantTopUps {
				t.Errorf("top-ups = %d, want %d", tc.mgr.topUpCalls, tc.wantTopUps)
			}
			if tc.mgr.reconciles != tc.wantGossip {
				t.Errorf("gossip checks = %d, want %d", tc.mgr.reconciles, tc.wantGossip)
			}
			if tc.mgr.refreshed != tc.wantRefreshed {
				t.Errorf("refreshed = %v, want %v", tc.mgr.refreshed, tc.wantRefreshed)
			}
		})
	}
}

// A router can stop delivering mesh events while the connection stays up.
// The node must notice, open a new session and hear the next event, and must
// leave a router that delivers alone.
func TestReconcilePubSub(t *testing.T) {
	for _, tt := range []struct {
		name string
		// side is whose gossip stream is reset, seen from the node, and
		// resets how often, each time once pubsub has reopened it.
		side   network.Direction
		resets int
		fault  string // what gossipFault then says; "" is a router that delivers
	}{
		{name: "both streams up"},
		{name: "node's stream replaced", side: network.DirOutbound, resets: 1},
		// Pubsub gives up on a peer after MaxBackoffAttempts.
		{name: "node's stream given up", side: network.DirOutbound, resets: pubsub.MaxBackoffAttempts + 1, fault: "this node has no gossip stream to it"},
		{name: "router's stream replaced", side: network.DirInbound, resets: 1, fault: "it reopened its gossip stream and forgot the subscription"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
			events, topic := meshEventsOf(t, ctx, r)
			// The test makes the monitor's checks itself.
			node := r.startNode(t, ctx, r.routerAddrs, func(o *Options) {
				o.RouterRedialDelay = 50 * time.Millisecond
				o.MonitorBootstrap = time.Hour
			})
			router := r.h.ID()
			waitForSubscriber(t, events, node.Host.ID())
			waitUntil(t, 5*time.Second, "both gossip streams", func() bool { return node.gossipFault(router) == "" })

			for i := range tt.resets {
				var old network.Stream
				waitUntil(t, 5*time.Second, "a gossip stream to reset", func() bool {
					old = gossipStream(node, router, tt.side)
					return old != nil
				})
				if err := old.Reset(); err != nil {
					t.Fatalf("reset %d: %v", i+1, err)
				}
			}
			waitUntil(t, 5*time.Second, "the reset to settle", func() bool { return node.gossipFault(router) == tt.fault })

			// One bad check is not enough; the second closes the session.
			want := 0
			if tt.fault != "" {
				want = 1
			}
			if got := node.ReconcilePubSub(); got != 0 {
				t.Fatalf("first check closed %d sessions, want 0", got)
			}
			if got := node.ReconcilePubSub(); got != want {
				t.Fatalf("second check closed %d sessions, want %d", got, want)
			}
			handshakes := int32(1 + want)
			waitUntil(t, 5*time.Second, "the session with the router", func() bool {
				return r.handshakes.Load() == handshakes && node.isAuthenticatedAndConnected(router)
			})
			waitUntil(t, 5*time.Second, "the router to deliver mesh events", func() bool { return node.gossipFault(router) == "" })
			waitForSubscriber(t, events, node.Host.ID())

			banned := randomPeerID(t)
			if err := topic.Publish(ctx, signedMeshEvent(t, r.cpPriv, banned, time.Now())); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, 5*time.Second, "the ban to reach the node", func() bool { return node.revokedPeers.Contains(banned.String()) })
			if got := r.handshakes.Load(); got != handshakes {
				t.Fatalf("handshakes = %d, want %d", got, handshakes)
			}
		})
	}
}

// A router that never opens a gossip stream to the node, as one past a stream
// budget does not, is redialed once and then kept: a new session does not
// help, and closing each would cut the circuits the node holds there.
func TestReconcilePubSubKeepsARouterThatStaysSilent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0") // runs no pubsub
	node := r.startNode(t, ctx, r.routerAddrs, func(o *Options) {
		o.RouterRedialDelay = 50 * time.Millisecond
		o.MonitorBootstrap = time.Hour
	})
	closed := node.ReconcilePubSub() + node.ReconcilePubSub()
	if closed != 1 {
		t.Fatalf("two checks closed %d sessions, want 1", closed)
	}
	waitUntil(t, 5*time.Second, "the redial", func() bool {
		return r.handshakes.Load() == 2 && node.AttachedRouters() == 1
	})
	for i := range 3 {
		if got := node.ReconcilePubSub(); got != 0 {
			t.Fatalf("check %d after the redial closed %d sessions, want 0", i+1, got)
		}
	}
}

// gossipStream is the open gossip stream between node and router that the
// node opened (outbound) or the router did (inbound), or nil.
func gossipStream(node *AgentMeshNode, router peer.ID, side network.Direction) network.Stream {
	for _, c := range node.Host.Network().ConnsToPeer(router) {
		for _, s := range c.GetStreams() {
			if s.Protocol() == pubsub.FloodSubID && s.Stat().Direction == side {
				return s
			}
		}
	}
	return nil
}
