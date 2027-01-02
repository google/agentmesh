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
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// gossipRedialInterval is the least time between two closes of one router's
// session for its gossip. A router that refuses the node's gossip stream, as
// one past its stream budget does, refuses it on the next session too, and
// closing each of those would only cut the circuits the node holds there.
const gossipRedialInterval = 10 * time.Minute

// routerAttacher is the node as the connection monitor sees it: how many
// routers it keeps, how many it wants, the two ways to get more, and the
// check that those it keeps deliver mesh events.
type routerAttacher interface {
	// AttachedRouters is how many routers the node holds a live session with
	// among those it keeps.
	AttachedRouters() int
	// WantRouters is how many it keeps: Options.Routers, or every router it
	// knows of when there are fewer.
	WantRouters() int
	// TopUp attaches to more routers from what the node knows and returns how
	// many it then keeps.
	TopUp(ctx context.Context) int
	// RefreshRouters re-reads the routers from the control plane.
	RefreshRouters(ctx context.Context) error
	// ReconcilePubSub closes the session with a router that delivers no mesh
	// events, for the redial to open a new one, and returns how many it
	// closed.
	ReconcilePubSub() int
}

// checkRouterConnection keeps the node attached to the routers it wants.
// It returns two booleans:
//   - stable: the node holds at least one router and did not have to
//     recover one on this check. Short of its count but on the mesh, it
//     tops up and still reports stable: the mesh is there, the margin is
//     being restored. A router that holds the node but delivers it no mesh
//     events is then dropped for the redial to bring back; that comes after
//     the count, so it is not taken for a lost router.
//   - reconnected: the node had no router and found one, either among the
//     routers it already knew of or after re-reading them from the control
//     plane. Neither is a failure of the mesh.
//
// Only a node left with no router at all, after both, reports a failure;
// the caller counts those and exits on too many in a row.
func checkRouterConnection(ctx context.Context, mgr routerAttacher) (stable bool, reconnected bool) {
	have, want := mgr.AttachedRouters(), mgr.WantRouters()
	if have > 0 {
		if have < want {
			logger.Infow("[Monitor] Attached to fewer routers than wanted; attaching to more", "attached", have, "wanted", want)
			mgr.TopUp(ctx)
		}
		mgr.ReconcilePubSub()
		return true, false
	}

	logger.Warn("[Monitor] Disconnected from every router. Attempting to reconnect...")
	if mgr.TopUp(ctx) > 0 {
		return false, true
	}
	logger.Info("[Monitor] No known router admitted this node; re-reading the routers from the control plane")
	if err := mgr.RefreshRouters(ctx); err != nil {
		logger.Warnw("[Monitor] Could not re-read the routers", "error", err)
		return false, false
	}
	if mgr.TopUp(ctx) > 0 {
		return false, true
	}
	return false, false
}

// ReconcilePubSub closes the session with an attached router that delivered
// no mesh events on two checks in a row, so that redialRouter opens a new one
// and pubsub starts over on it: pubsub itself does not try again while the
// connection lasts. It closes one router per call, so a node is not taken off
// every router at once, and each at most once per gossipRedialInterval.
func (n *AgentMeshNode) ReconcilePubSub() int {
	if n.PubSub == nil {
		return 0
	}
	closed := 0
	for _, router := range n.attachedRouters() {
		reason := n.gossipFault(router)
		n.mu.Lock()
		seenBefore := n.gossipSilent[router]
		if reason == "" {
			delete(n.gossipSilent, router)
		} else {
			n.gossipSilent[router] = true
		}
		last, redialed := n.gossipRedialed[router]
		redial := reason != "" && seenBefore && closed == 0 && (!redialed || time.Since(last) >= gossipRedialInterval)
		if redial {
			n.gossipRedialed[router] = time.Now()
		}
		n.mu.Unlock()

		switch {
		case reason == "":
		case redial:
			logger.Warnw("[Monitor] Router delivers no mesh events to this node; closing the session to open a new one", "router", router, "reason", reason)
			gossipRedialsTotal.Inc()
			if err := n.Host.Network().ClosePeer(router); err != nil {
				logger.Warnw("[Monitor] Could not close the session with the router", "router", router, "error", err)
			}
			closed++
		case !seenBefore:
			logger.Infow("[Monitor] Router delivers no mesh events to this node; checking again before closing the session", "router", router, "reason", reason)
		default:
			logger.Warnw("[Monitor] Router still delivers no mesh events to this node; keeping the session for now", "router", router, "reason", reason)
		}
	}
	return closed
}

// gossipFault says why router delivers no mesh events to this node, or ""
// when it does. Events need a stream each way: the router learns of the
// subscription on the one this node opened and sends the events on its own.
// When its own ends, the router also forgets the subscription, and it is told
// again only on a stream this node opens after that.
//
// PubSub.ListPeers does not answer this. It lists the routers whose
// subscription this node knows, and it is wrong both ways: it leaves out a
// router that delivers, once this node's stream was replaced, and it lists
// one that does not, once the router's was.
func (n *AgentMeshNode) gossipFault(router peer.ID) string {
	var sending, receiving bool
	var openedAt time.Time
	for _, c := range n.Host.Network().ConnsToPeer(router) {
		for _, s := range c.GetStreams() {
			if s.Protocol() != pubsub.FloodSubID {
				continue
			}
			if s.Stat().Direction == network.DirInbound {
				receiving = true
				continue
			}
			sending = true
			if s.Stat().Opened.After(openedAt) {
				openedAt = s.Stat().Opened
			}
		}
	}
	n.mu.Lock()
	endedAt := n.gossipEnded[router]
	n.mu.Unlock()
	switch {
	case !sending:
		return "this node has no gossip stream to it"
	case !receiving:
		return "it has no gossip stream to this node"
	case endedAt.After(openedAt):
		return "it reopened its gossip stream and forgot the subscription"
	}
	return ""
}

// recordGossipEnd wraps pubsub's stream handler, which returns when the
// stream ends, to note when a router's last gossip stream to this node did.
func (n *AgentMeshNode) recordGossipEnd(next network.StreamHandler) network.StreamHandler {
	return func(s network.Stream) {
		next(s)
		p := s.Conn().RemotePeer()
		if !n.isCatalogRouter(p) {
			return
		}
		n.mu.Lock()
		n.gossipEnded[p] = time.Now()
		n.mu.Unlock()
	}
}
