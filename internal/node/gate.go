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
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
)

var _ connmgr.ConnectionGater = (*nodeConnGate)(nil)

// nodeConnGate enforces swarm-level AuthN policies
type nodeConnGate struct {
	node *AgentMeshNode
}

// InterceptPeerDial controls who we are allowed to call (Outbound)
func (g *nodeConnGate) InterceptPeerDial(p peer.ID) (allow bool) {
	if g.node != nil && g.node.restoreFrozen.Load() {
		return false
	}
	logger.Debugf("[Gater] InterceptPeerDial for %s", p)
	if g.node.revocations.IsPeerIDBanned(p) {
		logger.Warnf("[Gater] InterceptPeerDial denying %s: in revoked store", p)
		return false
	}
	logger.Debugf("[Gater] InterceptPeerDial allowing %s", p)
	return true
}

// InterceptAddrDial ensures we only dial specific approved networks
func (g *nodeConnGate) InterceptAddrDial(p peer.ID, m multiaddr.Multiaddr) (allow bool) {
	if g.node != nil && g.node.restoreFrozen.Load() {
		return false
	}
	return true
}

// InterceptAccept controls who can call us (Inbound)
func (g *nodeConnGate) InterceptAccept(n network.ConnMultiaddrs) (allow bool) {
	if g.node != nil && g.node.restoreFrozen.Load() {
		return false
	}
	return true // Connection allowed, but InterceptSecured will verify the PeerID
}

// InterceptSecured is called after TLS handshake. This is our Layer 2 Check.
func (g *nodeConnGate) InterceptSecured(dir network.Direction, p peer.ID, n network.ConnMultiaddrs) (allow bool) {
	if g.node != nil && g.node.restoreFrozen.Load() {
		return false
	}
	logger.Debugf("[Gater] InterceptSecured for %s (dir: %v)", p, dir)
	if g.node.revocations.IsPeerIDBanned(p) {
		logger.Warnf("[Gater] InterceptSecured denying %s: in revoked store", p)
		return false
	}
	if g.node.config.FIPS || fipsmode.Active() {
		if err := fipsp2p.ValidateInlinePeerID(p, true); err != nil {
			logger.Warnf("[Gater] InterceptSecured denying %s: %v", p, err)
			return false
		}
	}
	logger.Debugf("[Gater] InterceptSecured allowing %s", p)
	return true
}

// HandleMCPStream is the libp2p stream handler for the MCP protocol.
// It routes the authenticated stream to the appropriate backend service,
// or serves the internal MCP catalog if the TargetService is empty/catalog.
func (n *AgentMeshNode) HandleMCPStream(s network.Stream, reqCtx RequestContext) {
	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()

	tags := reqCtx.StreamTags
	if reqCtx.PeerID != "" && len(tags.PeerIDs) == 0 {
		tags.PeerIDs = []string{reqCtx.PeerID.String()}
	}
	unregister := n.activeStreams.Register(tags, func() {
		streamCancel()
		_ = s.Reset()
	})
	defer unregister()

	// Post-register TOCTOU barrier: if a revocation, HW_TIER_DOWNGRADED, or
	// Stage-0 post-restore freeze landed between AuthMiddleware and Register,
	// terminate immediately.
	if n.restoreFrozen.Load() || n.isTokenCacheTagsRevoked(tags, reqCtx.AuthStartedAt, time.Now()) {
		streamCancel()
		_ = s.Reset()
		return
	}

	// If the TargetService is for a registered local backend, dumb-pipe proxy to it.
	// Restrict the built-in catalog MCP server to an empty target or the explicit
	// system://mesh.catalog target so grants like mcp://* cannot bypass the
	// system://mesh.catalog requirement (R3-S07-05).
	target := reqCtx.Target
	targetType, targetName := api.ParseServiceTarget(target)
	isCatalogTarget := target == "" || (strings.EqualFold(targetType, "system") && targetName == api.CatalogTarget)
	if !isCatalogTarget {
		if n.services == nil {
			logger.Errorf("[MCP] Service registry is not initialized")
			_ = s.Reset()
			return
		}
		// The policy passed on the type the caller named; this stream only
		// carries MCP, so anything else is a type-confusion attempt.
		if t, err := api.ParseServiceType(targetType); err == nil && t == api.ServiceType_SERVICE_TYPE_MCP {
			if svc, ok := n.services.GetTyped(t, targetName); ok {
				if mcpSvc, isMcp := svc.(*MCPService); isMcp {
					reqCtx.OnManifestAlert = n.emitMCPManifestViolation
					mcpSvc.HandleStreamPassThroughContext(streamCtx, s, reqCtx, func() error {
						return n.checkCallerRevoked(reqCtx.PeerID, reqCtx.ActorNode, reqCtx.RevocationIDs)
					})
					return
				}
			}
		}
		logger.Warnf("[MCP] Client requested unknown target service %q, closing stream", truncateForLog(target))
		_ = s.Reset()
		return
	}

	// Target is catalog/internal tools. We spin up an MCP server for these local mesh tools.
	defer func() {
		if err := s.Close(); err != nil {
			logger.Debugf("[MCP] Failed to close MCP stream: %v", err)
		}
	}()

	transport := NewStreamTransport(s)
	ctx := streamCtx
	if !reqCtx.EffectiveExp.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(streamCtx, reqCtx.EffectiveExp)
		defer cancel()
	}
	if err := n.catalogServer().Run(ctx, transport); err != nil {
		logger.Errorf("[MCP] Catalog server error on stream from %s: %v", s.Conn().RemotePeer(), err)
	}
}

// acpStreamHandler is implemented by ACP services that serve raw bidirectional
// /mesh/acp/1.0.0 pass-through streams (command-backed ACPService).
type acpStreamHandler interface {
	HandleStreamPassThrough(s network.Stream, reqCtx RequestContext, checkRevoked func() error)
}

// HandleACPStream routes an authenticated /mesh/acp/1.0.0 stream to the
// matching local ACPService, refusing any non-ACP service type to prevent
// protocol/type confusion.
func (n *AgentMeshNode) HandleACPStream(s network.Stream, reqCtx RequestContext) {
	tags := reqCtx.StreamTags
	if reqCtx.PeerID != "" && len(tags.PeerIDs) == 0 {
		tags.PeerIDs = []string{reqCtx.PeerID.String()}
	}
	unregister := n.activeStreams.Register(tags, func() {
		_ = s.Reset()
	})
	defer unregister()

	// Post-register TOCTOU barrier: if a revocation, HW_TIER_DOWNGRADED, or
	// Stage-0 post-restore freeze landed between AuthMiddleware and Register,
	// terminate immediately.
	if n.restoreFrozen.Load() || n.isTokenCacheTagsRevoked(tags, reqCtx.AuthStartedAt, time.Now()) {
		_ = s.Reset()
		return
	}

	target := reqCtx.Target
	targetType, targetName := api.ParseServiceTarget(target)
	if n.services == nil {
		logger.Errorf("[ACP] Service registry is not initialized")
		_ = s.Reset()
		return
	}
	t, err := api.ParseServiceType(targetType)
	if err != nil || t != api.ServiceType_SERVICE_TYPE_ACP || targetName == "" {
		logger.Warnf("[ACP] Refusing non-ACP target %q from peer %s on %s", truncateForLog(target), reqCtx.PeerID, api.ACPProtocolID)
		_ = s.Reset()
		return
	}
	svc, ok := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_ACP, targetName)
	if !ok {
		logger.Warnf("[ACP] Unknown ACP service %q requested by peer %s", truncateForLog(targetName), reqCtx.PeerID)
		_ = s.Reset()
		return
	}
	handler, ok := svc.(acpStreamHandler)
	if !ok {
		logger.Warnf("[ACP] Registered service %q does not accept /mesh/acp/1.0.0 streams", truncateForLog(targetName))
		_ = s.Reset()
		return
	}
	handler.HandleStreamPassThrough(s, reqCtx, func() error {
		if n.restoreFrozen.Load() {
			return ErrRestoreGateFrozen
		}
		if n.isTokenCacheTagsRevoked(tags, reqCtx.AuthStartedAt, time.Now()) {
			return errors.New("caller credential revoked or downgraded")
		}
		return n.checkCallerRevoked(reqCtx.PeerID, reqCtx.ActorNode, reqCtx.RevocationIDs)
	})
}

func (n *AgentMeshNode) catalogServer() *mcp.Server {
	n.catalogOnce.Do(func() {
		srv := mcp.NewServer(&mcp.Implementation{
			Name:    "agentmesh-node-catalog",
			Version: "0.1.0",
		}, nil)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "list_local_services",
			Description: "List services registered on the local node. Optionally filter by type.",
		}, n.handleListLocalServices)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "get_mesh_info",
			Description: "Get information about the mesh network",
		}, n.handleGetMeshInfoRemote)
		n.catalogMCPServer = srv
	})
	return n.catalogMCPServer
}
func (g *nodeConnGate) InterceptUpgraded(n network.Conn) (allow bool, cc control.DisconnectReason) {
	if g.node != nil && g.node.restoreFrozen.Load() {
		return false, 0
	}
	if (g.node != nil && g.node.config.FIPS) || fipsmode.Active() {
		if err := fipsp2p.ValidatePublicKey(n.RemotePublicKey(), true); err != nil {
			logger.Warnf("[Gater] InterceptUpgraded denying %s: %v", n.RemotePeer(), err)
			return false, 0
		}
	}
	return true, 0
}

// StreamTransport implements the mcp.Transport interface for a libp2p stream.
type StreamTransport struct {
	s network.Stream
	r msgio.ReadCloser
	w msgio.WriteCloser
}

// NewStreamTransport creates a new StreamTransport for the given stream.
func NewStreamTransport(s network.Stream) *StreamTransport {
	return &StreamTransport{
		s: s,
		r: msgio.NewVarintReader(s),
		w: msgio.NewVarintWriter(s),
	}
}

// Send sends a message over the stream.
func (t *StreamTransport) Send(data []byte) error {
	return t.w.WriteMsg(data)
}

// Read reads a message from the stream.
func (t *StreamTransport) Read(ctx context.Context) (jsonrpc.Message, error) {
	msg, err := t.r.ReadMsg()
	if err != nil {
		return nil, err
	}
	defer t.r.ReleaseMsg(msg)

	return jsonrpc.DecodeMessage(msg)
}

// Close closes the stream.
func (t *StreamTransport) Close() error {
	return t.s.Close()
}

// Connect satisfies the mcp.Transport interface. For a stream, it's already connected.
func (t *StreamTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	return t, nil
}

// SessionID satisfies the mcp.Connection interface.
func (t *StreamTransport) SessionID() string {
	return t.s.Conn().RemotePeer().String()
}

// Write writes a message to the stream.
func (t *StreamTransport) Write(ctx context.Context, msg jsonrpc.Message) error {
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return err
	}
	return t.w.WriteMsg(data)
}
