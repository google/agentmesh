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

package controlplane

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	libp2pwebrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	libp2pwebtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
)

// ServiceAnnouncement represents service discovery details retrieved from the mesh.
type ServiceAnnouncement struct {
	ServiceName string
	ServiceType string
	PeerID      string
	Addresses   []string
}

// NodeStatus represents mesh status information for a peer.
type NodeStatus struct {
	PeerID      string
	IsReachable bool
	Addresses   []string
	LastSeen    time.Time
}

// MeshAdapter defines the generic interface for Control Plane operations interacting with the Agent Mesh.
type MeshAdapter interface {
	// PublishEvent constructs, signs, and broadcasts a Control Plane MeshEvent (POLICY_UPDATE, BANNED, KEY_ROTATION).
	PublishEvent(ctx context.Context, eventType api.MeshEvent_Type, peerID string, payload []byte) error

	// DiscoverServices queries active mesh nodes/DHT for services matching a type or pattern.
	DiscoverServices(ctx context.Context, serviceType string) ([]*ServiceAnnouncement, error)

	// GetNodeStatus retrieves node reachability and status from the mesh.
	GetNodeStatus(ctx context.Context, peerID string) (*NodeStatus, error)

	// Close gracefully releases any P2P host resources, streams, and PubSub topics.
	Close() error
}

// NopMeshAdapter provides a no-op implementation used when P2P mesh integration is disabled or in unit tests.
type NopMeshAdapter struct{}

func NewNopMeshAdapter() *NopMeshAdapter {
	return &NopMeshAdapter{}
}

func (n *NopMeshAdapter) PublishEvent(ctx context.Context, eventType api.MeshEvent_Type, peerID string, payload []byte) error {
	logger.Debugw("[NopMeshAdapter] PublishEvent skipped (P2P disabled)", "event", eventType.String(), "peer_id", peerID)
	return nil
}

func (n *NopMeshAdapter) DiscoverServices(ctx context.Context, serviceType string) ([]*ServiceAnnouncement, error) {
	return nil, nil
}

func (n *NopMeshAdapter) GetNodeStatus(ctx context.Context, peerID string) (*NodeStatus, error) {
	return nil, nil
}

func (n *NopMeshAdapter) Close() error {
	return nil
}

// P2PMeshAdapter publishes control plane events on the mesh's gossip topic.
//
// It is the control plane's whole presence on the mesh, and it is one-way:
// events go out so a ban, a key rotation or a policy change reaches routers
// and nodes the moment it happens, and nothing is read back. Every consumer
// still pulls /keys, /info and /policies on its own schedule, so a missed
// event is a delay, never a divergence. Where the adapter runs on a host of
// its own (NewMeshPublisher) that host has no listen address, no DHT, no
// relay and no stream handlers: it can dial routers and nothing can dial it.
type P2PMeshAdapter struct {
	host  host.Host
	topic *pubsub.Topic
	store storage.Store
	mu    sync.Mutex
	// admittedUntil is, per router, when the credential this publisher
	// showed it lapses. A router holds only connections that passed the
	// handshake; the publisher is a member like any other on that point.
	// Its own lock: the disconnect notification that clears it runs while
	// Close holds mu.
	admittedMu    sync.Mutex
	admittedUntil map[peer.ID]time.Time
	// close tears down what NewMeshPublisher built; nil when the host and
	// topic belong to someone else (agentmesh-one's embedded router).
	close func() error
	// sequencer optionally assigns monotonic (quorum_epoch, seq_no, prev_event_hash)
	// to priority revocation events before they are signed and gossiped.
	sequencer func(ctx context.Context, assign func(epoch, seq uint64, prevHash []byte) ([sha256.Size]byte, error)) error
	// rootSigner optionally supplies an external/BFT signer (external KMS/HSM and BFT threshold modes).
	rootSigner RootSigner
	closed     bool
	publishWG  sync.WaitGroup
}

// SetRootSigner configures the RootSigner used to sign publisher credentials
// and gossiped MeshEvents (in external KMS/HSM and BFT threshold modes, avoiding SQL key reads).
func (p *P2PMeshAdapter) SetRootSigner(rs RootSigner) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.rootSigner = rs
	p.mu.Unlock()
}

// SetEventSequencer configures the callback that durably assigns
// (quorum_epoch, seq_no, prev_event_hash) to priority revocation MeshEvents
// before signing and publishing them.
func (p *P2PMeshAdapter) SetEventSequencer(fn func(ctx context.Context, assign func(epoch, seq uint64, prevHash []byte) ([sha256.Size]byte, error)) error) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.sequencer = fn
	p.mu.Unlock()
}

// NewP2PMeshAdapter publishes on an existing host's topic. The caller owns
// both and closes them; Close on the adapter is a no-op.
func NewP2PMeshAdapter(h host.Host, topic *pubsub.Topic, store storage.Store) (*P2PMeshAdapter, error) {
	if h == nil || topic == nil || store == nil {
		return nil, fmt.Errorf("host, topic, and store cannot be nil")
	}
	if topic.String() != api.GossipEvents {
		return nil, fmt.Errorf("topic %q is not the mesh events topic %q", topic.String(), api.GossipEvents)
	}
	return &P2PMeshAdapter{host: h, topic: topic, store: store}, nil
}

// RouterDialTimeout bounds each attempt to reach a leased router.
const RouterDialTimeout = 10 * time.Second

// publisherCredentialTTL is how long the credential the publisher mints for
// itself lasts; it mints a new one when a quarter of that is left.
const publisherCredentialTTL = time.Hour

// DefaultMeshReconnectInterval is how often the publisher re-reads the lease
// table; a router that just enrolled waits at most this long for events. It
// is one query and at most a few dials per tick, so it is kept short.
const DefaultMeshReconnectInterval = 30 * time.Second

// MeshPublisherOption configures optional parameters of NewMeshPublisher.
type MeshPublisherOption func(*meshPublisherConfig)

type meshPublisherConfig struct {
	tlsClientConfig *tls.Config
}

// WithMeshPublisherTLSClientConfig configures the TLS client configuration used
// by the publisher's libp2p WebSocket transport when dialing WSS routers signed
// by a private CA.
func WithMeshPublisherTLSClientConfig(cfg *tls.Config) MeshPublisherOption {
	return func(c *meshPublisherConfig) {
		if cfg != nil {
			c.tlsClientConfig = cfg.Clone()
		}
	}
}

func meshPublisherTransportOptions(tlsCfg *tls.Config) libp2p.Option {
	if tlsCfg == nil {
		return libp2p.DefaultTransports
	}
	return libp2p.ChainOptions(
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(ws.New, ws.WithTLSClientConfig(tlsCfg.Clone())),
		libp2p.Transport(libp2pwebtransport.New),
		libp2p.Transport(libp2pwebrtc.New),
	)
}

// NewMeshPublisher builds the control plane's own publish-only peer and
// keeps it connected to every router holding a lease, re-checking the lease
// table every reconnect. The lease table is all the control plane needs to
// know about the mesh's shape, and it already has it. Close stops the loop
// and the host.
func NewMeshPublisher(ctx context.Context, store storage.Store, reconnect time.Duration, opts ...MeshPublisherOption) (*P2PMeshAdapter, error) {
	return NewMeshPublisherWithFIPS(ctx, store, reconnect, fipsmode.Active(), opts...)
}

// NewMeshPublisherWithFIPS is like NewMeshPublisher with an explicit FIPS
// transport/security/key-gater toggle (also forced on whenever fipsmode.Active()
// is true).
func NewMeshPublisherWithFIPS(ctx context.Context, store storage.Store, reconnect time.Duration, fipsActive bool, opts ...MeshPublisherOption) (*P2PMeshAdapter, error) {
	if store == nil {
		return nil, fmt.Errorf("store cannot be nil")
	}
	if reconnect <= 0 {
		return nil, fmt.Errorf("reconnect interval must be positive, got %s", reconnect)
	}
	var cfg meshPublisherConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	fipsActive = fipsActive || fipsmode.Active()
	var transportOpt libp2p.Option
	if fipsActive {
		transportOpt = fipsp2p.TransportOptionsWithTLS(true, nil, nil, cfg.tlsClientConfig)
	} else {
		transportOpt = meshPublisherTransportOptions(cfg.tlsClientConfig)
	}
	h, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.DisableRelay(),
		libp2p.ConnectionGater(fipsp2p.NewConnGater(fipsActive)),
		transportOpt,
		fipsp2p.SecurityOptions(fipsActive),
	)
	if err != nil {
		return nil, fmt.Errorf("mesh publisher host: %w", err)
	}
	loopCtx, cancel := context.WithCancel(ctx)
	// StrictSign is the default; pinned because routers and nodes key their
	// per-author rate limit on the signed sender.
	ps, err := pubsub.NewGossipSub(loopCtx, h, pubsub.WithMessageSignaturePolicy(pubsub.StrictSign))
	if err != nil {
		cancel()
		_ = h.Close()
		return nil, fmt.Errorf("mesh publisher gossipsub: %w", err)
	}
	topic, err := ps.Join(api.GossipEvents)
	if err != nil {
		cancel()
		_ = h.Close()
		return nil, fmt.Errorf("join %s: %w", api.GossipEvents, err)
	}
	p := &P2PMeshAdapter{host: h, topic: topic, store: store, admittedUntil: map[peer.ID]time.Time{}}
	// A router forgets a peer when its last connection closes.
	h.Network().Notify(&network.NotifyBundle{
		DisconnectedF: func(_ network.Network, c network.Conn) {
			if len(h.Network().ConnsToPeer(c.RemotePeer())) > 0 {
				return
			}
			p.admittedMu.Lock()
			_, wasAdmitted := p.admittedUntil[c.RemotePeer()]
			delete(p.admittedUntil, c.RemotePeer())
			p.admittedMu.Unlock()
			if wasAdmitted {
				logger.Infow("[Mesh] Disconnected from router", "router_peer_id", c.RemotePeer().String())
			}
		},
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.keepRoutersConnected(loopCtx, reconnect)
	}()
	p.close = func() error {
		cancel()
		wg.Wait()
		_ = topic.Close()
		return h.Close()
	}
	logger.Infow("[Mesh] Publishing control plane events", "peer_id", h.ID().String())
	return p, nil
}

func (p *P2PMeshAdapter) admittedAt(router peer.ID) (time.Time, bool) {
	p.admittedMu.Lock()
	defer p.admittedMu.Unlock()
	until, ok := p.admittedUntil[router]
	return until, ok
}

// keepRoutersConnected dials, now and every interval, each leased router the
// host is not connected to. A publish only reaches peers that have announced
// the topic, so connections are kept warm ahead of the events rather than
// made when one is due.
func (p *P2PMeshAdapter) keepRoutersConnected(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		p.connectRouters(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *P2PMeshAdapter) connectRouters(ctx context.Context) {
	routers, err := p.store.GetActiveRouters(ctx)
	if err != nil {
		logger.Warnw("[Mesh] Cannot list routers to publish to", "error", err)
		return
	}
	for _, r := range routers {
		info, err := routerAddrInfo(r)
		if err != nil {
			logger.Warnw("[Mesh] Skipping router lease", "router_peer_id", r.PeerID, "error", err)
			continue
		}
		if p.host.Network().Connectedness(info.ID) != network.Connected {
			dialCtx, cancel := context.WithTimeout(ctx, RouterDialTimeout)
			err = p.host.Connect(dialCtx, info)
			cancel()
			if err != nil {
				logger.Warnw("[Mesh] Router unreachable for event publishing", "router_peer_id", info.ID.String(), "error", err)
				continue
			}
			logger.Infow("[Mesh] Connected to router", "router_peer_id", info.ID.String())
		}
		p.admittedMu.Lock()
		until, admitted := p.admittedUntil[info.ID]
		p.admittedMu.Unlock()
		if admitted && time.Until(until) > publisherCredentialTTL/4 {
			continue
		}
		if err := p.authenticate(ctx, info.ID); err != nil {
			logger.Warnw("[Mesh] Router did not admit the publisher; it will close the connection", "router_peer_id", info.ID.String(), "error", err)
		}
	}
}

// authenticate runs the mesh handshake with a router, presenting a
// credential the control plane mints for its own peer under its signing
// key, as it mints every member's. Without it the router would hold the
// publisher's connection as a stranger's and close it on its deadline, and
// an event published in the gap would reach nobody.
func (p *P2PMeshAdapter) authenticate(ctx context.Context, router peer.ID) error {
	p.mu.Lock()
	rs := p.rootSigner
	store := p.store
	p.mu.Unlock()

	expiry := time.Now().Add(publisherCredentialTTL)
	var (
		biscuit []byte
		err     error
	)
	if rs != nil && rs.Mode() != ModeLocalDev {
		signer, kid, sErr := rs.SignerFor(ctx, PurposeRootBiscuitInfra)
		if sErr != nil {
			return fmt.Errorf("signing key: %w", sErr)
		}
		var kidPtr *uint32
		if kid != 0 {
			kidPtr = &kid
		}
		biscuit, _, err = identity.MintBiscuitTokenWithSigner(signer, kidPtr, jwt.MapClaims{"sub": "control-plane"}, nil, p.host.ID(), expiry, []string{api.RoleControlPlane}, nil, nil, nil, nil)
	} else {
		priv, _, kErr := p.store.GetCurrentKey(ctx)
		if kErr != nil {
			return fmt.Errorf("signing key: %w", kErr)
		}
		biscuit, _, err = identity.MintBiscuitToken(priv, jwt.MapClaims{"sub": "control-plane"}, nil, p.host.ID(), expiry, []string{api.RoleControlPlane}, nil, nil)
	}
	if err != nil {
		return fmt.Errorf("mint credential: %w", err)
	}
	wireBiscuit, err := identity.SealBiscuitForWire(biscuit)
	if err != nil {
		return fmt.Errorf("seal credential: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, RouterDialTimeout)
	defer cancel()
	s, err := p.host.NewStream(ctx, router, api.AuthProtocolID)
	if err != nil {
		return fmt.Errorf("open handshake: %w", err)
	}
	defer func() { _ = s.Close() }()
	_ = s.SetDeadline(time.Now().Add(RouterDialTimeout))
	var localEpoch uint64
	if store != nil {
		if st, sErr := store.GetDirectoryEpochState(ctx); sErr == nil && st != nil {
			localEpoch = st.QuorumEpoch
		} else if sErr != nil && !errors.Is(sErr, storage.ErrNotFound) {
			return fmt.Errorf("load directory epoch for router handshake: %w", sErr)
		}
	}
	frame, err := proto.Marshal(&api.AuthFrame{Biscuit: wireBiscuit, QuorumMinEpoch: localEpoch})
	if err != nil {
		return err
	}
	if err := msgio.NewVarintWriter(s).WriteMsg(frame); err != nil {
		return fmt.Errorf("send credential: %w", err)
	}
	reader := msgio.NewVarintReaderSize(s, 64*1024)
	msg, err := reader.ReadMsg()
	if err != nil {
		return fmt.Errorf("read answer: %w", err)
	}
	defer reader.ReleaseMsg(msg)
	var resp api.AuthResponse
	if err := proto.Unmarshal(msg, &resp); err != nil {
		return fmt.Errorf("decode answer: %w", err)
	}
	if !resp.GetSuccess() {
		return fmt.Errorf("refused: %s", resp.GetError())
	}
	if localEpoch > 0 && resp.GetQuorumMinEpoch() < localEpoch {
		return fmt.Errorf("refused: router quorum_min_epoch %d < local %d", resp.GetQuorumMinEpoch(), localEpoch)
	}
	p.admittedMu.Lock()
	p.admittedUntil[router] = expiry
	p.admittedMu.Unlock()
	logger.Infow("[Mesh] Router admitted the publisher", "router_peer_id", router.String())
	return nil
}

// routerAddrInfo is the dial target for a lease. Routers announce their
// addresses with a trailing /p2p/<id>; the dialer wants the id once and the
// addresses bare, and an address naming a different peer is not this
// router's.
func routerAddrInfo(r storage.RouterLease) (peer.AddrInfo, error) {
	pid, err := peer.Decode(r.PeerID)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("invalid peer ID: %w", err)
	}
	info := peer.AddrInfo{ID: pid}
	for _, s := range r.Addresses {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			continue
		}
		addr, id := peer.SplitAddr(ma)
		if addr == nil || (id != "" && id != pid) {
			continue
		}
		info.Addrs = append(info.Addrs, addr)
	}
	if len(info.Addrs) == 0 {
		return peer.AddrInfo{}, fmt.Errorf("no dialable address in %v", r.Addresses)
	}
	return info, nil
}

func (p *P2PMeshAdapter) PublishEvent(ctx context.Context, eventType api.MeshEvent_Type, peerID string, payload []byte) error {
	// Snapshot mutable adapter fields under p.mu without holding the mutex across
	// external KMS/HSM or BFT threshold signing, SQL CAS retries, or GossipSub I/O so
	// authenticate/SetRootSigner/Close are never stalled by a slow quorum round.
	p.mu.Lock()
	if p.closed || p.topic == nil {
		p.mu.Unlock()
		return errors.New("mesh publisher topic is nil or closed")
	}
	rs := p.rootSigner
	store := p.store
	sequencer := p.sequencer
	topic := p.topic
	p.publishWG.Add(1)
	p.mu.Unlock()
	defer p.publishWG.Done()

	signCtx := ctx
	var cancelSign context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		signCtx, cancelSign = context.WithTimeout(ctx, RouterDialTimeout)
		defer cancelSign()
	}

	var (
		signer       stdcrypto.Signer
		signingKeyID uint32
	)
	if rs != nil && rs.Mode() != ModeLocalDev {
		if eventType == api.MeshEvent_KEY_ROTATION {
			return errors.New("KEY_ROTATION events in external/BFT mode must be published via signed /keys v2 or an explicit retiring-key signer")
		}
		s, kid, err := rs.SignerFor(signCtx, PurposeMeshEvent)
		if err != nil {
			return fmt.Errorf("failed to retrieve signing key for event publishing: %w", err)
		}
		signer = s
		signingKeyID = kid
	} else if store != nil {
		key, err := signingKeyFor(signCtx, store, eventType, payload)
		if err != nil {
			return fmt.Errorf("failed to retrieve signing key for event publishing: %w", err)
		}
		if len(key) > 0 {
			signer = key
		}
	}

	var canonical string
	var targetPID peer.ID
	// Events can have an empty peer ID.
	if peerID != "" {
		pID, err := peer.Decode(peerID)
		if err != nil {
			return fmt.Errorf("invalid peer ID %q: %w", peerID, err)
		}
		targetPID = pID
		canonical = pID.String()
	}

	event := &api.MeshEvent{
		Type:      eventType,
		PeerId:    canonical,
		EventTime: timestamppb.Now(),
	}
	switch eventType {
	case api.MeshEvent_HW_KEY_REVOKED:
		event.RevokedHwKeyHash = payload
	case api.MeshEvent_HW_TIER_DOWNGRADED:
		if len(payload) == 4 {
			event.DowngradedHwTier = api.HardwareTier(binary.BigEndian.Uint32(payload))
		}
	case api.MeshEvent_SUBJECT_REVOKED, api.MeshEvent_BISCUIT_REVOKED:
		event.RevocationDigest = payload
	case api.MeshEvent_INTERMEDIATE_REVOKED:
		if len(payload) != 4 {
			return fmt.Errorf("INTERMEDIATE_REVOKED payload must be 4 big-endian bytes, got %d", len(payload))
		}
		event.RevokedIntermediateKeyId = binary.BigEndian.Uint32(payload)
	default:
		event.NewPublicKey = payload
	}

	if sequencer != nil && api.IsPriorityRevocationEvent(eventType) {
		// Refresh EventTime and clear any prior signature on each CAS attempt.
		if err := sequencer(signCtx, func(epoch, seq uint64, prevHash []byte) ([sha256.Size]byte, error) {
			event.QuorumEpoch = epoch
			event.SeqNo = seq
			event.PrevEventHash = prevHash
			event.EventTime = timestamppb.Now()
			event.Signature = nil
			if signer != nil {
				if err := api.SignMeshEvent(event, signingKeyID, signer, event.EventTime.AsTime()); err != nil {
					return [sha256.Size]byte{}, fmt.Errorf("failed to sign mesh event: %w", err)
				}
			}
			return api.MeshEventHash(event)
		}); err != nil {
			return fmt.Errorf("failed to sequence mesh event: %w", err)
		}
	} else if signer != nil {
		if err := api.SignMeshEvent(event, signingKeyID, signer, event.EventTime.AsTime()); err != nil {
			return fmt.Errorf("failed to sign mesh event: %w", err)
		}
	}

	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal signed mesh event: %w", err)
	}

	if err := topic.Publish(signCtx, data); err != nil {
		return fmt.Errorf("failed to publish mesh event to topic %s: %w", api.GossipEvents, err)
	}

	// If a router we were connected to was banned, sever its publisher
	// connection immediately so no subsequent events or credentials go to it.
	if eventType == api.MeshEvent_BANNED && targetPID != "" && p.host != nil {
		p.admittedMu.Lock()
		delete(p.admittedUntil, targetPID)
		p.admittedMu.Unlock()
		if p.host.Network().Connectedness(targetPID) == network.Connected {
			_ = p.host.Network().ClosePeer(targetPID)
		}
	}

	logger.Infow("[P2PMeshAdapter] Published MeshEvent", "event", eventType.String(), "topic", api.GossipEvents, "peer_id", peerID)
	return nil
}

// signingKeyFor picks the key receivers can verify with. A KEY_ROTATION
// announces newPub, which nobody trusts yet, so it is signed by the key just
// retired into its grace period (the one with the latest expiration that is
// not newPub); every other event is signed by the current key.
func (p *P2PMeshAdapter) signingKeyFor(ctx context.Context, eventType api.MeshEvent_Type, newPub []byte) (ed25519.PrivateKey, error) {
	p.mu.Lock()
	store := p.store
	p.mu.Unlock()
	return signingKeyFor(ctx, store, eventType, newPub)
}

func signingKeyFor(ctx context.Context, store storage.Store, eventType api.MeshEvent_Type, newPub []byte) (ed25519.PrivateKey, error) {
	if eventType != api.MeshEvent_KEY_ROTATION {
		key, _, err := store.GetCurrentKey(ctx)
		return key, err
	}
	pairs, err := store.GetAllValidKeys(ctx)
	if err != nil {
		return nil, err
	}
	var retiring *storage.KeyPair
	for i := range pairs {
		kp := &pairs[i]
		if kp.Expiration.IsZero() || bytes.Equal(kp.Public, newPub) {
			continue
		}
		if retiring == nil || kp.Expiration.After(retiring.Expiration) {
			retiring = kp
		}
	}
	if retiring == nil {
		// First key ever: there is no previous key and nobody to convince.
		key, _, err := store.GetCurrentKey(ctx)
		return key, err
	}
	return retiring.Private, nil
}

func (p *P2PMeshAdapter) DiscoverServices(ctx context.Context, serviceType string) ([]*ServiceAnnouncement, error) {
	return nil, nil
}

func (p *P2PMeshAdapter) GetNodeStatus(ctx context.Context, peerID string) (*NodeStatus, error) {
	return nil, nil
}

func (p *P2PMeshAdapter) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	p.publishWG.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.close == nil {
		return nil
	}
	return p.close()
}
