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
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/fipsmode"
	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/p2plimits"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/revocation"
	"github.com/google/agentmesh/internal/tlsconfig"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	coreconnmgr "github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var logger = golog.Logger("agentmesh-router")

// DefaultLowWaterMark is the low watermark for a high one: TrimShare below
// it, so a trim sheds that share of the connections and no more.
func DefaultLowWaterMark(highWaterMark int) int {
	return max(1, int(float64(highWaterMark)*(1-TrimShare)))
}

const (
	DefaultHighWaterMark = 4000
	// TrimShare is the share of its connections a router sheds when it
	// crosses the high watermark: the low watermark it trims down to is
	// the high one less this. libp2p's own default trims from 4000 to 1000,
	// which on a hub whose every connection is a member session is most
	// of the mesh at once.
	TrimShare       = 0.15
	ConnGracePeriod = 1 * time.Minute
	// federationTag keeps a peer router's connection out of a trim: losing
	// it splits the DHT, losing a member's does not.
	federationTag = "agentmesh-federation"
	// memberTag marks the connection of a peer that authenticated; a trim
	// orders by tag value, lowest first, so the untagged go before members.
	memberTag      = "agentmesh-member"
	memberTagValue = 100
)

var _ coreconnmgr.ConnectionGater = (*routerConnGate)(nil)

type routerConnGate struct {
	r *Router
}

func (g *routerConnGate) InterceptPeerDial(p peer.ID) bool {
	return !g.r.IsPeerBanned(p)
}

func (g *routerConnGate) InterceptAddrDial(peer.ID, multiaddr.Multiaddr) bool {
	return true
}

func (g *routerConnGate) InterceptAccept(network.ConnMultiaddrs) bool {
	return true
}

func (g *routerConnGate) InterceptSecured(_ network.Direction, p peer.ID, _ network.ConnMultiaddrs) bool {
	if g.r.IsPeerBanned(p) {
		return false
	}
	if g.r.fipsActive() {
		if err := fipsp2p.ValidateInlinePeerID(p, true); err != nil {
			logger.Warnf("[Gater] Rejecting peer %s: %v", p, err)
			return false
		}
	}
	return true
}

func (g *routerConnGate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	if g.r.fipsActive() {
		if err := fipsp2p.ValidatePublicKey(c.RemotePublicKey(), true); err != nil {
			logger.Warnf("[Gater] Rejecting peer %s: %v", c.RemotePeer(), err)
			return false, 0
		}
	}
	return true, 0
}

type relayACL struct {
	r *Router
}

func (a *relayACL) AllowReserve(p peer.ID, addr multiaddr.Multiaddr) bool {
	if a.r.IsPeerBanned(p) {
		logger.Debugf("[Relay] Rejecting reservation for %s: peer is banned", p)
		return false
	}
	ok := a.r.isPeerAuthenticated(p)
	if !ok {
		logger.Debugf("[Relay] Rejecting reservation for %s: not authenticated", p)
		return false
	}
	a.r.recordReservation(p)
	return true
}

// recordReservation puts the addresses p is reached at through this router
// in the peerstore, so a DHT lookup for p that reaches this router gets
// them. A member tells its other routers about its reservations through
// identify, but not the router it reserved with: identify ran before the
// reservation, and a member may listen on nothing else. The entries last
// as long as the reservation, which the member renews through here;
// identify, which rewrites a peer's connected-TTL addresses whenever the
// peer announces new ones, leaves that TTL alone. forgetPeer drops them.
func (r *Router) recordReservation(p peer.ID) {
	if r.Host == nil {
		return
	}
	r.Host.Peerstore().AddAddrs(p, r.circuitAddrs(), r.reservationTTL())
}

// reservationTTL is the relay's reservation lifetime, which the recorded
// circuit addresses share.
func (r *Router) reservationTTL() time.Duration {
	return relay.DefaultResources().ReservationTTL
}

func (a *relayACL) AllowConnect(src peer.ID, srcAddr multiaddr.Multiaddr, dest peer.ID) bool {
	if a.r.IsPeerBanned(src) {
		logger.Debugf("[Relay] Rejecting connect from %s to %s: src is banned", src, dest)
		return false
	}
	if a.r.IsPeerBanned(dest) {
		logger.Debugf("[Relay] Rejecting connect from %s to %s: dest is banned", src, dest)
		return false
	}
	// Both ends must have authenticated: every node authenticates to the
	// router on connect, so a source that has not is not a mesh member.
	if !a.r.isPeerAuthenticated(src) {
		logger.Debugf("[Relay] Rejecting connect from %s to %s: src not authenticated", src, dest)
		return false
	}
	ok := a.r.isPeerAuthenticated(dest)
	if !ok {
		logger.Debugf("[Relay] Rejecting connect from %s to %s: dest not authenticated", src, dest)
	}
	return ok
}

// isPeerAuthenticated reports whether p completed the auth handshake and its
// verified biscuit has not lapsed since.
func (r *Router) isPeerAuthenticated(p peer.ID) bool {
	v, ok := r.authenticatedPeers.Load(p)
	if !ok {
		return false
	}
	switch exp := v.(type) {
	case time.Time:
		if !time.Now().Before(exp) {
			if _, loaded := r.authenticatedPeers.LoadAndDelete(p); loaded {
				admissionsLapsedTotal.Inc()
				logger.Infof("[AuthN] Peer %s admission lapsed: credential expired at %s", p, exp.UTC().Format(time.RFC3339))
			}
			r.forgetPeer(p)
			return false
		}
		return true
	case bool:
		return exp
	default:
		return false
	}
}

// activeAuthenticatedPeerCount returns the number of entries in
// authenticatedPeers whose admission has not lapsed as of now.
func (r *Router) activeAuthenticatedPeerCount(now time.Time) int {
	n := 0
	r.authenticatedPeers.Range(func(_, v any) bool {
		switch exp := v.(type) {
		case time.Time:
			if now.Before(exp) {
				n++
			}
		case bool:
			if exp {
				n++
			}
		}
		return true
	})
	return n
}

// admitPeer records that p proved membership until expiry and tags its
// connection for the connection manager: a trim takes the lowest tag
// first, so connections that never authenticated go before members.
func (r *Router) admitPeer(p peer.ID, expiry time.Time) {
	r.authenticatedPeers.Store(p, expiry)
	if r.Host != nil {
		r.Host.ConnManager().TagPeer(p, memberTag, memberTagValue)
	}
}

// memberCredential is a verified credential, the key that verified it, and its
// extracted revocation tags for synchronous eviction across all revocation types.
type memberCredential struct {
	biscuit        *biscuit.Biscuit
	rawBiscuit     []byte
	key            stdcrypto.PublicKey
	tier1Scope     *api.IssuerScopeConstraints
	rootKeyID      uint32
	hasRootKeyID   bool
	peerIDs        []string
	subjectDigests [][sha256.Size]byte
	hwKeyHashes    [][sha256.Size]byte
}

// forgetPeer is the reverse of admitPeer, and drops the circuit addresses
// recordReservation put in the peerstore: the relay drops the reservation
// with the connection.
func (r *Router) forgetPeer(p peer.ID) {
	r.authenticatedPeers.Delete(p)
	r.credentials.Delete(p)
	if r.Host != nil {
		r.Host.ConnManager().UntagPeer(p, memberTag)
		r.Host.Peerstore().UpdateAddrs(p, r.reservationTTL(), 0)
	}
	if r.DHT != nil {
		r.DHT.RoutingTable().RemovePeer(p)
	}
}

// connectionClosed forgets a peer once its last connection to the router
// closes, and logs it when the peer had authenticated.
func (r *Router) connectionClosed(c network.Conn) {
	p := c.RemotePeer()
	if len(r.Host.Network().ConnsToPeer(p)) != 0 {
		return
	}
	// Each closed connection notifies from its own goroutine; only the first logs.
	if _, authenticated := r.authenticatedPeers.LoadAndDelete(p); authenticated {
		logger.Infof("[AuthN] Peer %s disconnected: its last connection closed after %s",
			p, time.Since(c.Stat().Opened).Round(time.Second))
	}
	r.forgetPeer(p)
}

// AdmittedUntil reports when this router's admission of p lapses: the
// expiry of the biscuit p last presented on the auth handshake. A peer that
// never authenticated, or whose admission has lapsed, is not admitted.
func (r *Router) AdmittedUntil(p peer.ID) (until time.Time, admitted bool) {
	v, ok := r.authenticatedPeers.Load(p)
	if !ok {
		return time.Time{}, false
	}
	exp, isTime := v.(time.Time)
	return exp, isTime && time.Now().Before(exp)
}

// credential is the router's own mesh identity as the control plane issued
// it. issuedUnder is the trusted key set at issuance: a trusted key outside
// it is a rotation the biscuit predates, so the biscuit must be refreshed
// before that key's predecessor leaves its grace period. It is nil until the
// first /keys sync after enrollment pins it, since enrollment hands out one
// key and the sync learns the rest.
type credential struct {
	biscuit       []byte
	sealedBiscuit []byte
	sealedForRaw  []byte
	expiration    time.Time
	issuedUnder   []ed25519.PublicKey
}

// getSealedBiscuit returns a cryptographically sealed copy of this router's
// Biscuit for P2P wire handshakes and ingress forwarding, caching the sealed
// bytes per raw credential so remote peers cannot attenuate router credentials
// offline while keeping the raw Biscuit available for control-plane /refresh.
func (r *Router) getSealedBiscuit() []byte {
	r.keysMu.RLock()
	raw := r.credential.biscuit
	if len(raw) == 0 {
		r.keysMu.RUnlock()
		return nil
	}
	if len(r.credential.sealedBiscuit) > 0 && bytes.Equal(r.credential.sealedForRaw, raw) {
		sealed := r.credential.sealedBiscuit
		r.keysMu.RUnlock()
		return sealed
	}
	rawCopy := append([]byte(nil), raw...)
	r.keysMu.RUnlock()

	sealed, err := identity.SealBiscuitForWire(rawCopy)
	if err != nil {
		if errors.Is(err, identity.ErrNotABiscuit) {
			return rawCopy
		}
		logger.Errorf("[AuthN] Failed to seal router credential for wire transmission: %v", err)
		return nil
	}
	r.keysMu.Lock()
	if bytes.Equal(r.credential.biscuit, rawCopy) {
		r.credential.sealedForRaw = rawCopy
		r.credential.sealedBiscuit = sealed
	}
	r.keysMu.Unlock()
	return sealed
}

// newCredential builds the router's credential; an unset expire_time is an
// expired credential, so a control plane that sent none forces a refresh.
func newCredential(biscuit []byte, expireTime *timestamppb.Timestamp, issuedUnder []ed25519.PublicKey) credential {
	var expiration time.Time
	if expireTime != nil {
		expiration = expireTime.AsTime()
	}
	return credential{
		biscuit:     biscuit,
		expiration:  expiration,
		issuedUnder: append([]ed25519.PublicKey(nil), issuedUnder...),
	}
}

// pin records trusted as the issuance set of a biscuit that has none yet.
func (c *credential) pin(trusted []ed25519.PublicKey) {
	if len(c.biscuit) > 0 && c.issuedUnder == nil {
		c.issuedUnder = append([]ed25519.PublicKey(nil), trusted...)
	}
}

// predatesRotation reports whether trusted holds a key unknown at issuance.
func (c credential) predatesRotation(trusted []ed25519.PublicKey) bool {
	return len(c.biscuit) > 0 && c.issuedUnder != nil && !subsetOf(trusted, c.issuedUnder)
}

func subsetOf(keys, set []ed25519.PublicKey) bool {
	for _, key := range keys {
		known := false
		for _, candidate := range set {
			if key.Equal(candidate) {
				known = true
				break
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// Router represents a libp2p bootstrap/relay node.
type Router struct {
	config             Options
	Host               host.Host
	DHT                *dht.IpfsDHT
	PubSub             *pubsub.PubSub
	EventTopic         *pubsub.Topic
	RevocationTopic    *pubsub.Topic
	authenticatedPeers sync.Map
	// credentials is the credential each admitted member presented, as
	// memberCredential, for what the directory checks against it.
	credentials sync.Map
	// policy is the mesh policy as the control plane renders it
	// (PolicyConfigGetResponse.datalog_rules), what a member's credential is
	// evaluated with besides its own facts; nil until the first sync.
	policy atomic.Pointer[meshPolicy]
	// directory is how the mesh keeps its directory, read from /info at
	// start (syncDirectory); records is the records this router holds.
	directory api.DirectorySettings
	records   *recordStore
	// rosterMu guards the verified /info stratum roster and epoch salt used
	// for Stratum-0 committee selection and Stratum-1 DHT exclusion.
	rosterMu            sync.RWMutex
	seenSignedInfo      bool
	infoHydrated        bool
	lastInfoSignTime    time.Time
	quorumEpoch         uint64
	quorumMinEpoch      atomic.Uint64
	kademliaEpochSalt   []byte
	routerRoster        map[peer.ID]*api.RouterInfo
	stratum0Roster      []*api.RouterInfo
	edgeRouters         map[peer.ID]bool
	activePartitionCert *api.PartitionSubEpochCert
	partitionCertChain  []*api.PartitionSubEpochCert
	partitionBaseSalt   []byte
	partitionAnchorTime time.Time
	// catchingUp suppresses issuing signed placement receipts and directory
	// answers during cold-boot replay until catchUpUntil elapses and
	// syncRevocations completes.
	catchingUp        atomic.Bool
	revocationsSynced atomic.Bool
	catchUpUntil      atomic.Int64 // unix nano; 0 when no TTL wait is active
	watermarkMu       sync.Mutex
	latestWatermarks  map[uint64]*api.EventWatermarkReceipt
	// peerRouters is the other routers of the mesh, as /info lists them or as
	// a handshake proved them: held whatever the load and never sent away.
	peerRouters sync.Map
	// gated is the host the DHT, gossip and the directory run on: it serves
	// and reaches authenticated peers only (authGate).
	gated *authGate
	// listedRouters is the peer routers the control plane listed on the
	// last federation pass (*[]peer.AddrInfo), for ensureFederated.
	listedRouters  atomic.Value
	lastFederation atomic.Int64
	federateMu     sync.Mutex
	// handshakeLimiter bounds /mesh/auth attempts per peer; any internet peer
	// can open those streams.
	handshakeLimiter *ratelimit.PeerRateLimiter

	// docMissCache briefly negative-caches missing peer IDs on unauthenticated
	// /ingress/<peer_id>/<doc> lookups to bound DHT fanout amplification.
	docMissMu    sync.Mutex
	docMissCache map[peer.ID]time.Time

	// svcMissCache briefly negative-caches missing (peer, service key) pairs on
	// /ingress/<peer_id>/<type>/<name> lookups to bound peer-router fanout.
	svcMissMu    sync.Mutex
	svcMissCache map[svcMissKey]time.Time

	// seenMeshEvents deduplicates replayed signed control-plane GossipSub events
	// at the handler layer across 2*meshEventFreshness so replays cannot trigger
	// repeated control-plane sync passes or re-apply stale bans.
	seenMeshEventsMu sync.Mutex
	seenMeshEvents   map[string]time.Time

	// banOrderMu guards per-peer ban event watermarks and unban reconciliation
	// timestamps so a replayed BANNED event cannot undo a newer unban.
	banOrderMu       sync.Mutex
	lastBanEventTime map[peer.ID]time.Time
	unbannedAt       map[peer.ID]time.Time

	// eventSyncFloor is the minimum interval between consecutive event-triggered
	// control-plane sync passes (defaults to defaultEventSyncFloor when <= 0).
	eventSyncFloor time.Duration

	// trustedPublicKeys is what the control plane signs with now, the set
	// every peer credential is verified against; credential is this
	// router's own. Both are guarded by keysMu.
	trustedPublicKeys     []ed25519.PublicKey
	trustedTier0Keys      map[uint32]stdcrypto.PublicKey
	intermediateCerts     map[uint32]*api.IntermediateIssuerCert
	lastKeysEpoch         uint64
	trustedThirdPartyKeys []*api.ThirdPartyVerifierKey
	credential            credential
	keysMu                sync.RWMutex
	hwPoPNonceOnce        sync.Once
	hwPoPNonceCache       *identity.HWPoPNonceCache
	enrollMu              sync.Mutex
	privKey               crypto.PrivKey
	// refreshMu serializes credential issuance: the control plane redeems
	// only the last biscuit it issued.
	refreshMu sync.Mutex

	// syncTrigger asks the control plane sync loop for a pass now; a mesh
	// event sends on it.
	syncTrigger chan struct{}

	// Control contexts
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	isReady  atomic.Bool
	shutdown atomic.Bool

	metricsServer *http.Server
	metricsAddr   net.Addr

	cpTLSConfig *tls.Config
	cpTransport *http.Transport

	ingressServer       *http.Server
	ingressAddr         net.Addr
	ingressLimiter      *ratelimit.PeerRateLimiter
	ingressTransportsMu sync.Mutex
	ingressTransports   []*http.Transport

	revocations             revocation.Store
	revocationStrikes       revocation.StrikeTracker
	revPushMu               sync.Mutex
	revPushClosed           bool
	revPushInFlight         map[string]int
	revPushSemOnce          sync.Once
	revPushSem              chan struct{}
	revReplayOnce           sync.Once
	revReplayLimiter        *ratelimit.PeerRateLimiter
	revUnknownKeySyncMu     sync.Mutex
	lastUnknownKeySync      time.Time
	revSyncMu               sync.Mutex
	hasRevocationsWatermark bool
	lastRevocationsSignTime time.Time
	lastRevocationsEpoch    uint64
	lastRevocationsHeadSeq  uint64

	// identityLoggedAt is when the "Router Online" line was last written.
	identityLoggedAt atomic.Pointer[time.Time]
	// leasedAddrs is the address list of the last accepted lease, joined.
	leasedAddrs atomic.Pointer[string]
	// resolvedExternalAddrs are the router's own addresses found in its
	// /dnsaddr --external-addr entries at the last lookup.
	resolvedExternalAddrs atomic.Pointer[[]multiaddr.Multiaddr]
	// externalAddrLookupFailures counts the /dnsaddr lookups that failed
	// since the last one that answered.
	externalAddrLookupFailures atomic.Int32
	authFailureLog             perPeerLogLimiter
}

// NewRouter initializes the router.
func NewRouter(ctx context.Context, config Options) (*Router, error) {
	config.Default()
	if err := config.Validate(); err != nil {
		return nil, err
	}

	cpTLSConfig, err := tlsconfig.ClientTLSConfig(config.CACertPath)
	if err != nil {
		return nil, err
	}
	cpTransport := cpclient.NewBaseTransport(cpTLSConfig)

	ctx, cancel := context.WithCancel(ctx)

	handshakeLimiter, err := ratelimit.NewPeerRateLimiter(handshakeLimiterSize)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create handshake rate limiter: %w", err)
	}
	ingressLimiter, err := ratelimit.NewPeerRateLimiterWithRate(handshakeLimiterSize, ingressRateLimitPerIP, ingressRateBurstPerIP)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create ingress rate limiter: %w", err)
	}

	return &Router{
		config:           config,
		cpTLSConfig:      cpTLSConfig,
		cpTransport:      cpTransport,
		ctx:              ctx,
		cancel:           cancel,
		handshakeLimiter: handshakeLimiter,
		ingressLimiter:   ingressLimiter,
		syncTrigger:      make(chan struct{}, 1),
	}, nil
}

func (r *Router) fipsActive() bool {
	return r.config.FIPS || fipsmode.Active()
}

// transportOptions selects FIPS-hardened transports (TCP, QUIC, WebSocket over
// libp2p TLS 1.3; no WebRTC or WebTransport) when FIPS mode is active, or
// mirrors libp2p.DefaultTransports otherwise, attaching HTTPFallbackHandler
// to the WebSocket transport in single-port mode.
func (r *Router) transportOptions() libp2p.Option {
	return fipsp2p.TransportOptionsWithTLS(r.fipsActive(), r.config.HTTPFallbackHandler, r.config.HTTPFallbackTLSConfig, r.cpTLSConfig)
}

// Start performs enrollment, syncs keys, launches libp2p host, and starts tasks.
func (r *Router) Start() (retErr error) {
	defer func() {
		if retErr != nil {
			_ = r.Close()
		}
	}()

	// The operator listener comes up first so /healthz answers while
	// enrollment is still in flight; /readyz turns 200 at the end.
	if r.config.MetricsAddr != "" {
		if err := r.serveMetrics(r.config.MetricsAddr); err != nil {
			return fmt.Errorf("failed to start metrics listener: %w", err)
		}
	}

	// 1. Load or Generate persistent identity key
	priv, err := getOrGeneratePeerKey(r.config.KeysDBPath)
	if err != nil {
		return fmt.Errorf("failed to load/generate peer identity: %w", err)
	}
	if err := fipsp2p.ValidatePrivateKey(priv, r.fipsActive()); err != nil {
		return err
	}
	if r.config.Stratum != api.NetworkStratum_NETWORK_STRATUM_UNSPECIFIED && priv.Type() != crypto.Ed25519 {
		return fmt.Errorf("stratified directory mode requires an Ed25519 peer identity key (got %v)", priv.Type())
	}
	r.privKey = priv

	peerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return err
	}

	if err := r.enrollWithTokens(peerID); err != nil {
		if strings.Contains(err.Error(), "no enrollment token available") {
			logger.Warn("Router started without OIDCToken or BootstrapToken. Enrollment bypassed. Expecting local keys sync.")
		} else {
			return err
		}
	}

	// 3. Open directory WAL (if configured) BEFORE syncDirectory so persisted
	// /info watermarks reject stale replayed /info responses on the first poll.
	var (
		walStore    *recordStore
		walHadState bool
	)
	defer func() {
		// Once walStore is assigned to r.records, the outer r.Close() defer
		// owns closing it strictly after closing r.Host and waiting on r.wg.
		if walStore != nil && r.records != walStore {
			_ = walStore.close()
		}
	}()
	if r.config.DirectoryWALPath != "" {
		rs, hadState, walErr := newRecordStoreWithWAL(r.directorySettings().RecordTTL, r.config.DirectoryWALPath, time.Now())
		if walErr != nil {
			return walErr
		}
		walStore = rs
		walHadState = hadState
		// Stay in CATCHING_UP on every start until revocations sync finishes;
		// on cold boot without durable state, also wait RecordTTL so missing
		// prior receipts cannot trigger false-positive RECORD_OMISSION proofs.
		r.catchingUp.Store(true)
		if hadState {
			if ep, seq, h, ok := rs.loadRevocationHead(); ok {
				if err := r.revocations.RecordRevocationHead(ep, seq, h); err != nil {
					logger.Warnf("[Directory] Failed to restore revocation head from WAL: %v", err)
				}
			}
			if st, ep, ok := rs.loadInfoWatermark(); ok {
				r.rosterMu.Lock()
				r.seenSignedInfo = true
				r.lastInfoSignTime = st
				r.quorumEpoch = ep
				r.rosterMu.Unlock()
				if ep > 0 {
					r.AdvanceQuorumMinEpoch(ep)
				}
			}
		}
	}

	// 4. Initial Keys & Directory Sync
	if err := r.syncKeys(); err != nil {
		return fmt.Errorf("failed initial keys sync: %w", err)
	}
	if err := r.syncDirectory(); err != nil {
		return err
	}
	if r.isStratifiedMode() && r.privKey != nil && r.privKey.Type() != crypto.Ed25519 {
		return fmt.Errorf("stratified directory mode requires an Ed25519 peer identity key (got %v)", r.privKey.Type())
	}

	// 4. Initialize libp2p host
	cm, err := connmgr.NewConnManager(r.config.LowWaterMark, r.config.HighWaterMark, connmgr.WithGracePeriod(ConnGracePeriod))
	if err != nil {
		return fmt.Errorf("failed to create connection manager: %w", err)
	}

	p2pOpts := []libp2p.Option{
		libp2p.Identity(r.privKey),
		r.transportOptions(),
		libp2p.ListenAddrStrings(r.config.ListenAddrs...),
		// TLS first: Go peers and the Node/Python SDKs land on it. In FIPS
		// 140-3 mode, Noise is disabled completely so only libp2p TLS 1.3 is
		// negotiated.
		fipsp2p.SecurityOptions(r.fipsActive()),
		libp2p.ConnectionManager(cm),
		libp2p.ConnectionGater(&routerConnGate{r: r}),
		libp2p.EnableAutoNATv2(),
		libp2p.EnableNATService(),
		libp2p.AddrsFactory(func(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
			var filtered []multiaddr.Multiaddr
			for _, addr := range addrs {
				if isLinkLocal(addr) {
					continue
				}
				if !r.config.AllowLoopback && isLoopbackOrLinkLocal(addr) {
					continue
				}
				filtered = append(filtered, addr)
			}
			return filtered
		}),
	}

	// Every refusal the resource manager makes is counted and logged with
	// its source; a refused dialer only sees its connection close before TLS.
	mgr, err := p2plimits.New(hubLimits(r.config.HighWaterMark, r.config.ConnsPerSourceIP, r.config.RelayMaxCircuits), r.config.ConnsPerSourceIP, inboundRefusedTotal, logger.Warnf, rcmgr.WithMetrics(countStreamRefusals()))
	if err != nil {
		return fmt.Errorf("failed to create resource manager: %w", err)
	}
	p2pOpts = append(p2pOpts, libp2p.ResourceManager(mgr))

	hostNode, err := libp2p.New(p2pOpts...)
	if err != nil {
		return err
	}
	r.Host = hostNode
	// The DHT, gossip and the directory serve, and are served by,
	// authenticated peers only.
	gated := &authGate{Host: hostNode, r: r}
	r.gated = gated

	// Setup DHT
	kadDHT, err := dht.New(gated, r.dhtOptions()...)
	if err != nil {
		return err
	}
	r.DHT = kadDHT
	dirTTL := r.directorySettings().RecordTTL
	if walStore != nil {
		walStore.setTTL(dirTTL)
		r.records = walStore
		if !walHadState {
			r.catchUpUntil.Store(time.Now().Add(dirTTL).UnixNano())
		}
		// Persist any /info watermark learned during pre-host syncDirectory.
		r.rosterMu.RLock()
		seen := r.seenSignedInfo
		lastST := r.lastInfoSignTime
		lastEp := r.quorumEpoch
		r.rosterMu.RUnlock()
		if seen {
			if err := walStore.saveInfoWatermark(lastST, lastEp); err != nil {
				logger.Warnf("[Directory] Failed to persist /info watermark to WAL: %v", err)
			}
		}
		// Prune only expired/invalid/revoked records (never policy-derived
		// publish grants, since syncPolicy runs asynchronously after Start).
		if err := r.pruneRevokedDirectoryRecords(nil); err != nil {
			r.handleDirectoryWALErr("startup directory revocation prune", err)
		}
	} else {
		r.records = newRecordStore(dirTTL)
	}

	if err = kadDHT.Bootstrap(r.ctx); err != nil {
		return err
	}

	// Setup Relay. Its counters (reservations, circuits, refusals by
	// status) go to the default registry the metrics listener serves.
	_, err = relay.New(hostNode, relay.WithACL(&relayACL{r: r}),
		relay.WithResources(relayResources(r.config.RelayMaxReservations, r.config.RelayMaxCircuits, r.config.ConnsPerSourceIP)),
		relay.WithLimit(relayLimit(r.config.RelayLimitDuration, r.config.RelayLimitData)),
		relay.WithMetricsTracer(relay.NewMetricsTracer()))
	if err != nil {
		return err
	}

	// Setup PubSub. StrictSign is the default; pinned because the event
	// validator trusts msg.GetFrom(). Enlarge validation and outbound queues so
	// general traffic bursts cannot tail-drop priority revocations.
	ps, err := pubsub.NewGossipSub(
		r.ctx,
		gated,
		pubsub.WithMessageSignaturePolicy(pubsub.StrictSign),
		pubsub.WithValidateQueueSize(1024),
		pubsub.WithPeerOutboundQueueSize(1024),
	)
	if err != nil {
		return err
	}
	r.PubSub = ps
	// The router is the hub every node gossips through. Validating here
	// stops a junk event at the first hop instead of fanning it out to every
	// attached node, each of which would spend a verify on it.
	if err := ps.RegisterTopicValidator(api.GossipEvents, r.validateMeshEvent); err != nil {
		return fmt.Errorf("register mesh event validator: %w", err)
	}
	if err := ps.RegisterTopicValidator(api.GossipRevocations, r.validateRevocationEvent); err != nil {
		return fmt.Errorf("register revocation event validator: %w", err)
	}

	topic, err := ps.Join(api.GossipEvents)
	if err != nil {
		return err
	}
	r.EventTopic = topic

	revTopic, err := ps.Join(api.GossipRevocations)
	if err != nil {
		return err
	}
	r.RevocationTopic = revTopic

	// Setup authentication stream handler
	hostNode.SetStreamHandler(api.AuthProtocolID, recoverStreamHandler("AuthHandshake", r.HandleAuthHandshake))
	// The directory a member asks this router for, and routers place
	// records on each other through.
	gated.SetStreamHandler(api.DirectoryProtocolID, recoverStreamHandler("Directory", r.handleDirectory))
	// Direct router-to-router priority revocation push fallback (bypasses PubSub).
	gated.SetStreamHandler(api.RevocationPushProtocolID, recoverStreamHandler("RevocationPush", r.HandleRevocationPush))

	// Clean authenticated status on peer disconnection
	hostNode.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			r.enforceAuthDeadline(c)
		},
		DisconnectedF: func(_ network.Network, c network.Conn) {
			r.connectionClosed(c)
		},
	})

	if r.config.IngressAddr != "" {
		if err := r.serveIngress(r.config.IngressAddr); err != nil {
			return fmt.Errorf("failed to start ingress listener: %w", err)
		}
	}

	r.isReady.Store(true)

	// 5. Start background routines
	r.wg.Add(6)
	go r.runControlPlaneSyncLoop()
	go r.runShedLoop()
	go r.listenForControlPlaneEvents(r.ctx)
	go r.listenForRevocationEvents(r.ctx)
	go func() {
		defer r.wg.Done()
		r.records.runSweep(r.ctx, recordSweepInterval(r.directorySettings().RecordTTL))
	}()
	go func() {
		defer r.wg.Done()
		p2plimits.ObserveStreamPressure(hostNode.Network().Conns, busiestConnStreams, logger.Warnf).Run(r.ctx, streamPressureInterval)
	}()

	logger.Infof("Router Online. PeerID: %s, ListenAddrs: %v", r.Host.ID(), r.Host.Addrs())
	r.warnAddrsWithoutWebTransport(r.externalAddrs())
	return nil
}

func (r *Router) enroll(peerID peer.ID) error {
	pubKey := r.privKey.GetPublic()
	pubBytes, err := crypto.MarshalPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("failed to marshal public key: %w", err)
	}

	client := r.controlPlaneClient(30 * time.Second)
	resp, err := cpclient.DoWithChallenge(client, time.Now, func(ts int64) (*http.Request, error) {
		sig, err := r.privKey.Sign(api.RegisterChallenge(peerID.String(), ts))
		if err != nil {
			return nil, fmt.Errorf("failed to sign registration challenge: %w", err)
		}
		req := &api.EnrollRequest{
			Jwt:                r.config.OIDCToken,
			PeerId:             peerID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      r.config.RequiredRole,
			Labels:             r.config.Labels,
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		}
		data, err := proto.Marshal(req)
		if err != nil {
			return nil, err
		}
		httpReq, err := http.NewRequestWithContext(r.ctx, http.MethodPost, r.config.ControlPlaneURL+"/register", bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/x-protobuf")
		return httpReq, nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := cpclient.ReadBody(resp.Body)
		return fmt.Errorf("enrollment response status %s: %s", resp.Status, string(body))
	}

	body, err := cpclient.ReadBody(resp.Body)
	if err != nil {
		return fmt.Errorf("enrollment response: %w", err)
	}

	var enrollResp api.EnrollResponse
	if err := proto.Unmarshal(body, &enrollResp); err != nil {
		return err
	}

	if len(r.getTrustedTier0Keys()) > 0 && len(r.cloneIntermediateCerts()) == 0 {
		_ = r.syncKeys()
	}
	if opts := r.scopedVerifyOptions(time.Now()); len(opts.TrustedTier0) > 0 {
		b, key, _, _, err := identity.VerifyBiscuitWithScope(enrollResp.BiscuitToken, peerID, r.config.BiscuitTimeout, opts)
		if err != nil {
			return fmt.Errorf("enrolled biscuit token failed scoped verification: %w", err)
		}
		if err := identity.RequireRoleWithKey(b, key, r.config.RequiredRole, r.config.BiscuitTimeout); err != nil {
			return fmt.Errorf("enrolled biscuit token lacks required role %q: %w", r.config.RequiredRole, err)
		}
	} else {
		if len(enrollResp.ControlPlanePublicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("enrolled control plane public key has invalid length %d", len(enrollResp.ControlPlanePublicKey))
		}
		if err := identity.VerifyBiscuitRole(enrollResp.BiscuitToken, enrollResp.ControlPlanePublicKey, r.config.RequiredRole, r.config.BiscuitTimeout); err != nil {
			return fmt.Errorf("enrolled biscuit token lacks required role %q: %w", r.config.RequiredRole, err)
		}
	}

	r.keysMu.Lock()
	r.credential = newCredential(enrollResp.BiscuitToken, enrollResp.ExpireTime, nil)
	if len(r.trustedTier0Keys) == 0 {
		r.trustedPublicKeys = []ed25519.PublicKey{enrollResp.ControlPlanePublicKey}
	}
	r.keysMu.Unlock()

	return nil
}

func (r *Router) enrollBootstrap(peerID peer.ID) error {
	pubKey := r.privKey.GetPublic()
	pubBytes, err := crypto.MarshalPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("failed to marshal router public key: %w", err)
	}

	client := r.controlPlaneClient(30 * time.Second)
	resp, err := cpclient.DoWithChallenge(client, time.Now, func(enrollTS int64) (*http.Request, error) {
		enrollSig, err := r.privKey.Sign(api.EnrollChallenge(peerID.String(), enrollTS))
		if err != nil {
			return nil, fmt.Errorf("failed to sign enrollment challenge: %w", err)
		}
		req := &api.BootstrapEnrollRequest{
			BootstrapToken:     r.config.BootstrapToken,
			PeerId:             peerID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      r.config.RequiredRole,
			Labels:             r.config.Labels,
			ChallengeUnixMs:    enrollTS,
			ChallengeSignature: enrollSig,
		}
		data, err := proto.Marshal(req)
		if err != nil {
			return nil, err
		}
		httpReq, err := http.NewRequestWithContext(r.ctx, http.MethodPost, r.config.ControlPlaneURL+"/enroll", bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/x-protobuf")
		return httpReq, nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := cpclient.ReadBody(resp.Body)
		return fmt.Errorf("bootstrap enrollment request response status %s: %s", resp.Status, string(body))
	}

	respData, err := cpclient.ReadBody(resp.Body)
	if err != nil {
		return fmt.Errorf("bootstrap enrollment response: %w", err)
	}

	enrollResp := &api.BootstrapEnrollResponse{}
	if err := proto.Unmarshal(respData, enrollResp); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if enrollResp.ErrorMessage != "" {
		return fmt.Errorf("enrollment failed: %s", enrollResp.ErrorMessage)
	}

	if enrollResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
		logger.Infof("Enrollment is pending approval. Polling status...")

		u, err := url.Parse(r.config.ControlPlaneURL)
		if err != nil {
			return fmt.Errorf("invalid control plane URL: %w", err)
		}
		u = u.JoinPath("enroll", "status")
		q := u.Query()
		q.Set("peer_id", peerID.String())
		u.RawQuery = q.Encode()
		statusURL := u.String()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

	pollLoop:
		for {
			select {
			case <-r.ctx.Done():
				return r.ctx.Err()
			case <-ticker.C:
				// Prove possession of the enrollment key on every poll; the
				// control plane returns the biscuit only to the enrollee.
				statusResp, err := cpclient.DoWithChallenge(client, time.Now, func(ts int64) (*http.Request, error) {
					req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, statusURL, nil)
					if err != nil {
						return nil, fmt.Errorf("failed to create status request: %w", err)
					}
					if err := cpclient.SetChallengeHeaders(req, r.privKey, api.EnrollStatusChallenge(peerID.String(), ts), ts); err != nil {
						return nil, fmt.Errorf("failed to sign enrollment status challenge: %w", err)
					}
					return req, nil
				})
				if err != nil {
					logger.Warnf("failed to poll enrollment status: %v", err)
					continue
				}

				if statusResp.StatusCode != http.StatusOK {
					body, _ := cpclient.ReadBody(statusResp.Body)
					_ = statusResp.Body.Close()
					logger.Warnf("status poll returned code %s: %s", statusResp.Status, string(body))
					continue
				}

				statusBody, err := cpclient.ReadBody(statusResp.Body)
				_ = statusResp.Body.Close()
				if err != nil {
					logger.Warnf("enrollment status response: %v", err)
					continue
				}

				pollResp := &api.BootstrapEnrollResponse{}
				if err := proto.Unmarshal(statusBody, pollResp); err != nil {
					logger.Warnf("failed to unmarshal poll response: %v", err)
					continue
				}

				if pollResp.ErrorMessage != "" {
					return fmt.Errorf("enrollment rejected: %s", pollResp.ErrorMessage)
				}

				if pollResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
					enrollResp = pollResp
					break pollLoop
				}
				if pollResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED {
					return fmt.Errorf("enrollment rejected by administrator")
				}
				logger.Infof("Enrollment is still pending approval...")
			}
		}
	}

	if enrollResp.Status != api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
		return fmt.Errorf("enrollment not approved (status: %v)", enrollResp.Status)
	}

	if len(r.getTrustedTier0Keys()) > 0 && len(r.cloneIntermediateCerts()) == 0 {
		_ = r.syncKeys()
	}
	if opts := r.scopedVerifyOptions(time.Now()); len(opts.TrustedTier0) > 0 {
		b, key, _, _, err := identity.VerifyBiscuitWithScope(enrollResp.BiscuitToken, peerID, r.config.BiscuitTimeout, opts)
		if err != nil {
			return fmt.Errorf("enrolled biscuit token failed scoped verification: %w", err)
		}
		if err := identity.RequireRoleWithKey(b, key, r.config.RequiredRole, r.config.BiscuitTimeout); err != nil {
			return fmt.Errorf("enrolled biscuit token lacks required role %q: %w", r.config.RequiredRole, err)
		}
	} else {
		if len(enrollResp.ControlPlanePublicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("enrolled control plane public key has invalid length %d", len(enrollResp.ControlPlanePublicKey))
		}
		if err := identity.VerifyBiscuitRole(enrollResp.BiscuitToken, enrollResp.ControlPlanePublicKey, r.config.RequiredRole, r.config.BiscuitTimeout); err != nil {
			return fmt.Errorf("enrolled biscuit token lacks required role %q: %w", r.config.RequiredRole, err)
		}
	}

	r.keysMu.Lock()
	r.credential = newCredential(enrollResp.BiscuitToken, enrollResp.ExpireTime, nil)
	if len(r.trustedTier0Keys) == 0 {
		r.trustedPublicKeys = []ed25519.PublicKey{enrollResp.ControlPlanePublicKey}
	}
	r.keysMu.Unlock()

	logger.Infof("Router bootstrap enrollment approved! Biscuit received.")
	return nil
}

func (r *Router) enrollWithTokens(peerID peer.ID) error {
	// Always read the token from disk if a path is specified to handle rotation
	if r.config.BootstrapTokenPath != "" {
		tokenData, err := os.ReadFile(r.config.BootstrapTokenPath)
		if err != nil {
			return fmt.Errorf("failed to read bootstrap token from path %s: %w", r.config.BootstrapTokenPath, err)
		}
		r.config.BootstrapToken = strings.TrimSpace(string(tokenData))
	}

	if r.config.BootstrapToken != "" {
		logger.Infof("Enrolling router %s with Control Plane at %s using Bootstrap Token...", peerID, r.config.ControlPlaneURL)
		if err := r.enrollBootstrap(peerID); err != nil {
			return fmt.Errorf("failed router bootstrap enrollment: %w", err)
		}
		return nil
	}

	// Fallback to OIDC token
	if src := r.tokenSource(); src != nil {
		tok, err := src.FetchToken(r.ctx)
		if err != nil {
			return fmt.Errorf("failed to read JWT from path %s: %w", r.config.JWTPath, err)
		}
		r.config.OIDCToken = tok
	}

	if r.config.OIDCToken != "" {
		logger.Infof("Enrolling router %s with Control Plane at %s using OIDC Token...", peerID, r.config.ControlPlaneURL)
		if err := r.enroll(peerID); err != nil {
			return fmt.Errorf("failed router enrollment: %w", err)
		}
		return nil
	}

	return fmt.Errorf("no enrollment token available")
}

func (r *Router) tokenSource() cpclient.TokenSource {
	if strings.TrimSpace(r.config.JWTPath) != "" {
		return cpclient.NewFileTokenSource(r.config.JWTPath)
	}
	return nil
}

func (r *Router) reEnroll() error {
	r.enrollMu.Lock()
	defer r.enrollMu.Unlock()

	if r.Host == nil {
		return fmt.Errorf("cannot re-enroll: router host is not initialized")
	}

	return r.enrollWithTokens(r.Host.ID())
}

// recoverAfterLease401 restores the router's standing with the control plane
// after a lease renewal was refused. A refresh goes first: it succeeds on
// proof of possession alone when the biscuit's signing key was retired and
// the operator opted this router in to autonomous recovery, and it already
// falls back to re-enrollment on a 401 of its own. Any other failure still
// ends in re-enrollment with the bootstrap token, the pre-existing contract.
func (r *Router) recoverAfterLease401() error {
	if r.privKey != nil && r.ctx != nil {
		err := r.RefreshEnrollment(r.ctx)
		if err == nil {
			return nil
		}
		logger.Warnf("Refresh after lease 401 failed (%v), re-enrolling", err)
	}
	return r.reEnroll()
}

// SetTrustedTier0Keys pins external KMS/HSM or BFT threshold Tier-0 root verifying keys keyed by
// unified 32-bit RootKeyID for /keys v2, /info, /revocations, and /policies
// verification. Invalid key IDs and nil/typed-nil keys are ignored.
func (r *Router) SetTrustedTier0Keys(keys map[uint32]stdcrypto.PublicKey) {
	r.keysMu.Lock()
	if len(keys) == 0 {
		r.trustedTier0Keys = nil
		r.lastKeysEpoch = 0
		r.intermediateCerts = nil
	} else {
		cp := make(map[uint32]stdcrypto.PublicKey, len(keys))
		for k, v := range keys {
			if !api.IsTier0RootKeyID(k) || api.IsNilInterfaceOrValue(v) {
				continue
			}
			if ed, ok := v.(ed25519.PublicKey); ok {
				cp[k] = slices.Clone(ed)
			} else {
				cp[k] = v
			}
		}
		r.trustedTier0Keys = cp
	}
	r.keysMu.Unlock()
}

func (r *Router) getTrustedTier0Keys() map[uint32]stdcrypto.PublicKey {
	r.keysMu.RLock()
	defer r.keysMu.RUnlock()
	if len(r.trustedTier0Keys) == 0 {
		return nil
	}
	cp := make(map[uint32]stdcrypto.PublicKey, len(r.trustedTier0Keys))
	for k, v := range r.trustedTier0Keys {
		cp[k] = v
	}
	return cp
}

func (r *Router) syncKeys() error {
	// Only a set signed by a key this router already trusts may replace
	// the trust set; anything else is whoever answered the URL.
	trustedTier0 := r.getTrustedTier0Keys()
	newKeys, keysResp, err := r.controlPlane(10*time.Second).FetchKeysFullV2(r.ctx, r.getTrustedPublicKeys(), trustedTier0)
	if err != nil {
		return err
	}

	now := time.Now()
	var (
		updatedTier0 map[uint32]stdcrypto.PublicKey
		validEdKeys  []ed25519.PublicKey
		validCerts   map[uint32]*api.IntermediateIssuerCert
		revokedIDs   []uint32
	)
	if len(trustedTier0) > 0 && keysResp != nil {
		updatedTier0 = make(map[uint32]stdcrypto.PublicKey, len(keysResp.GetRootKeys()))
		for _, rk := range keysResp.GetRootKeys() {
			if !api.IsTier0RootKeyID(rk.GetRootKeyId()) {
				continue
			}
			if nbf := rk.GetNotBeforeTime(); nbf != nil && now.Before(nbf.AsTime()) {
				continue
			}
			if exp := rk.GetExpireTime(); exp != nil && !now.Before(exp.AsTime()) {
				continue
			}
			pub, pErr := api.ParseSigningPublicKey(rk.GetAlgorithm(), rk.GetPublicKey())
			if pErr != nil {
				continue
			}
			updatedTier0[rk.GetRootKeyId()] = pub
			if ed, ok := pub.(ed25519.PublicKey); ok {
				validEdKeys = append(validEdKeys, slices.Clone(ed))
			}
		}
		if len(updatedTier0) == 0 {
			return errors.New("/keys v2 returned no currently valid Tier-0 root keys")
		}
		revokedIDs = keysResp.GetRevokedIntermediateKeyIds()
		revSet := make(map[uint32]bool, len(revokedIDs))
		for _, id := range revokedIDs {
			revSet[id] = true
		}
		if len(keysResp.GetIntermediateCerts()) > 0 {
			validCerts = make(map[uint32]*api.IntermediateIssuerCert, len(keysResp.GetIntermediateCerts()))
			for _, c := range keysResp.GetIntermediateCerts() {
				if c == nil || revSet[c.GetKeyId()] {
					continue
				}
				if parts, dErr := api.DecodeRootKeyID(c.GetKeyId()); dErr != nil || (parts.Class != api.RootKeyClassTier1WorkloadCell && parts.Class != api.RootKeyClassTier1PartitionCell) {
					continue
				}
				if api.VerifyIntermediateIssuerCert(c, updatedTier0, now) == nil {
					validCerts[c.GetKeyId()] = proto.Clone(c).(*api.IntermediateIssuerCert)
				}
			}
		}
		newKeys = validEdKeys
	}

	r.keysMu.Lock()
	if len(updatedTier0) > 0 && keysResp != nil {
		if keysResp.GetQuorumEpoch() < r.lastKeysEpoch {
			last := r.lastKeysEpoch
			r.keysMu.Unlock()
			return fmt.Errorf("/keys v2 quorum_epoch rollback (%d < %d)", keysResp.GetQuorumEpoch(), last)
		}
		r.lastKeysEpoch = keysResp.GetQuorumEpoch()
		r.trustedTier0Keys = updatedTier0
		r.intermediateCerts = validCerts
	}
	changed := !samePublicKeys(r.trustedPublicKeys, newKeys)
	if len(newKeys) > 0 || len(trustedTier0) == 0 || len(updatedTier0) > 0 {
		// In external KMS/HSM or BFT threshold, rotating Tier-0 from Ed25519 to P-256 leaves validEdKeys
		// empty; clearing trustedPublicKeys removes the retired Ed25519 key.
		r.trustedPublicKeys = newKeys
	}
	if keysResp != nil {
		r.trustedThirdPartyKeys = slices.Clone(keysResp.GetTrustedThirdPartyKeys())
	}
	r.credential.pin(newKeys)
	refresh := r.credential.predatesRotation(newKeys)
	r.keysMu.Unlock()
	if len(revokedIDs) > 0 {
		exp := now.Add(24 * time.Hour)
		for _, kid := range revokedIDs {
			r.revocations.RevokeIntermediateKeyID(kid, exp, now)
		}
		r.evictRevokedCredentials()
	}
	if changed {
		// The set a member's credential is verified against; a refusal
		// with "no valid key found" is read against this line.
		fps := make([]string, 0, len(newKeys))
		for _, k := range newKeys {
			sum := sha256.Sum256(k)
			fps = append(fps, hex.EncodeToString(sum[:8]))
		}
		logger.Infow("Control plane signing keys changed", "keys", len(newKeys), "fingerprints", fps, "credential_refresh", refresh)
	}

	if refresh {
		if err := r.RefreshEnrollment(r.ctx); err != nil {
			return fmt.Errorf("refresh enrollment after key rotation: %w", err)
		}
	}

	logger.Debugf("Synced %d valid public keys from control plane", len(newKeys))
	return nil
}

// SetTrustedThirdPartyKeys replaces the router's cached control-plane-blessed
// third-party verifier keys (for pre-ECDSA key pinning on ingress).
func (r *Router) SetTrustedThirdPartyKeys(keys []*api.ThirdPartyVerifierKey) {
	r.keysMu.Lock()
	r.trustedThirdPartyKeys = slices.Clone(keys)
	r.keysMu.Unlock()
}

func (r *Router) getHWPoPNonceCache() *identity.HWPoPNonceCache {
	r.hwPoPNonceOnce.Do(func() {
		r.hwPoPNonceCache = identity.NewHWPoPNonceCache(0)
	})
	return r.hwPoPNonceCache
}

func (r *Router) auditorTierFloorForPeers(peerIDs []string, now time.Time) int64 {
	var worst int64
	for _, pid := range peerIDs {
		if ent, ok := r.revocations.PeerTierFloor(pid, now); ok && ent.Rank > worst {
			worst = ent.Rank
		}
	}
	return worst
}

// controlPlane reads the pull endpoints of the control plane.
func (r *Router) controlPlane(timeout time.Duration) *cpclient.Client {
	c := cpclient.New(r.config.ControlPlaneURL, r.controlPlaneClient(timeout))
	if r != nil && r.privKey != nil {
		var pid peer.ID
		if r.Host != nil && r.Host.ID() != "" {
			pid = r.Host.ID()
		} else {
			pid, _ = peer.IDFromPrivateKey(r.privKey)
		}
		if pid != "" {
			c.WithIdentity(pid.String(), r.privKey)
		}
	}
	return c
}

// controlPlaneClient is the client for every request to the control plane;
// its transport re-checks the plaintext policy on each hop, redirects included.
func (r *Router) controlPlaneClient(timeout time.Duration) *http.Client {
	var base http.RoundTripper
	if r.cpTransport != nil {
		base = r.cpTransport
	}
	return cpclient.NewHTTPClientWithTransport(timeout, base, func() bool { return r.config.AllowInsecureControlPlane }, "agentmesh-router")
}

func (r *Router) getTrustedPublicKeys() []ed25519.PublicKey {
	r.keysMu.RLock()
	defer r.keysMu.RUnlock()
	return append([]ed25519.PublicKey(nil), r.trustedPublicKeys...)
}

// meshEventFreshness bounds how far an event's timestamp may be from now
// before it is treated as a replay (or a clock the router cannot trust).
const (
	meshEventFreshness    = api.KeysResponseFreshness
	maxSeenMeshEvents     = 16384
	defaultEventSyncFloor = 5 * time.Second
)

// markMeshEventSeen records eventSig in the handler-level replay deduplication
// set for 2*meshEventFreshness and returns true if it was already processed.
func (r *Router) markMeshEventSeen(eventSig []byte, now time.Time) bool {
	if len(eventSig) == 0 {
		return false
	}
	key := string(eventSig)
	r.seenMeshEventsMu.Lock()
	defer r.seenMeshEventsMu.Unlock()
	if r.seenMeshEvents == nil {
		r.seenMeshEvents = make(map[string]time.Time)
	}
	if exp, ok := r.seenMeshEvents[key]; ok && now.Before(exp) {
		return true
	}
	if len(r.seenMeshEvents) >= maxSeenMeshEvents {
		for k, exp := range r.seenMeshEvents {
			if !now.Before(exp) {
				delete(r.seenMeshEvents, k)
			}
		}
		if len(r.seenMeshEvents) >= maxSeenMeshEvents {
			clear(r.seenMeshEvents)
		}
	}
	r.seenMeshEvents[key] = now.Add(2 * meshEventFreshness)
	return false
}

// acceptBanEvent enforces monotonic ordering for BANNED events against both
// prior applied BANNED events and unban reconciliations from /info.
func (r *Router) acceptBanEvent(p peer.ID, eventTime time.Time) bool {
	r.banOrderMu.Lock()
	defer r.banOrderMu.Unlock()
	if !eventTime.IsZero() {
		if last, ok := r.lastBanEventTime[p]; ok && !eventTime.After(last) {
			return false
		}
		if unbanned, ok := r.unbannedAt[p]; ok && !eventTime.After(unbanned) {
			return false
		}
		if r.lastBanEventTime == nil {
			r.lastBanEventTime = make(map[peer.ID]time.Time)
		}
		r.lastBanEventTime[p] = eventTime
		delete(r.unbannedAt, p)
	}
	return true
}

func (r *Router) recordUnbannedPeer(p peer.ID, fetchedAt time.Time) {
	r.banOrderMu.Lock()
	defer r.banOrderMu.Unlock()
	if r.unbannedAt == nil {
		r.unbannedAt = make(map[peer.ID]time.Time)
	}
	cutoff := fetchedAt.Add(-2 * meshEventFreshness)
	if len(r.unbannedAt) >= maxSeenMeshEvents {
		for k, ts := range r.unbannedAt {
			if ts.Before(cutoff) {
				delete(r.unbannedAt, k)
			}
		}
	}
	if prev, ok := r.unbannedAt[p]; !ok || fetchedAt.After(prev) {
		r.unbannedAt[p] = fetchedAt
	}
}

func (r *Router) handleMeshEvent(event *api.MeshEvent) {
	if event == nil {
		return
	}
	now := time.Now()
	if r.markMeshEventSeen(event.GetSignature(), now) {
		logger.Debugf("[Router Event] Ignoring replayed %s event", event.GetType())
		return
	}

	if api.IsPriorityRevocationEvent(event.Type) {
		if event.Type == api.MeshEvent_BANNED && event.PeerId != "" {
			if bannedPeer, err := peer.Decode(event.PeerId); err == nil {
				var eventTime time.Time
				if event.EventTime != nil {
					eventTime = event.EventTime.AsTime()
				}
				if !r.acceptBanEvent(bannedPeer, eventTime) {
					logger.Debugf("[Router Event] Ignoring stale BANNED event for peer %s (event_time=%s)", bannedPeer, eventTime.UTC().Format(time.RFC3339Nano))
					return
				}
			}
		}
		applied, err := r.applyVerifiedRevocationEvent(event)
		if err != nil {
			logger.Warnf("[Router Event] Skipped priority revocation event %v: %v", event.Type, err)
			return
		}
		if applied {
			r.pushRevocationToPeers(event)
		}
		return
	}

	switch event.Type {
	case api.MeshEvent_KEY_ROTATION:
		logger.Infof("[Router Event] Received KEY_ROTATION event, triggering control plane sync")
		r.triggerSync()
	case api.MeshEvent_POLICY_UPDATE:
		logger.Infof("[Router Event] Received POLICY_UPDATE event, triggering control plane sync")
		r.triggerSync()
	}
}
func (r *Router) listenForControlPlaneEvents(ctx context.Context) {
	defer r.wg.Done()
	if r.EventTopic == nil {
		return
	}
	sub, err := r.EventTopic.Subscribe()
	if err != nil {
		logger.Errorf("[Router Event] Failed to subscribe to GossipEvents topic: %v", err)
		return
	}
	defer sub.Cancel()

	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return
		}

		// validateMeshEvent already rejected anything unsigned or stale.
		var event api.MeshEvent
		if err := proto.Unmarshal(msg.Data, &event); err != nil {
			logger.Errorf("[Router Event] Failed to unmarshal event from %s: %v", msg.ReceivedFrom, err)
			continue
		}
		r.handleMeshEvent(&event)
	}
}

func (r *Router) triggerSync() {
	select {
	case r.syncTrigger <- struct{}{}:
	default:
	}
}

// runControlPlaneSyncLoop is the router's one conversation with the control
// plane. Every ControlPlaneSyncInterval, and at once on a mesh event (bounded
// by eventSyncFloor between consecutive event-triggered passes), a pass
// re-reads /keys, renews the lease, re-reads /info (the routers to federate
// with and the ban set), re-reads /policies and refreshes the router's own
// credential when it nears expiry. Between passes, while a listed router is
// not yet authenticated, the federation step alone is retried every
// federationCatchUp, so a router that cannot be reached costs the control
// plane nothing beyond the pass.
func (r *Router) runControlPlaneSyncLoop() {
	defer r.wg.Done()
	timer := time.NewTimer(0)
	defer timer.Stop()
	floor := r.eventSyncFloor
	if floor <= 0 {
		floor = defaultEventSyncFloor
	}
	var lastPass time.Time
	var lastEventPass time.Time
	eventPending := false
	for {
		triggered := false
		select {
		case <-timer.C:
		case <-r.syncTrigger:
			triggered = true
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-r.ctx.Done():
			return
		}
		if triggered {
			eventPending = true
		}
		shouldRunEventPass := eventPending && (lastEventPass.IsZero() || time.Since(lastEventPass) >= floor)
		if shouldRunEventPass || lastPass.IsZero() || time.Since(lastPass) >= r.config.ControlPlaneSyncInterval {
			trigger := syncPassTrigger(lastPass.IsZero(), shouldRunEventPass)
			r.syncControlPlane()
			completed := time.Now()
			lastPass = completed
			if eventPending {
				lastEventPass = completed
				eventPending = false
			}
			controlPlaneSyncPassesTotal.WithLabelValues(trigger).Inc()
		} else if !triggered {
			r.connectBootstrapRouters()
		}
		next := r.config.ControlPlaneSyncInterval - time.Since(lastPass)
		if eventPending {
			untilFloor := floor - time.Since(lastEventPass)
			if untilFloor < next {
				next = untilFloor
			}
		}
		if listed, authenticated := r.peerRouterCounts(); authenticated < listed && federationCatchUp < next {
			next = federationCatchUp
		}
		timer.Reset(max(next, 0))
	}
}

// syncPassTrigger names what started a sync pass, for
// agentmesh_router_control_plane_sync_passes_total: the first pass of the
// loop is the startup pass even when an event is already pending.
func syncPassTrigger(first, event bool) string {
	switch {
	case first:
		return syncPassStartup
	case event:
		return syncPassEvent
	default:
		return syncPassInterval
	}
}

// syncControlPlane is one pass of the sync loop. Keys come first: a lease
// or a policy read presented with a credential the control plane no longer
// signs for is refused until the rotation is learned and the credential
// refreshed (syncKeys).
func (r *Router) syncControlPlane() {
	if err := r.syncKeys(); err != nil && r.ctx.Err() == nil {
		logger.Errorf("Failed keys sync: %v", err)
	}
	r.renewLease()
	r.connectBootstrapRouters()
	if err := r.syncPolicy(); err != nil && r.ctx.Err() == nil {
		logger.Errorf("Failed policy sync: %v", err)
	}
	if err := r.syncRevocations(); err != nil && r.ctx.Err() == nil {
		logger.Errorf("Failed revocations sync: %v", err)
	}
	r.refreshExpiringCredential()
}

func (r *Router) acceptRevocationsWatermark(resp *api.RevocationsResponse) error {
	signTime := resp.GetSignTime().AsTime()
	epoch := resp.GetQuorumEpoch()
	seq := resp.GetRevocationHeadSeq()
	r.revSyncMu.Lock()
	defer r.revSyncMu.Unlock()
	if r.hasRevocationsWatermark {
		if signTime.Before(r.lastRevocationsSignTime) {
			return fmt.Errorf("revocations response sign_time %s regressed before %s", signTime.UTC().Format(time.RFC3339Nano), r.lastRevocationsSignTime.UTC().Format(time.RFC3339Nano))
		}
		if epoch < r.lastRevocationsEpoch {
			return fmt.Errorf("revocations response quorum_epoch %d regressed before %d", epoch, r.lastRevocationsEpoch)
		}
		if epoch == r.lastRevocationsEpoch && seq < r.lastRevocationsHeadSeq {
			return fmt.Errorf("revocations response revocation_head_seq %d regressed before %d in epoch %d", seq, r.lastRevocationsHeadSeq, epoch)
		}
	}
	r.hasRevocationsWatermark = true
	r.lastRevocationsSignTime = signTime
	r.lastRevocationsEpoch = epoch
	r.lastRevocationsHeadSeq = seq
	return nil
}

func (r *Router) syncRevocations() error {
	r.keysMu.RLock()
	tok := r.credential.biscuit
	r.keysMu.RUnlock()
	if len(tok) == 0 {
		return nil
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	fetchedAt := time.Now()
	tier0 := r.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = r.getTrustedPublicKeys()
	}
	resp, err := r.controlPlane(10*time.Second).FetchRevocations(ctx, tok, legacy, tier0)
	if errors.Is(err, cpclient.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := r.acceptRevocationsWatermark(resp); err != nil {
		return err
	}
	downgradedPeers, err := r.revocations.SyncFromResponse(resp, fetchedAt)
	if err != nil {
		return fmt.Errorf("apply revocation response head: %w", err)
	}
	var persistErr error
	if seq := resp.GetRevocationHeadSeq(); seq > 0 && len(resp.GetRevocationHeadHash()) == sha256.Size && r.records != nil {
		var h [sha256.Size]byte
		copy(h[:], resp.GetRevocationHeadHash())
		if err := r.records.saveRevocationHead(resp.GetQuorumEpoch(), seq, h); err != nil {
			persistErr = fmt.Errorf("persist synced revocation head: %w", err)
			r.handleDirectoryWALErr("persist synced revocation head", err)
		}
	}
	def := &SuppressionDefenseRecord{RevocationsResponse: proto.Clone(resp).(*api.RevocationsResponse)}
	if err := r.evictRevokedCredentialsWithDefense(def); err != nil {
		persistErr = errors.Join(persistErr, err)
	}
	for _, p := range downgradedPeers {
		var keys [][]byte
		if r.records != nil {
			keys = r.records.keysOf(p)
		}
		r.forgetPeer(p)
		r.peerRouters.Delete(p)
		if r.records != nil {
			if err := r.records.removePeerWithDefense(p, def, fetchedAt); err != nil {
				r.handleDirectoryWALErr("evict downgraded peer", err)
				persistErr = errors.Join(persistErr, err)
			}
		}
		if r.Host != nil {
			r.Host.ConnManager().Unprotect(p, federationTag)
			_ = r.Host.Network().ClosePeer(p)
		}
		if len(keys) > 0 {
			r.withdrawPeerReplicas(p, keys)
		}
	}
	if len(resp.GetBannedPeerIds()) > 0 {
		effectiveAt := fetchedAt
		if signTime := resp.GetSignTime().AsTime(); signTime.Before(effectiveAt) {
			effectiveAt = signTime
		}
		if err := r.reconcileBannedPeersWithDefense(resp.GetBannedPeerIds(), effectiveAt, def); err != nil {
			persistErr = errors.Join(persistErr, err)
		}
	}
	if persistErr != nil {
		return persistErr
	}
	r.revocationsSynced.Store(true)
	r.maybeClearCatchingUp()
	return nil
}

func (r *Router) replicaOpContext() (context.Context, context.CancelFunc) {
	parent := r.ctx
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, 5*time.Second)
}

func (r *Router) withdrawPeerReplicas(pid peer.ID, keys [][]byte) {
	if r.Host == nil || r.DHT == nil || r.gated == nil || len(keys) == 0 {
		return
	}
	ctx, cancel := r.replicaOpContext()
	defer cancel()
	const maxConcurrent = 8
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	for _, key := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func(k []byte) {
			defer wg.Done()
			defer func() { <-sem }()
			r.placeRecord(ctx, pid, &api.DirectoryRequest{
				Request: &api.DirectoryRequest_Withdraw{
					Withdraw: &api.DirectoryWithdraw{
						Key:      k,
						Provider: pid.String(),
					},
				},
			})
		}(key)
	}
	wg.Wait()
}

func (r *Router) replacePeerWithoutDocuments(pid peer.ID, addrs []multiaddr.Multiaddr) {
	if r.Host == nil || r.DHT == nil || r.gated == nil {
		return
	}
	rawAddrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if _, p := peer.SplitAddr(a); p == "" {
			a = a.Encapsulate(multiaddr.StringCast("/p2p/" + pid.String()))
		}
		rawAddrs = append(rawAddrs, a.String())
	}
	ctx, cancel := r.replicaOpContext()
	defer cancel()
	r.placeRecord(ctx, pid, &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{
			Provide: &api.DirectoryProvide{
				Key:      api.PeerKey(pid),
				Addrs:    rawAddrs,
				Provider: pid.String(),
			},
		},
	})
}

func (r *Router) handleDirectoryWALErr(op string, err error) {
	if r == nil || err == nil {
		return
	}
	logger.Warnf("[Directory] WAL failure during %s; entering CATCHING_UP: %v", op, err)
	r.revocationsSynced.Store(false)
	wait := r.directorySettings().RecordTTL
	if wait <= 0 {
		wait = api.DefaultDirectorySettings().RecordTTL
	}
	target := time.Now().Add(wait + api.DirectoryTimestampMaxSkew).UnixNano()
	for {
		cur := r.catchUpUntil.Load()
		if cur >= target || r.catchUpUntil.CompareAndSwap(cur, target) {
			break
		}
	}
	r.catchingUp.Store(true)
}

// refreshExpiringCredential refreshes the router's own credential once less
// than a fifth of its lifetime is left, so a credential is never presented
// close to its expiry.
func (r *Router) refreshExpiringCredential() {
	r.keysMu.RLock()
	expiration := r.credential.expiration
	r.keysMu.RUnlock()
	if expiration.IsZero() || time.Until(expiration) >= api.BiscuitTokenTTL/5 {
		return
	}
	logger.Infof("Router biscuit expiring in %v, triggering proactive refresh...", time.Until(expiration))
	if err := r.RefreshEnrollment(r.ctx); err != nil {
		logger.Errorf("Proactive router biscuit refresh failed: %v", err)
	}
}

// syncPolicy replaces the mesh policy rules with what the control plane
// renders now. The text is the contract: the router adds it to the
// authorizer and derives nothing from roles and bindings itself.
func (r *Router) syncPolicy() error {
	r.keysMu.RLock()
	biscuit := r.credential.biscuit
	r.keysMu.RUnlock()
	if len(biscuit) == 0 {
		return errors.New("router has no credential yet")
	}
	resp, err := r.controlPlane(10*time.Second).FetchPolicy(r.ctx, biscuit)
	if err != nil {
		return err
	}
	if len(resp.ProtoReflect().GetUnknown()) > 0 {
		return fmt.Errorf("control plane %s predates datalog_rules in its policy response; upgrade the control plane", r.config.ControlPlaneURL)
	}
	tier0 := r.getTrustedTier0Keys()
	var trusted []ed25519.PublicKey
	if len(tier0) == 0 {
		trusted = r.getTrustedPublicKeys()
	}
	if len(trusted) == 0 && len(tier0) == 0 {
		return errors.New("verify /policies: no trusted control plane keys loaded")
	}
	if len(resp.GetSignature()) == 0 {
		return errors.New("verify /policies: unsigned response rejected")
	}
	if err := api.VerifyPolicyResponse(resp, trusted, tier0, time.Now()); err != nil {
		return fmt.Errorf("verify /policies: %w", err)
	}
	rules, err := api.ParseDatalogRules(resp.DatalogRules)
	if err != nil {
		return fmt.Errorf("mesh policy carries an unparseable rule: %w", err)
	}
	next := &meshPolicy{rules: rules, texts: slices.Clone(resp.DatalogRules), epoch: resp.GetPolicyEpoch()}
	var before *meshPolicy
	for {
		before = r.policy.Load()
		if before != nil {
			if next.epoch < before.epoch {
				return fmt.Errorf("verify /policies: policy_epoch rollback (%d < %d)", next.epoch, before.epoch)
			}
			if next.epoch == before.epoch && !slices.Equal(before.texts, next.texts) {
				return fmt.Errorf("verify /policies: policy_epoch %d reused with different rules", next.epoch)
			}
		}
		if r.policy.CompareAndSwap(before, next) {
			break
		}
	}
	if before == nil || !slices.Equal(before.texts, resp.DatalogRules) {
		logger.Infof("Synced mesh policy (%d rules)", len(rules))
		r.sweepRevokedIngressDocuments()
	} else {
		logger.Debugf("Synced mesh policy (%d rules, unchanged)", len(rules))
	}
	return nil
}

// sweepRevokedIngressDocuments clears locally cached ingress documents and
// purges placed peer-router copies for any attached peer (or stratified signed
// record) whose credential no longer satisfies current mesh policy.
func (r *Router) sweepRevokedIngressDocuments() {
	if r.records == nil {
		return
	}
	type clearedPeer struct {
		pid   peer.ID
		addrs []multiaddr.Multiaddr
	}
	var cleared []clearedPeer
	r.credentials.Range(func(key, _ any) bool {
		pid, ok := key.(peer.ID)
		if !ok {
			return true
		}
		if err := r.requireIngressDocuments(pid); err != nil {
			if addrs, ok := r.records.clearPeerDocuments(pid); ok {
				logger.Infof("[Directory] Cleared cached ingress documents for %s after policy change: %v", pid, err)
				cleared = append(cleared, clearedPeer{pid: pid, addrs: addrs})
			}
		}
		return true
	})
	now := time.Now()
	for _, entry := range r.records.signedRecordsWithDocuments() {
		if err := r.requireSignedRecordIngressDocuments(entry.signed, entry.pid, now); err != nil {
			if _, ok := r.records.clearPeerDocuments(entry.pid); ok {
				logger.Infof("[Directory] Cleared cached stratified ingress documents for %s after policy change: %v", entry.pid, err)
			}
		}
	}
	if !r.isStratifiedMode() {
		for _, item := range cleared {
			r.replacePeerWithoutDocuments(item.pid, item.addrs)
		}
	}
}

// meshPolicy is one synced rendering of the mesh policy: the rules the
// authorizer runs and the text they were parsed from, to tell a change.
type meshPolicy struct {
	rules []biscuit.Rule
	texts []string
	epoch uint64
}

// meshPolicyRules is the mesh policy as last synced; empty before the first
// sync, when only a credential's own facts decide.
func (r *Router) meshPolicyRules() []biscuit.Rule {
	if p := r.policy.Load(); p != nil {
		return p.rules
	}
	return nil
}

// renewLease extends the lease for the control plane's duration. Once the
// router is shutting down it does nothing: the withdrawal sent by Close is
// the last word, and a renewal racing it would re-advertise a router that
// is leaving.
func (r *Router) renewLease() {
	if r.shutdown.Load() {
		return
	}
	r.resolveExternalAddrs(r.ctx)
	r.sendLease(r.ctx, nil, 2)
}

// withdrawLease is the router's last lease before it stops: one with the
// ttl the operator set for a shutdown, so the control plane keeps the
// router listed for as long as it expects to be away and no longer. Off
// when the ttl is zero. Its own context, since Close cancels the router's;
// a failure only means the lease expires as it always did.
func (r *Router) withdrawLease() {
	if r.config.ShutdownLeaseTTL <= 0 || r.Host == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ttl := r.config.ShutdownLeaseTTL
	logger.Infof("Withdrawing router lease (ttl %s)", ttl)
	r.sendLease(ctx, &ttl, 1)
}

// sendLease posts one lease to the control plane: the router's addresses
// and telemetry under proof of possession of its key, and the ttl it asks
// for when ttl is not nil. attempts allows one retry after a 401 for the
// credential recovery the renewal loop relies on.
func (r *Router) sendLease(ctx context.Context, ttl *time.Duration, attempts int) {
	for attempt := 0; attempt < attempts; attempt++ {
		r.keysMu.RLock()
		biscuit := r.credential.biscuit
		r.keysMu.RUnlock()

		if len(biscuit) == 0 {
			logger.Warn("Cannot renew lease: router is not enrolled (no biscuit)")
			return
		}

		var addrs []string
		for _, addr := range r.advertisedAddrs() {
			addrs = append(addrs, addr.String()+"/p2p/"+r.Host.ID().String())
		}

		var connectedPeers []string
		var inbound int32
		if r.Host != nil && r.Host.Network() != nil {
			if !r.config.RedactPeerGraph {
				for _, p := range r.Host.Network().Peers() {
					connectedPeers = append(connectedPeers, p.String())
				}
			}
			for _, c := range r.Host.Network().Conns() {
				if c.Stat().Direction == network.DirInbound {
					inbound++
				}
			}
		}
		var dhtSize int32
		if r.DHT != nil && r.DHT.RoutingTable() != nil {
			dhtSize = int32(r.DHT.RoutingTable().Size())
		}

		// The biscuit identifies us; the signature proves it is us (peers we
		// authenticate hold a copy of the biscuit).
		client := r.controlPlaneClient(10 * time.Second)
		resp, err := cpclient.DoWithChallenge(client, time.Now, func(ts int64) (*http.Request, error) {
			sig, err := r.privKey.Sign(api.RouterLeaseChallenge(r.Host.ID().String(), ts))
			if err != nil {
				return nil, fmt.Errorf("failed to sign lease challenge: %w", err)
			}
			req := &api.RouterLeaseRequest{
				PeerId:             r.Host.ID().String(),
				Addresses:          addrs,
				Biscuit:            biscuit,
				ConnectedPeers:     connectedPeers,
				DhtSize:            dhtSize,
				ChallengeUnixMs:    ts,
				ChallengeSignature: sig,
				Connections:        inbound,
				ConnectionLimit:    int32(r.config.HighWaterMark),
				IngressUrl:         r.leasedIngressURL(),
				RedactPeerGraph:    r.config.RedactPeerGraph,
				RequestedStratum:   r.config.Stratum,
			}
			if ttl != nil {
				req.Ttl = durationpb.New(*ttl)
			}
			data, err := proto.Marshal(req)
			if err != nil {
				return nil, err
			}
			httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.config.ControlPlaneURL+"/routers/lease", bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			httpReq.Header.Set("Content-Type", "application/x-protobuf")
			return httpReq, nil
		})
		if err != nil {
			logger.Errorf("Failed to renew lease with control plane: %v", err)
			leaseRenewalsTotal.WithLabelValues(leaseUnreachable).Inc()
			return
		}

		body, readErr := cpclient.ReadBody(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			logger.Errorf("Control plane lease renewal response: %v", readErr)
			leaseRenewalsTotal.WithLabelValues(leaseRejected).Inc()
			return
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && attempts > 1 {
			logger.Warnf("Control plane lease renewal rejected (401 Unauthorized: %s), attempting recovery...", string(body))
			leaseRenewalsTotal.WithLabelValues(leaseUnauthorized).Inc()
			if err := r.recoverAfterLease401(); err != nil {
				logger.Errorf("Recovery failed after 401 Unauthorized lease renewal: %v", err)
				return
			}
			logger.Info("Successfully recovered after 401 Unauthorized lease renewal, retrying lease renewal...")
			continue
		}

		if resp.StatusCode != http.StatusOK {
			logger.Errorf("Control plane lease renewal rejected, status %s: %s", resp.Status, string(body))
			leaseRenewalsTotal.WithLabelValues(leaseRejected).Inc()
			return
		}

		var leaseResp api.RouterLeaseResponse
		if err := proto.Unmarshal(body, &leaseResp); err != nil {
			logger.Errorf("Failed to parse lease response: %v", err)
			leaseRenewalsTotal.WithLabelValues(leaseRejected).Inc()
			return
		}

		if !leaseResp.Success {
			logger.Errorf("Lease renewal failed: %s", leaseResp.Error)
			leaseRenewalsTotal.WithLabelValues(leaseRejected).Inc()
		} else {
			logger.Debugf("Lease renewed successfully. Expires at: %s", leaseResp.GetExpireTime().AsTime().Format(time.RFC3339))
			leaseRenewalsTotal.WithLabelValues(leaseOK).Inc()
			r.logLeasedAddrs(addrs)
			r.logIdentityPeriodically()
		}
		return
	}
}

// logLeasedAddrs writes the addresses the control plane now lists for this
// router each time they differ from the last lease: members and peer routers
// reach the router only through these, and a lease without any leaves it
// listed but unreachable.
func (r *Router) logLeasedAddrs(addrs []string) {
	joined := strings.Join(addrs, ",")
	if last := r.leasedAddrs.Swap(&joined); last != nil && *last == joined {
		return
	}
	if len(addrs) == 0 {
		logger.Warn("Lease advertises no addresses: the control plane lists this router but nothing can reach it")
		return
	}
	logger.Infof("Lease advertises %d address(es): %v", len(addrs), addrs)
}

// identityLogInterval is how often the router restates who it is. Container
// logs rotate, and the startup line is the first to go; an operator reading
// the log should still find the peer ID within the last hour of it.
const identityLogInterval = time.Hour

func (r *Router) logIdentityPeriodically() {
	now := time.Now()
	if last := r.identityLoggedAt.Load(); last != nil && now.Sub(*last) < identityLogInterval {
		return
	}
	r.identityLoggedAt.Store(&now)
	logger.Infof("Router Online. PeerID: %s, ListenAddrs: %v, ConnectedPeers: %d", r.Host.ID(), r.Host.Addrs(), len(r.Host.Network().Peers()))
}

// reconcileBannedPeers replaces the local blocklist with the control plane's
// ban set. It is a replacement rather than a merge: the control plane can
// unban a peer, and there is no event for that, so a peer that has dropped off
// the list has to drop out of the blocklist too.
//
// fetchedAt is when the request that produced peerIDs was issued, and it is
// what makes the replacement safe. A ban is written to the control plane's
// database before MeshEvent_BANNED is published, so a response *issued after*
// the ban is guaranteed to carry it, and its absence really does mean
// unbanned. A response issued before the ban cannot say anything about it, so
// bans recorded at or after fetchedAt are left alone -- otherwise an /info
// still in flight when an event arrived would immediately undo it, which is a
// race the router hits on startup, where the first poll overlaps live gossip.
//
// The boundary is inclusive because the answer has to be strictly newer than
// the ban to speak to it. A clock coarse enough to time the fetch and the ban
// in the same tick -- Windows readily does -- otherwise reads a simultaneous
// ban as the older of the two and drops it.
func (r *Router) reconcileBannedPeers(peerIDs []string, fetchedAt time.Time) {
	if err := r.reconcileBannedPeersWithDefense(peerIDs, fetchedAt, nil); err != nil {
		r.handleDirectoryWALErr("reconcile banned peers", err)
	}
}

func (r *Router) reconcileBannedPeersWithDefense(peerIDs []string, fetchedAt time.Time, defense *SuppressionDefenseRecord) error {
	newlyBanned, unbanned := r.revocations.ReconcilePeers(peerIDs, fetchedAt)
	for _, key := range unbanned {
		logger.Infof("[Federation] Peer %s is no longer banned, removing from blocklist", key)
		if p, err := peer.Decode(key); err == nil {
			r.recordUnbannedPeer(p, fetchedAt)
		}
	}
	var walErr error
	for _, p := range newlyBanned {
		logger.Infof("[Federation] Peer %s is banned, adding to blocklist", p)
		var keys [][]byte
		if r.records != nil {
			keys = r.records.keysOf(p)
		}
		r.forgetPeer(p)
		r.peerRouters.Delete(p)
		if r.records != nil {
			if err := r.records.removePeerWithDefense(p, defense, fetchedAt); err != nil {
				r.handleDirectoryWALErr("evict reconciled banned peer", err)
				walErr = errors.Join(walErr, err)
			}
		}
		if r.Host != nil {
			r.Host.ConnManager().Unprotect(p, federationTag)
			_ = r.Host.Network().ClosePeer(p)
		}
		if len(keys) > 0 {
			r.withdrawPeerReplicas(p, keys)
		}
	}
	return walErr
}

// federationCatchUp is how often the sync loop retries the federation step
// alone while the control plane's list names a router this one has not
// authenticated with yet, which it does at start, when the other routers
// started at the same moment and leased after this one's first pass, and
// whenever a router joins.
const federationCatchUp = 2 * time.Second

func (r *Router) connectBootstrapRouters() {
	// Taken before the request: anything banned after this point cannot be
	// reflected in the answer, so reconciliation must not read its absence as
	// an unban (see reconcileBannedPeers).
	fetchedAt := time.Now()
	info, err := r.controlPlane(10 * time.Second).FetchInfo(r.ctx)
	if err != nil {
		logger.Errorf("[Federation] Failed to fetch router info: %v", err)
		return
	}
	if err := r.applyControlPlaneInfo(info, fetchedAt); err != nil {
		logger.Errorf("[Federation] Rejecting invalid /info response: %v", err)
		return
	}

	// /info carries the whole ban set, so this is also where a router that
	// restarted or missed a MeshEvent_BANNED catches up. Attach the verified
	// signed /info as the suppression-defense artifact for any evicted record.
	if err := r.reconcileBannedPeersWithDefense(info.GetBannedPeerIds(), fetchedAt, &SuppressionDefenseRecord{
		ControlPlaneInfo: proto.Clone(info).(*api.ControlPlaneInfoResponse),
	}); err != nil {
		r.handleDirectoryWALErr("reconcile banned peers from /info", err)
	}

	listed := map[peer.ID]bool{}
	var listedInfos []peer.AddrInfo
	for _, addrStr := range info.RouterAddresses {
		ma, err := multiaddr.NewMultiaddr(addrStr)
		if err != nil {
			logger.Warnf("[Federation] Ignoring router address %q: %v", addrStr, err)
			continue
		}

		resolvedAddrs, err := madns.DefaultResolver.Resolve(r.ctx, ma)
		if err != nil {
			resolvedAddrs = []multiaddr.Multiaddr{ma}
		}

		for _, resolved := range resolvedAddrs {
			pi, err := peer.AddrInfoFromP2pAddr(resolved)
			if err != nil {
				logger.Warnf("[Federation] Ignoring router address %s: %v", resolved, err)
				continue
			}
			if pi.ID == r.Host.ID() {
				continue
			}
			listed[pi.ID] = true
			listedInfos = append(listedInfos, *pi)
			r.peerRouters.Store(pi.ID, true)
			r.Host.ConnManager().Protect(pi.ID, federationTag)
			if r.isPeerAuthenticated(pi.ID) {
				// Already admitted; make sure the table has it. kad-dht
				// drops a peer its filter refused, and a router that
				// authenticated while that was being decided would
				// otherwise stay out of the table until it authenticated
				// again.
				r.admitPeerRouter(pi.ID)
				continue
			}
			r.authenticatePeerRouter(*pi)
		}
	}
	r.listedRouters.Store(&listedInfos)
	r.lastFederation.Store(time.Now().UnixNano())
	r.forgetUnlistedRouters(listed)
	r.maybeClearCatchingUp()
}

func (r *Router) maybeClearCatchingUp() {
	if !r.catchingUp.Load() {
		return
	}
	if !r.revocationsSynced.Load() {
		return
	}
	if until := r.catchUpUntil.Load(); until > 0 && time.Now().UnixNano() < until {
		return
	}
	r.catchingUp.Store(false)
}

// SetCatchingUp explicitly toggles the router's cold-boot CATCHING_UP state.
// While true, the router refuses to emit signed placement receipts or answers.
func (r *Router) SetCatchingUp(v bool) {
	if !v {
		r.catchUpUntil.Store(0)
	}
	r.catchingUp.Store(v)
}

// IsCatchingUp reports whether the router is currently in CATCHING_UP mode.
func (r *Router) IsCatchingUp() bool {
	if !r.catchingUp.Load() {
		return false
	}
	r.maybeClearCatchingUp()
	return r.catchingUp.Load()
}

// federationStaleAfter is how old the last federation pass may be before
// a directory lookup that found nothing runs one of its own: a router that
// leased since may hold the record.
const federationStaleAfter = time.Second

// refederateIfStale runs a federation pass when the last one is older than
// federationStaleAfter, one at a time, and reports whether one ran. A
// lookup that found nothing calls it before trying once more.
func (r *Router) refederateIfStale() bool {
	if time.Since(time.Unix(0, r.lastFederation.Load())) < federationStaleAfter {
		return false
	}
	r.federateMu.Lock()
	defer r.federateMu.Unlock()
	if time.Since(time.Unix(0, r.lastFederation.Load())) < federationStaleAfter {
		return true
	}
	logger.Infof("[Federation] A lookup found nothing; reading the control plane's router list again")
	r.connectBootstrapRouters()
	return true
}

// ensureFederated authenticates with every listed peer router this router
// has not authenticated with yet, at once, and returns when they are done
// or ctx ends. The federation pass does the same every 30 seconds; a
// directory request runs it first, so a lookup right after a router
// started, or right after another router joined, reaches every router's
// records instead of the ones in a table that is still filling. One run
// at a time: a second caller waits for the first.
func (r *Router) ensureFederated(ctx context.Context) {
	listed, _ := r.listedRouters.Load().(*[]peer.AddrInfo)
	if listed == nil {
		return
	}
	var missing []peer.AddrInfo
	for _, pi := range *listed {
		if !r.isPeerAuthenticated(pi.ID) {
			missing = append(missing, pi)
		}
	}
	if len(missing) == 0 {
		return
	}
	r.federateMu.Lock()
	defer r.federateMu.Unlock()
	logger.Infof("[Federation] %d listed router(s) not authenticated yet; authenticating before serving the directory", len(missing))
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for _, pi := range missing {
			if r.isPeerAuthenticated(pi.ID) {
				continue
			}
			wg.Add(1)
			go func(pi peer.AddrInfo) {
				defer wg.Done()
				r.authenticatePeerRouter(pi)
			}(pi)
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// forgetUnlistedRouters drops the peer routers the control plane no longer
// lists: a router that was replaced keeps its lease until it expires and
// nothing else would ever remove it, so it would stay listed and protected
// here for the life of the process. A router that proved its role in a
// handshake but is not listed is kept while that admission lasts; its
// lease is normally visible before it handshakes.
func (r *Router) forgetUnlistedRouters(listed map[peer.ID]bool) {
	r.peerRouters.Range(func(k, _ any) bool {
		p := k.(peer.ID)
		if listed[p] || r.isPeerAuthenticated(p) {
			return true
		}
		logger.Infof("[Federation] Peer router %s is no longer listed by the control plane, forgetting it", p)
		r.peerRouters.Delete(p)
		r.Host.ConnManager().Unprotect(p, federationTag)
		return true
	})
}

// authenticatePeerRouter runs the mutual handshake with a router the control
// plane lists, over the connection to it if one is open (the DHT commonly
// opens one first), dialling otherwise. Authentication is what decides, not
// the connection: a connection the DHT made is not an authenticated one,
// and an admission that expired is renewed on the next pass.
func (r *Router) authenticatePeerRouter(pi peer.AddrInfo) {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if len(r.Host.Network().ConnsToPeer(pi.ID)) == 0 {
		logger.Infof("[Federation] Connecting to peer router: %s via %v", pi.ID, pi.Addrs)
		if err := r.Host.Connect(ctx, pi); err != nil {
			logger.Errorf("[Federation] Failed to connect to %s: %v", pi.ID, err)
			return
		}
	} else {
		logger.Infof("[Federation] Authenticating with peer router %s over its open connection", pi.ID)
	}
	s, err := r.Host.NewStream(ctx, pi.ID, api.AuthProtocolID)
	if err != nil {
		logger.Errorf("[Federation] Failed to open auth stream to %s: %v", pi.ID, err)
		return
	}
	if err := r.performMutualAuth(s); err != nil {
		logger.Errorf("[Federation] Mutual auth handshake failed with %s: %v", pi.ID, err)
		_ = s.Reset()
		return
	}
	logger.Infof("[Federation] Mutually authenticated with peer router %s", pi.ID)
	_ = s.Close()
}

// peerRouterCounts is how many peer routers this router knows, from the
// control plane's list or a handshake that proved the router role, and how
// many of those hold a current authentication.
func (r *Router) peerRouterCounts() (listed, authenticated int) {
	r.peerRouters.Range(func(k, _ any) bool {
		listed++
		if r.isPeerAuthenticated(k.(peer.ID)) {
			authenticated++
		}
		return true
	})
	return listed, authenticated
}

// recoverStreamHandler isolates a panic while processing untrusted peer bytes
// to the single stream, resetting it instead of crashing the whole router.
func recoverStreamHandler(name string, next network.StreamHandler) network.StreamHandler {
	return func(s network.Stream) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Errorf("[%s] panic recovered from peer %s: %v\n%s", name, s.Conn().RemotePeer(), rec, debug.Stack())
				_ = s.Reset()
			}
		}()
		next(s)
	}
}

// authHandshakeTimeout bounds how long an unauthenticated peer may hold a
// /mesh/auth stream: it has to send its frame and read the reply within it.
// A var so tests can shorten it.
var authHandshakeTimeout = 10 * time.Second

// handshakeLimiterSize is how many distinct peers' handshake budgets are
// tracked at once (LRU beyond that).
const (
	handshakeLimiterSize  = 4096
	ingressRateLimitPerIP = 200
	ingressRateBurstPerIP = 400
)

// HandleAuthHandshake processes incoming auth connections.
// It is part of mutual auth:
// 1. Receives client's Biscuit.
// 2. Verifies it against CP public keys.
// 3. Responds with success and the router's own Biscuit.
func (r *Router) HandleAuthHandshake(s network.Stream) {
	defer func() { _ = s.Close() }()
	remotePeer := s.Conn().RemotePeer()

	if r.IsPeerBanned(remotePeer) {
		logger.Warnf("[AuthN] Rejecting authentication for banned peer %s", remotePeer)
		authHandshakesTotal.WithLabelValues(handshakeBanned).Inc()
		_ = s.Reset()
		return
	}

	if r.handshakeLimiter != nil && !r.handshakeLimiter.Allow(remotePeer.String()) {
		logger.Warnf("[AuthN] Handshake rate limit exceeded for %s", remotePeer)
		authHandshakesTotal.WithLabelValues(handshakeRateLimited).Inc()
		// The code tells the peer it was refused, not left unanswered.
		_ = s.ResetWithError(network.StreamRateLimited)
		return
	}
	if err := s.SetDeadline(time.Now().Add(authHandshakeTimeout)); err != nil {
		logger.Debugf("[AuthN] Failed to set handshake deadline for %s: %v", remotePeer, err)
	}

	reader := msgio.NewVarintReaderSize(s, 1024*64)
	msg, err := reader.ReadMsg()
	if err != nil {
		logger.Errorf("[AuthN] Failed to read handshake from %s: %v", remotePeer, err)
		authHandshakesTotal.WithLabelValues(handshakeReadFailed).Inc()
		return
	}
	defer reader.ReleaseMsg(msg)

	var exchange api.AuthFrame
	if err := proto.Unmarshal(msg, &exchange); err != nil {
		logger.Warnf("[AuthN] Invalid protobuf from %s", remotePeer)
		authHandshakesTotal.WithLabelValues(handshakeInvalidFrame).Inc()
		return
	}
	if err := r.checkPeerQuorumMinEpoch(exchange.GetQuorumMinEpoch()); err != nil {
		logger.Warnf("[AuthN] Rejecting handshake from peer %s: %v", remotePeer, err)
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}

	// Verify Biscuit (local-dev legacy, external KMS/HSM or BFT threshold Tier-0, or Tier-1 cell with
	// offline ceiling checks) and record its expiration so relayACL drops on time.
	now := time.Now()
	claims, err := identity.InspectVerifiedBiscuitWithScope(exchange.Biscuit, r.config.BiscuitTimeout, r.scopedVerifyOptions(now))
	if err != nil {
		if r.authFailureLog.allow(remotePeer, now) {
			logger.Warnf("[AuthN] Authorization failed for peer %s: %v (further failures from this peer are logged once per minute)", remotePeer, err)
		}
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, remotePeer); err != nil {
		if r.authFailureLog.allow(remotePeer, now) {
			logger.Warnf("[AuthN] Peer binding failed for peer %s: %v", remotePeer, err)
		}
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	expiry := claims.Expiration
	if r.isBiscuitRevoked(b) {
		if r.authFailureLog.allow(remotePeer, now) {
			logger.Warnf("[AuthN] Rejecting revoked biscuit for peer %s", remotePeer)
		}
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}
	if err := r.checkClaimsNotRevoked(claims, now); err != nil {
		if r.authFailureLog.allow(remotePeer, now) {
			logger.Warnf("[AuthN] Rejecting handshake for peer %s: %v", remotePeer, err)
		}
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}

	// Evaluate router role BEFORE admitting so the transient pre-barrier window
	// is minimized; admitPeerRouter runs before the TOCTOU barrier so any
	// concurrent revocation evicts membership, peerRouters, and federationTag.
	isPeerRouter := identity.RequireRoleWithKey(b, verifyingKey, api.RoleRouter, r.config.BiscuitTimeout) == nil
	r.admitPeer(remotePeer, expiry)
	peerIDs := claims.PeerIDs()
	if !slices.Contains(peerIDs, remotePeer.String()) {
		peerIDs = append(peerIDs, remotePeer.String())
	}
	var rkidVal uint32
	var hasRKID bool
	if rkid := b.RootKeyID(); rkid != nil {
		rkidVal = *rkid
		hasRKID = true
	}
	r.credentials.Store(remotePeer, memberCredential{
		biscuit:        b,
		rawBiscuit:     slices.Clone(exchange.Biscuit),
		key:            verifyingKey,
		tier1Scope:     claims.Tier1Scope,
		rootKeyID:      rkidVal,
		hasRootKeyID:   hasRKID,
		peerIDs:        peerIDs,
		subjectDigests: claims.SubjectDigests(),
		hwKeyHashes:    claims.HWKeyHashes(),
	})
	if isPeerRouter {
		r.admitPeerRouter(remotePeer)
	}
	// Post-store TOCTOU barrier: if a revocation landed between the pre-store
	// check and storing into credentials/authenticatedPeers, evict immediately.
	if r.IsPeerBanned(remotePeer) || r.checkClaimsNotRevoked(claims, time.Now()) != nil {
		r.forgetPeer(remotePeer)
		if isPeerRouter {
			r.peerRouters.Delete(remotePeer)
			if r.Host != nil {
				r.Host.ConnManager().Unprotect(remotePeer, federationTag)
			}
		}
		r.records.removePeer(remotePeer)
		if r.Host != nil {
			_ = r.Host.Network().ClosePeer(remotePeer)
		}
		authHandshakesTotal.WithLabelValues(handshakeUnauthorized).Inc()
		_ = s.Reset()
		return
	}
	authHandshakesTotal.WithLabelValues(handshakeOK).Inc()
	logger.Infof("[AuthN] Successfully authenticated peer %s", remotePeer)

	// Send mutual response (our sealed biscuit)
	ourBiscuit := r.getSealedBiscuit()

	writer := msgio.NewVarintWriter(s)
	resp := &api.AuthResponse{
		Success:        true,
		Biscuit:        ourBiscuit,
		QuorumMinEpoch: r.QuorumMinEpoch(),
	}
	respBytes, _ := proto.Marshal(resp)
	if err := writer.WriteMsg(respBytes); err != nil {
		logger.Errorf("[AuthN] Failed to write mutual ACK to %s: %v", remotePeer, err)
	}
}

// performMutualAuth initiates client-side mutual authentication handshake.
func (r *Router) performMutualAuth(s network.Stream) error {
	remotePeer := s.Conn().RemotePeer()
	if r.IsPeerBanned(remotePeer) {
		return fmt.Errorf("peer %s is banned", remotePeer)
	}
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))

	// Send our sealed biscuit
	ourBiscuit := r.getSealedBiscuit()
	writer := msgio.NewVarintWriter(s)
	authFrame := &api.AuthFrame{Biscuit: ourBiscuit, QuorumMinEpoch: r.QuorumMinEpoch()}
	data, _ := proto.Marshal(authFrame)
	if err := writer.WriteMsg(data); err != nil {
		return fmt.Errorf("write mutual auth frame: %w", err)
	}

	// Read response (success + remote biscuit)
	reader := msgio.NewVarintReaderSize(s, 1024*64)
	respMsg, err := reader.ReadMsg()
	if err != nil {
		return fmt.Errorf("read mutual auth response: %w", err)
	}
	defer reader.ReleaseMsg(respMsg)

	var resp api.AuthResponse
	if err := proto.Unmarshal(respMsg, &resp); err != nil {
		return fmt.Errorf("unmarshal mutual auth response: %w", err)
	}

	if !resp.Success {
		return fmt.Errorf("mutual auth handshake rejected: %s", resp.Error)
	}
	if err := r.checkPeerQuorumMinEpoch(resp.GetQuorumMinEpoch()); err != nil {
		return fmt.Errorf("mutual auth handshake rejected: %w", err)
	}

	now := time.Now()
	opts := r.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return fmt.Errorf("no trusted control plane keys loaded")
	}

	// Verify remote biscuit via scoped verifier.
	claims, err := identity.InspectVerifiedBiscuitWithScope(resp.Biscuit, r.config.BiscuitTimeout, opts)
	if err != nil {
		return fmt.Errorf("failed to verify peer router biscuit: %w", err)
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, remotePeer); err != nil {
		return fmt.Errorf("failed to verify peer router biscuit binding: %w", err)
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	expiry := claims.Expiration
	if r.isBiscuitRevoked(b) {
		return fmt.Errorf("peer router %s biscuit is revoked", remotePeer)
	}
	if err := r.checkClaimsNotRevoked(claims, now); err != nil {
		return fmt.Errorf("peer router %s credential revoked: %w", remotePeer, err)
	}

	// Enforce required role inside the biscuit
	if err := identity.RequireRoleWithKey(b, verifyingKey, r.config.RequiredRole, r.config.BiscuitTimeout); err != nil {
		return fmt.Errorf("remote peer lacks router authorization role: %w", err)
	}

	r.admitPeer(remotePeer, expiry)
	peerIDs := claims.PeerIDs()
	if !slices.Contains(peerIDs, remotePeer.String()) {
		peerIDs = append(peerIDs, remotePeer.String())
	}
	var rkidVal uint32
	var hasRKID bool
	if rkid := b.RootKeyID(); rkid != nil {
		rkidVal = *rkid
		hasRKID = true
	}
	r.credentials.Store(remotePeer, memberCredential{
		biscuit:        b,
		rawBiscuit:     slices.Clone(resp.Biscuit),
		key:            verifyingKey,
		tier1Scope:     claims.Tier1Scope,
		rootKeyID:      rkidVal,
		hasRootKeyID:   hasRKID,
		peerIDs:        peerIDs,
		subjectDigests: claims.SubjectDigests(),
		hwKeyHashes:    claims.HWKeyHashes(),
	})
	r.admitPeerRouter(remotePeer)
	// Post-store TOCTOU barrier: evict if revoked during handshake/admission.
	if r.IsPeerBanned(remotePeer) || r.checkClaimsNotRevoked(claims, time.Now()) != nil {
		r.forgetPeer(remotePeer)
		r.peerRouters.Delete(remotePeer)
		r.records.removePeer(remotePeer)
		if r.Host != nil {
			r.Host.ConnManager().Unprotect(remotePeer, federationTag)
			_ = r.Host.Network().ClosePeer(remotePeer)
		}
		return fmt.Errorf("peer router %s credential revoked during mutual auth", remotePeer)
	}
	return nil
}

// Close closes the underlying p2p host and keyring db.
func (r *Router) Close() error {
	r.isReady.Store(false)
	// Draining: no renewal may extend the lease past the withdrawal below,
	// which goes out while the host and the credential are still there.
	r.shutdown.Store(true)
	r.revPushMu.Lock()
	r.revPushClosed = true
	r.revPushMu.Unlock()
	r.withdrawLease()
	r.drainMembers()
	if r.cancel != nil {
		r.cancel()
	}

	var errs []error
	if r.ingressServer != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := r.ingressServer.Shutdown(shutdownCtx); err != nil {
			_ = r.ingressServer.Close()
			errs = append(errs, err)
		}
		shutdownCancel()
	}
	if r.metricsServer != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := r.metricsServer.Shutdown(shutdownCtx); err != nil {
			_ = r.metricsServer.Close()
			errs = append(errs, err)
		}
		shutdownCancel()
	}
	if r.DHT != nil {
		if err := r.DHT.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.Host != nil {
		if err := r.Host.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	r.wg.Wait()
	if r.cpTransport != nil {
		r.cpTransport.CloseIdleConnections()
	}
	r.ingressTransportsMu.Lock()
	ingressTransports := r.ingressTransports
	r.ingressTransports = nil
	r.ingressTransportsMu.Unlock()
	for _, tr := range ingressTransports {
		tr.CloseIdleConnections()
	}
	// Close the WAL strictly AFTER closing the host and waiting for background
	// goroutines so no in-flight directory handler can write after close().
	if r.records != nil {
		if err := r.records.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func getOrGeneratePeerKey(keyPath string) (crypto.PrivKey, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0755); err != nil {
		return nil, err
	}

	if _, err := os.Stat(keyPath); err == nil {
		data, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		return crypto.UnmarshalPrivateKey(data)
	}

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		return nil, err
	}
	data, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, data, 0600); err != nil {
		return nil, err
	}
	return priv, nil
}

func isLinkLocal(addr multiaddr.Multiaddr) bool {
	for _, proto := range addr.Protocols() {
		if proto.Code == multiaddr.P_IP4 || proto.Code == multiaddr.P_IP6 {
			value, err := addr.ValueForProtocol(proto.Code)
			if err == nil {
				if ip := net.ParseIP(value); ip != nil {
					if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
						return true
					}
				}
			}
		}
	}
	return false
}

func isLoopbackOrLinkLocal(addr multiaddr.Multiaddr) bool {
	for _, proto := range addr.Protocols() {
		if proto.Code == multiaddr.P_IP4 || proto.Code == multiaddr.P_IP6 {
			value, err := addr.ValueForProtocol(proto.Code)
			if err == nil {
				ip := net.ParseIP(value)
				if ip != nil {
					if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
						return true
					}
				}
			}
		}
	}
	return false
}

// RefreshEnrollment trades the expiring biscuit token for a new one using a cryptographic challenge.
func (r *Router) RefreshEnrollment(ctx context.Context) error {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	r.keysMu.RLock()
	currentBiscuit := r.credential.biscuit
	r.keysMu.RUnlock()

	if len(currentBiscuit) == 0 {
		return fmt.Errorf("router not enrolled (no biscuit)")
	}

	// 1. Derive peer ID from private key
	peerID, err := peer.IDFromPrivateKey(r.privKey)
	if err != nil {
		return fmt.Errorf("failed to derive peer ID from private key: %w", err)
	}

	// 2. Construct request. peer_id lets the control plane find this
	// router's record when the biscuit's signing key has been retired and
	// the biscuit itself can no longer be verified (autonomous recovery,
	// opt-in server-side); it is cross-checked against the biscuit otherwise.
	var freshJWT string
	if src := r.tokenSource(); src != nil {
		if jwt, err := src.FetchToken(ctx); err == nil && jwt != "" {
			freshJWT = jwt
		} else if err != nil {
			logger.Warnf("Failed to fetch platform JWT for router refresh re-attestation, continuing with PoP-only refresh: %v", err)
		}
	}

	url := r.config.ControlPlaneURL + "/refresh"
	b64Biscuit := base64.StdEncoding.EncodeToString(currentBiscuit)
	client := r.controlPlaneClient(10 * time.Second)
	resp, err := cpclient.DoWithChallenge(client, time.Now, func(timestamp int64) (*http.Request, error) {
		sig, err := r.privKey.Sign(api.RefreshChallenge(peerID.String(), timestamp))
		if err != nil {
			return nil, fmt.Errorf("failed to generate signature: %w", err)
		}
		req := &api.TokenRefreshRequest{
			ChallengeSignature: sig,
			ChallengeUnixMs:    timestamp,
			PeerId:             peerID.String(),
			Jwt:                freshJWT,
		}
		reqData, err := proto.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(reqData))
		if err != nil {
			return nil, fmt.Errorf("failed to create http request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/x-protobuf")
		httpReq.Header.Set("Authorization", "Bearer "+b64Biscuit)
		return httpReq, nil
	})
	if err != nil {
		return fmt.Errorf("http request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		body, _ := cpclient.ReadBody(resp.Body)
		logger.Warnf("Proactive biscuit refresh rejected (401 Unauthorized: %s), attempting re-enrollment...", string(body))
		return r.reEnroll()
	}

	if resp.StatusCode == http.StatusForbidden {
		// A 403 is a claim by whoever answered; only a verified
		// MeshEvent_BANNED is the control plane's word. Keep serving on the
		// current biscuit until it expires.
		body, _ := cpclient.ReadBody(resp.Body)
		return fmt.Errorf("refresh refused (403 Forbidden): %s", string(body))
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := cpclient.ReadBody(resp.Body)
		return fmt.Errorf("refresh failed with status %s: %s", resp.Status, string(body))
	}

	respData, err := cpclient.ReadBody(resp.Body)
	if err != nil {
		return fmt.Errorf("refresh response: %w", err)
	}

	var refreshResp api.TokenRefreshResponse
	if err := proto.Unmarshal(respData, &refreshResp); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if refreshResp.ErrorMessage != "" {
		return fmt.Errorf("refresh error: %s", refreshResp.ErrorMessage)
	}

	// Same checks as enrollment: signed by a trusted key, bound to this
	// router, carrying the router role.
	if err := r.verifyOwnBiscuit(refreshResp.BiscuitToken, peerID); err != nil {
		return fmt.Errorf("refreshed biscuit rejected: %w", err)
	}

	// Update local biscuit token and expiration under lock
	r.keysMu.Lock()
	r.credential = newCredential(refreshResp.BiscuitToken, refreshResp.ExpireTime, r.trustedPublicKeys)
	r.keysMu.Unlock()

	logger.Infof("Router biscuit token refreshed successfully.")
	return nil
}

func (r *Router) cloneIntermediateCerts() map[uint32]*api.IntermediateIssuerCert {
	r.keysMu.RLock()
	defer r.keysMu.RUnlock()
	if len(r.intermediateCerts) == 0 {
		return nil
	}
	out := make(map[uint32]*api.IntermediateIssuerCert, len(r.intermediateCerts))
	for k, v := range r.intermediateCerts {
		if v != nil {
			out[k] = proto.Clone(v).(*api.IntermediateIssuerCert)
		}
	}
	return out
}

func (r *Router) hasTrustedControlPlaneKeys() bool {
	if r == nil {
		return false
	}
	r.keysMu.RLock()
	defer r.keysMu.RUnlock()
	return len(r.trustedTier0Keys) > 0 || len(r.trustedPublicKeys) > 0
}

func (r *Router) scopedVerifyOptions(now time.Time) identity.ScopedVerifyOptions {
	if now.IsZero() {
		now = time.Now()
	}
	r.keysMu.RLock()
	var trustedTier0 map[uint32]stdcrypto.PublicKey
	if len(r.trustedTier0Keys) > 0 {
		trustedTier0 = make(map[uint32]stdcrypto.PublicKey, len(r.trustedTier0Keys))
		for k, v := range r.trustedTier0Keys {
			trustedTier0[k] = v
		}
	}
	var trustedLegacy []ed25519.PublicKey
	if len(trustedTier0) == 0 && len(r.trustedPublicKeys) > 0 {
		trustedLegacy = make([]ed25519.PublicKey, len(r.trustedPublicKeys))
		for i, k := range r.trustedPublicKeys {
			trustedLegacy[i] = slices.Clone(k)
		}
	}
	var intermediateCerts map[uint32]*api.IntermediateIssuerCert
	if len(r.intermediateCerts) > 0 {
		intermediateCerts = make(map[uint32]*api.IntermediateIssuerCert, len(r.intermediateCerts))
		for k, v := range r.intermediateCerts {
			if v != nil {
				intermediateCerts[k] = proto.Clone(v).(*api.IntermediateIssuerCert)
			}
		}
	}
	ttpKeys := slices.Clone(r.trustedThirdPartyKeys)
	r.keysMu.RUnlock()
	return identity.ScopedVerifyOptions{
		TrustedTier0:           trustedTier0,
		TrustedLegacy:          trustedLegacy,
		IntermediateCerts:      intermediateCerts,
		IsIntermediateRevoked:  func(id uint32) bool { return r.revocations.IsIntermediateKeyRevoked(id, now) },
		RequireStrictRootKeyID: len(trustedTier0) > 0,
		Now:                    now,
		Inbound: identity.InboundVerifyOptions{
			TrustedThirdPartyKeys: ttpKeys,
			RevokedHWKeys: func(hwHash [sha256.Size]byte) bool {
				return r.revocations.IsHWKeyRevoked(hwHash, now)
			},
		},
	}
}

func (r *Router) verifyOwnBiscuit(token []byte, peerID peer.ID) error {
	opts := r.scopedVerifyOptions(time.Now())
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return fmt.Errorf("no trusted control plane keys loaded")
	}
	b, key, _, _, err := identity.VerifyBiscuitWithScope(token, peerID, r.config.BiscuitTimeout, opts)
	if err != nil {
		return err
	}
	return identity.RequireRoleWithKey(b, key, r.config.RequiredRole, r.config.BiscuitTimeout)
}

// samePublicKeys reports whether a and b hold the same keys in any order.
func samePublicKeys(a, b []ed25519.PublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, k := range a {
		seen[string(k)] = true
	}
	for _, k := range b {
		if !seen[string(k)] {
			return false
		}
	}
	return true
}
