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
	"math/rand"

	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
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
	lru "github.com/hashicorp/golang-lru/v2"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p"
	gostream "github.com/libp2p/go-libp2p-gostream"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-msgio"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
)

// PeerstoreKeyPrivateIPFailed is the key used in the libp2p Peerstore to track
// if a peer's private IP was previously found to be unreachable or slower than a relay.
// This allows the node to "try once and remember", avoiding a 15-second timeout on
// subsequent discovery or tool calls when dialing unroutable private networks.
const PeerstoreKeyPrivateIPFailed = "private_ip_failed"

// PeerstoreKeyUnresolved marks a peer whose addresses in the Peerstore are
// this node's own fallback, circuits through the routers that admitted this
// node, written because the directory knew no address for the peer or did
// not answer. Those circuits are kept for TempAddrTTL so that the dial has
// them, but they are a guess, not a record: while the mark is set the next
// lookup asks the directory again instead of trusting them, so a lookup that
// timed out once does not stand for two minutes.
const PeerstoreKeyUnresolved = "directory_unresolved"

const (
	// Cache sizes
	RateLimiterSize       = 1000
	RevocationCacheSize   = 10000
	VerificationCacheSize = 1000

	// Freshness checks
	FreshnessThreshold = 5 * time.Minute

	// Key pruning
	KeyPruningInterval = 1 * time.Hour
	// DefaultControlPlaneSyncInterval bounds how long a running node can lag
	// the control plane on keys, bans and policy when no gossip event reaches
	// it. It must sit well inside the control plane's --key-grace-period
	// (1h by default): a successor key can only be adopted while the key it
	// replaces still vouches for it, and one attempt per window is a race.
	// Four attempts per default window is the trade against load on large
	// meshes, where an operator raising the grace period can raise this too.
	DefaultControlPlaneSyncInterval = 15 * time.Minute

	// reprovideRetryInterval is the first retry after a backend was withheld,
	// doubling up to the mesh's reprovide interval. Backends commonly start
	// after the node does, and the full interval is far too long to wait for
	// one of those.
	reprovideRetryInterval = 5 * time.Second
)

var (
	// Renewal timing defaults
	DefaultRenewalFallback = (api.BiscuitTokenTTL * 8) / 10 // 80% of TTL (19.2h)
	RenewalBuffer          = api.BiscuitTokenTTL / 5        // 20% of TTL (4.8h)
	RenewalThreshold       = api.BiscuitTokenTTL / 4        // 25% of TTL (6h)
)

var ErrFatalAuth = errors.New("fatal authentication error")

// TrustedKey is a control plane public key the node trusts. ReceivedAt is
// the last time the control plane vouched for the key, by listing it in /keys
// or announcing it in a rotation event; key pruning ages keys from it.
type TrustedKey struct {
	Key        ed25519.PublicKey
	ReceivedAt time.Time
}

type nodeRelayACL struct {
	node *AgentMeshNode
}

func (a *nodeRelayACL) AllowReserve(p peer.ID, addr multiaddr.Multiaddr) bool {
	return a.node.isAdmitted(p)
}

func (a *nodeRelayACL) AllowConnect(src peer.ID, srcAddr multiaddr.Multiaddr, dest peer.ID) bool {
	// Both ends: an unauthenticated source could otherwise open circuits to
	// every admitted peer through this node.
	return a.node.isAdmitted(src) && a.node.isAdmitted(dest)
}

// isAdmitted reports whether a peer completed the auth handshake and its token
// has not lapsed since. The handshake only proves the token was valid at that
// instant, so without this the relay ACL would honour an admission forever.
func (n *AgentMeshNode) isAdmitted(p peer.ID) bool {
	if n == nil || n.restoreFrozen.Load() {
		return false
	}
	if admissionHolds(&n.authPeers, p) {
		return true
	}
	n.authRouters.Delete(p)
	n.authPeerTags.Delete(p)
	return false
}

// sweepAdmissions drops lapsed entries from authPeers, authRouters, and
// authPeerTags so long-lived providers keep bounded memory and accurate
// authenticated_peers gauges (R3-S07-04).
func (n *AgentMeshNode) sweepAdmissions(now time.Time) {
	n.authPeers.Range(func(k, v any) bool {
		pid, ok := k.(peer.ID)
		if !ok {
			return true
		}
		exp, isTime := v.(time.Time)
		if !isTime || !now.Before(exp) {
			n.forgetAdmission(pid)
		}
		return true
	})
	n.authRouters.Range(func(k, v any) bool {
		pid, ok := k.(peer.ID)
		if !ok {
			return true
		}
		exp, isTime := v.(time.Time)
		if !isTime || !now.Before(exp) {
			n.authRouters.Delete(pid)
		}
		return true
	})
	n.authPeerTags.Range(func(k, _ any) bool {
		pid, ok := k.(peer.ID)
		if !ok {
			return true
		}
		if _, admitted := n.authPeers.Load(pid); admitted {
			return true
		}
		n.mu.Lock()
		isAuthRouter := n.authenticatedRouters[pid]
		n.mu.Unlock()
		if !isAuthRouter {
			n.authPeerTags.Delete(pid)
		}
		return true
	})
}

// isAdmittedRouter reports whether a peer completed the auth handshake with a
// credential carrying role("mesh:role:router") and that admission holds. It
// requires isAdmitted too, so dropping a peer from authPeers (a ban, an
// eviction) withdraws its router standing with it.
func (n *AgentMeshNode) isAdmittedRouter(p peer.ID) bool {
	return n.isAdmitted(p) && admissionHolds(&n.authRouters, p)
}

// admitPeer records a completed handshake: every admitted peer in authPeers,
// and a router additionally in authRouters. A peer re-admitted without the
// role loses it.
func (n *AgentMeshNode) admitPeer(p peer.ID, expiry time.Time, router bool) {
	n.authPeers.Store(p, expiry)
	if router {
		n.authRouters.Store(p, expiry)
	} else {
		n.authRouters.Delete(p)
	}
}

// forgetAdmission drops every record of p's handshake (inbound and outbound router session).
func (n *AgentMeshNode) forgetAdmission(p peer.ID) {
	n.authPeers.Delete(p)
	n.authRouters.Delete(p)
	n.authPeerTags.Delete(p)
	n.mu.Lock()
	delete(n.authenticatedRouters, p)
	n.mu.Unlock()
}

func admissionHolds(m *sync.Map, p peer.ID) bool {
	v, ok := m.Load(p)
	if !ok {
		return false
	}
	expiry, ok := v.(time.Time)
	if !ok || !time.Now().Before(expiry) {
		m.Delete(p)
		return false
	}
	return true
}

type AgentMeshNode struct {
	config      Options
	cpTLSConfig *tls.Config
	cpTransport *http.Transport
	// enrollBootstrapFn is EnrollBootstrap unless a test injects the step.
	enrollBootstrapFn func(ctx context.Context, controlPlaneURL, bootstrapToken string) error
	// lastReenroll is when recoverEnrollment last spent the bootstrap token.
	lastReenroll         time.Time
	reenrollMu           sync.Mutex
	Host                 host.Host
	Directory            Directory
	PubSub               *pubsub.PubSub
	Store                *Store
	RouterPeerID         peer.ID
	authenticatedRouters map[peer.ID]bool
	routerSessionEpoch   map[peer.ID]uint64
	// redialing holds the routers a redialRouter goroutine is working on.
	redialing map[peer.ID]bool
	// dialing holds the routers a dialAndAttach goroutine is attaching to.
	dialing map[peer.ID]bool
	// authRouterSF deduplicates concurrent router handshakes to the same router
	// peer ID (authRouter).
	authRouterSF singleflight.Group
	// routerCatalog is every router the node knows of; attached are the
	// Options.Routers of them it keeps a session with; shunned are the ones
	// it stays off until the time given, having been sent away or having
	// not come back. connMgr protects the attached ones from being trimmed.
	routerCatalog []routerCandidate
	// transitCatalogRefreshedAt is when a relay the catalog did not list
	// last made the node re-read /info (selectTransit).
	transitCatalogRefreshedAt time.Time
	attached                  map[peer.ID]bool
	shunned                   map[peer.ID]time.Time
	// gossipEnded is when a router's last gossip stream to this node ended;
	// gossipSilent are the routers that delivered no mesh events on the last
	// check, gossipRedialed when one was last closed for it (ReconcilePubSub).
	gossipEnded    map[peer.ID]time.Time
	gossipSilent   map[peer.ID]bool
	gossipRedialed map[peer.ID]time.Time
	// directory is how the mesh keeps its DHT, as the control plane publishes
	// it on /info (syncMeshInfo); the api defaults until it has answered.
	directory               api.DirectorySettings
	seenSignedInfo          bool
	infoHydrated            bool
	lastInfoSignTime        time.Time
	directoryQuorumEpoch    uint64
	meshInfoSynced          bool
	lastSyncedInfoTime      time.Time
	lastSyncedInfoEpoch     uint64
	kademliaEpochSalt       []byte
	stratum0Roster          []*api.RouterInfo
	connMgr                 *connmgr.BasicConnMgr
	hasRevocationsWatermark bool
	lastRevocationsSignTime time.Time
	lastRevocationsEpoch    uint64
	lastRevocationsHeadSeq  uint64
	mu                      sync.Mutex
	nodeConfig              *NodeConfigComplete
	revocations             revocation.Store
	revocationStrikes       revocation.StrikeTracker
	revPushGuard            revocation.PushGuard
	activeStreams           activeStreamTracker
	taintCtrl               TaintEnclaveController
	cloneGen                atomic.Uint64
	restoreFrozen           atomic.Bool
	cloneReenrollRequired   atomic.Bool
	freezeSeq               atomic.Uint64
	quorumMinEpoch          atomic.Uint64
	entropyEpoch            atomic.Uint64
	identityMu              sync.Mutex
	restoreMu               sync.Mutex
	entropyPRK              [sha256.Size]byte
	entropyPRKInitialized   bool
	entropyPRKFreezeSeq     uint64
	entropyCounter          uint64
	pendingRestore          *pendingRestoreState
	lastVMGenID             []byte
	entropyInjector         func([]byte) error
	derivedIdentityKey      crypto.PrivKey
	derivedPeerID           peer.ID
	declassifyNonceOnce     sync.Once
	declassifyNonceCache    *identity.HWPoPNonceCache
	manifestMu              sync.RWMutex
	pinnedToolManifests     map[string][sha256.Size]byte
	httpMCPVerifiers        *lru.Cache[httpMCPManifestKey, *mcpManifestVerifier]
	peerCatalogSynced       map[peer.ID]time.Time
	peerCatalogInFlight     map[peer.ID]*catalogProbeState
	peerCatalogMisses       map[peerServiceKey]time.Time
	remoteServiceFlowMeta   map[peerServiceKey]serviceFlowMeta
	egressFlowMetaSynced    bool
	egressFlowMetaSF        singleflight.Group
	serviceFlowRoles        map[string][]api.FlowRole
	serviceTaintLabels      map[string][]string
	onMCPManifestViolation  func(MCPManifestAlert)
	delegatedBiscuitCache   *indexedTokenCache[*api.TokenExchangeResponse]
	stsTokenCache           *indexedTokenCache[*api.STSTokenResponse]
	peerLabelGate           *indexedTokenCache[struct{}]
	// peerBiscuitInFlight is the credential fetch running to each peer, so
	// that concurrent first calls to one provider share one handshake
	// (fetchPeerBiscuit); nil until the first fetch, the map is created
	// under peerBiscuitMu because tests build AgentMeshNode directly.
	peerBiscuitInFlight map[peer.ID]*peerBiscuitFetch
	peerBiscuitMu       sync.Mutex
	// authPeers is every peer that completed the handshake with this node,
	// keyed by peer.ID, with the instant its admission lapses. authRouters
	// holds the subset whose credential carried mesh:role:router, with the
	// same instant, for the protocols only a router may open (routerHost).
	authPeers             sync.Map
	authRouters           sync.Map
	authPeerTags          sync.Map
	trustedKeys           []TrustedKey
	trustedTier0Keys      map[uint32]stdcrypto.PublicKey
	intermediateCerts     map[uint32]*api.IntermediateIssuerCert
	lastKeysEpoch         uint64
	trustedThirdPartyKeys []*api.ThirdPartyVerifierKey
	keysMu                sync.RWMutex
	hwPoPNonceOnce        sync.Once
	hwPoPNonceCache       *identity.HWPoPNonceCache
	MeshPolicyRules       []biscuit.Rule
	meshPolicyTexts       []string
	gatewayPolicy         *api.GatewayPolicy
	managedPolicy         *api.ManagedPolicy
	onGatewayPolicyChange func(*api.GatewayPolicy)
	meshPolicyEpoch       uint64
	MeshPolicyMu          sync.RWMutex
	// pendingEgress holds assignments that arrived before Start created the
	// service registry (SyncControlPlane runs first); Start applies them.
	pendingEgress   []*api.EgressDestination
	pendingEgressMu sync.Mutex
	rateLimiter     *ratelimit.PeerRateLimiter
	// handshakeLimiter bounds /mesh/auth attempts per peer separately from
	// rateLimiter, so a peer's authenticated traffic cannot starve its own
	// re-authentication and vice versa.
	handshakeLimiter *ratelimit.PeerRateLimiter
	// externalIngressLimiter bounds /mesh/ingress requests per forwarding router
	// separately from peer-to-peer rateLimiter, because a single router
	// multiplexes external HTTP traffic for many external callers.
	externalIngressLimiter  *ratelimit.PeerRateLimiter
	services                *ServiceRegistry
	staticIngressDocs       map[string]*api.IngressDocument
	BoundHTTPAddr           string
	BoundSocketPath         string
	BoundOperatorSocketPath string
	AllowLoopback           bool

	authSuccess             chan struct{}
	authOnce                sync.Once
	currentRelays           []peer.AddrInfo
	reprovideTrigger        chan struct{}
	controlPlaneSyncTrigger chan struct{}
	// refreshMu serializes credential issuance: the control plane redeems
	// only the last biscuit it issued, so two refreshes in flight would
	// invalidate each other.
	refreshMu            sync.Mutex
	tokenSource          TokenSource
	BiscuitTimeout       time.Duration
	cachedIdentity       atomic.Value
	cachedSealedIdentity atomic.Value
	cachedAttestedLabels atomic.Value
	logger               *golog.ZapEventLogger

	// Lifecycle coordination for Start/Teardown so Teardown cancels and waits
	// for all background loops and prevents post-store-close redialRouter races
	// (R3-C02-09).
	tearingDown atomic.Bool
	bgMu        sync.Mutex
	bgStopped   bool
	runCtx      context.Context
	runCancel   context.CancelFunc
	bgWG        sync.WaitGroup

	// State for announceAll to preserve live published ingress documents across
	// transient build/RPC errors while ensuring persistent failures do not
	// starve peer-record refresh (R3-S07-03).
	ingressDocsMu           sync.Mutex
	lastPublishedDocs       *api.SignedIngressDocuments
	lastPublishedDocsExpiry time.Time
	docPublishFailSince     time.Time

	// metricsRegistry holds this node's state collector; see metricsHandler.
	metricsOnce     sync.Once
	metricsRegistry *prometheus.Registry

	catalogOnce      sync.Once
	catalogMCPServer *mcp.Server
	egressOnce       sync.Once
	egressHandler    http.Handler
}

// SetTokenSource configures the live platform/OIDC token source presented as
// TokenRefreshRequest.jwt during RefreshEnrollment.
func (n *AgentMeshNode) SetTokenSource(ts TokenSource) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tokenSource = ts
}

// SetTrustedThirdPartyKeys replaces the node's cached control-plane-blessed
// third-party verifier keys (for tp_declassify / tp_step_up / tp_attest /
// tp_auditor_verdict pre-ECDSA key pinning).
func (n *AgentMeshNode) SetTrustedThirdPartyKeys(keys []*api.ThirdPartyVerifierKey) {
	n.keysMu.Lock()
	n.trustedThirdPartyKeys = slices.Clone(keys)
	n.keysMu.Unlock()
}

func (n *AgentMeshNode) getTrustedThirdPartyKeys() []*api.ThirdPartyVerifierKey {
	n.keysMu.RLock()
	out := slices.Clone(n.trustedThirdPartyKeys)
	n.keysMu.RUnlock()
	return out
}

func (n *AgentMeshNode) getHWPoPNonceCache() *identity.HWPoPNonceCache {
	n.hwPoPNonceOnce.Do(func() {
		n.hwPoPNonceCache = identity.NewHWPoPNonceCache(0)
	})
	return n.hwPoPNonceCache
}

func (n *AgentMeshNode) inboundVerifyOptions() identity.InboundVerifyOptions {
	return identity.InboundVerifyOptions{
		TrustedThirdPartyKeys: n.getTrustedThirdPartyKeys(),
		RevokedHWKeys: func(hwHash [sha256.Size]byte) bool {
			return n.revocations.IsHWKeyRevoked(hwHash, time.Now())
		},
	}
}

func (n *AgentMeshNode) auditorTierFloorForPeers(peerIDs []string, now time.Time) int64 {
	var worst int64
	for _, pid := range peerIDs {
		if ent, ok := n.revocations.PeerTierFloor(pid, now); ok && ent.Rank > worst {
			worst = ent.Rank
		}
	}
	return worst
}

func (n *AgentMeshNode) getTokenSource() TokenSource {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.tokenSource
}

// UpdateRelays updates the current relays used by AutoRelay.
func (n *AgentMeshNode) UpdateRelays(addrs []multiaddr.Multiaddr) {
	newRelays := routerPeers(context.Background(), addrs)
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, relay := range newRelays {
		n.Host.Peerstore().AddAddrs(relay.ID, relay.Addrs, peerstore.PermanentAddrTTL)
	}
	n.currentRelays = newRelays
	logger.Infof("[Relay] Updated current relays for AutoRelay: %v", newRelays)
}

// GetIdentity returns the node's biscuit identity, caching it in memory.
func (n *AgentMeshNode) GetIdentity() []byte {
	n.identityMu.Lock()
	defer n.identityMu.Unlock()
	if val := n.cachedIdentity.Load(); val != nil {
		b := val.([]byte)
		if len(b) > 0 {
			return b
		}
	}
	if n.Store != nil {
		if biscuitBytes, err := n.Store.LoadIdentity(); err == nil && len(biscuitBytes) > 0 {
			n.cachedIdentity.Store(biscuitBytes)
			return biscuitBytes
		}
	}
	return nil
}

type sealedIdentityCache struct {
	raw    []byte
	sealed []byte
}

// GetSealedIdentity returns a cryptographically sealed copy of this node's
// standing Member Biscuit for P2P wire handshakes and outbound mesh requests.
// Sealing prevents any remote peer that receives the credential on /mesh/auth
// or an outbound stream from appending tar_block attenuations offline, while
// keeping the unsealed credential in local memory/store for local /refresh and
// explicit operator-approved task attenuation.
func (n *AgentMeshNode) GetSealedIdentity() []byte {
	raw := n.GetIdentity()
	if len(raw) == 0 {
		return nil
	}
	if val := n.cachedSealedIdentity.Load(); val != nil {
		if entry, ok := val.(sealedIdentityCache); ok && bytes.Equal(entry.raw, raw) && len(entry.sealed) > 0 {
			return entry.sealed
		}
	}
	sealed, err := identity.SealBiscuitForWire(raw)
	if err != nil {
		if errors.Is(err, identity.ErrNotABiscuit) {
			return raw
		}
		logger.Errorf("[AuthN] Failed to seal node identity for wire transmission: %v", err)
		return nil
	}
	n.cachedSealedIdentity.Store(sealedIdentityCache{
		raw:    append([]byte(nil), raw...),
		sealed: sealed,
	})
	return sealed
}

type attestedLabelsCache struct {
	raw    []byte
	labels map[string]string
}

// attestedLabels returns the control-plane-attested label(k, v) facts from
// this node's own verified identity Biscuit rather than user-editable
// nodeConfig.Labels (R3-C01-05). Returns nil when unverified or absent.
func (n *AgentMeshNode) attestedLabels() map[string]string {
	if n == nil {
		return nil
	}
	raw := n.GetIdentity()
	if len(raw) == 0 {
		return nil
	}
	if val := n.cachedAttestedLabels.Load(); val != nil {
		if entry, ok := val.(attestedLabelsCache); ok && bytes.Equal(entry.raw, raw) {
			return entry.labels
		}
	}
	claims, err := n.VerifyLocalBiscuit(raw)
	if err != nil || claims == nil {
		return nil
	}
	if localPID, pErr := n.localPeerID(); pErr == nil && localPID != "" {
		if err := identity.RequireAuthorityBinding(claims.Biscuit, localPID); err != nil {
			return nil
		}
	}
	labels := maps.Clone(claims.Labels)
	n.cachedAttestedLabels.Store(attestedLabelsCache{
		raw:    append([]byte(nil), raw...),
		labels: labels,
	})
	return labels
}

// routerPeerID returns n.RouterPeerID safely under n.mu (R3-S08-06 / R3-C02-12).
func (n *AgentMeshNode) routerPeerID() peer.ID {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.RouterPeerID
}

// startBackground launches fn under bgWG unless teardown has started.
func (n *AgentMeshNode) startBackground(fn func()) bool {
	n.bgMu.Lock()
	if n.bgStopped || n.tearingDown.Load() {
		n.bgMu.Unlock()
		return false
	}
	n.bgWG.Add(1)
	n.bgMu.Unlock()
	go func() {
		defer n.bgWG.Done()
		fn()
	}()
	return true
}

// SetIdentityCache explicitly updates the cached identity.
func (n *AgentMeshNode) SetIdentityCache(b []byte) {
	n.identityMu.Lock()
	defer n.identityMu.Unlock()
	if len(b) > 0 {
		n.cachedIdentity.Store(slices.Clone(b))
		n.cachedSealedIdentity.Store(sealedIdentityCache{})
		n.cachedAttestedLabels.Store(attestedLabelsCache{})
	}
}

func encodeBiscuitRevocationIDs(b *biscuit.Biscuit) []string {
	if b == nil {
		return nil
	}
	ids := b.RevocationIds()
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, base64.RawURLEncoding.EncodeToString(id))
	}
	return out
}

func (n *AgentMeshNode) isRevocationIDRevoked(revID string) bool {
	if n == nil || revID == "" {
		return false
	}
	return n.revocations.IsBiscuitIDRevoked(revID, time.Now())
}
func stripP2pFromDnsaddr(addr multiaddr.Multiaddr) multiaddr.Multiaddr {
	_, err := addr.ValueForProtocol(multiaddr.P_DNSADDR)
	if err != nil {
		return addr
	}
	parts := multiaddr.Split(addr)
	var components []multiaddr.Multiaddrer
	for _, p := range parts {
		if _, err := p.ValueForProtocol(multiaddr.P_P2P); err != nil {
			components = append(components, multiaddr.Multiaddr{p})
		}
	}
	if len(components) > 0 {
		return multiaddr.Join(components...)
	}
	return addr
}

func resolveAddrIfNeeded(ctx context.Context, addr multiaddr.Multiaddr) ([]multiaddr.Multiaddr, error) {
	_, err := addr.ValueForProtocol(multiaddr.P_DNSADDR)
	if err != nil {
		return []multiaddr.Multiaddr{addr}, nil
	}
	return madns.DefaultResolver.Resolve(ctx, stripP2pFromDnsaddr(addr))
}

// routerPeers resolves router addresses and groups them by peer, in first-seen
// order. A router is advertised under one multiaddr per interface, and a
// dnsaddr entry resolves to every router behind the name, so the same peer
// arrives several times; it is one peer with all of its addresses, dialed
// once and handshaken once. An address that cannot be resolved is kept as
// written for libp2p to resolve at dial time.
func routerPeers(ctx context.Context, addrs []multiaddr.Multiaddr) []peer.AddrInfo {
	var order []peer.ID
	byPeer := map[peer.ID]*peer.AddrInfo{}
	for _, addr := range addrs {
		resolved, err := resolveAddrIfNeeded(ctx, addr)
		if err != nil {
			resolved = []multiaddr.Multiaddr{addr}
		}
		for _, r := range resolved {
			info, err := peer.AddrInfoFromP2pAddr(r)
			if err != nil || info.ID == "" {
				logger.Warnf("Failed to parse router addr %s: %v", r, err)
				continue
			}
			known, seen := byPeer[info.ID]
			if !seen {
				byPeer[info.ID] = info
				order = append(order, info.ID)
				continue
			}
			for _, a := range info.Addrs {
				if !slices.ContainsFunc(known.Addrs, a.Equal) {
					known.Addrs = append(known.Addrs, a)
				}
			}
		}
	}
	out := make([]peer.AddrInfo, 0, len(order))
	for _, id := range order {
		out = append(out, *byPeer[id])
	}
	return out
}

// NewAgentMeshNode creates a new Agent instance secured with the 4-layer pipeline.
// NewAgentMeshNode initializes options and structures without starting background tasks or network interfaces.
func NewAgentMeshNode(cfg Options) (*AgentMeshNode, error) {
	cfg.Default()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	cpTLSConfig, err := tlsconfig.ClientTLSConfig(cfg.CACertPath)
	if err != nil {
		return nil, err
	}
	cpTransport := cpclient.NewBaseTransport(cpTLSConfig)

	var trustedKeys []TrustedKey
	if cfg.Store != nil {
		if stored, err := cfg.Store.LoadTrustedKeys(); err != nil {
			logger.Warnf("Failed to load persisted trusted keys: %v", err)
		} else {
			for _, tk := range stored {
				// A corrupt entry must not reach ed25519 verification (panics
				// on wrong-size keys).
				if len(tk.Key) == ed25519.PublicKeySize {
					trustedKeys = append(trustedKeys, tk)
				} else {
					logger.Warnf("Ignoring persisted trusted key with invalid size %d", len(tk.Key))
				}
			}
		}
	}
	if len(cfg.ControlPlanePubKey) > 0 && !containsTrustedKey(trustedKeys, cfg.ControlPlanePubKey) {
		trustedKeys = append(trustedKeys, TrustedKey{Key: cfg.ControlPlanePubKey, ReceivedAt: time.Now()})
	}

	var seenSignedInfo bool
	var lastInfoSignTime time.Time
	var directoryQuorumEpoch uint64
	if cfg.Store != nil {
		if st, ep, ok, err := cfg.Store.LoadInfoWatermark(); err != nil {
			logger.Warnf("Failed to load persisted /info watermark: %v", err)
		} else if ok {
			seenSignedInfo = true
			lastInfoSignTime = st
			directoryQuorumEpoch = ep
		}
	}

	node := &AgentMeshNode{
		config:                  cfg,
		cpTLSConfig:             cpTLSConfig,
		cpTransport:             cpTransport,
		Store:                   cfg.Store,
		trustedKeys:             trustedKeys,
		authenticatedRouters:    make(map[peer.ID]bool),
		gossipEnded:             make(map[peer.ID]time.Time),
		gossipSilent:            make(map[peer.ID]bool),
		gossipRedialed:          make(map[peer.ID]time.Time),
		directory:               api.DefaultDirectorySettings(),
		seenSignedInfo:          seenSignedInfo,
		lastInfoSignTime:        lastInfoSignTime,
		directoryQuorumEpoch:    directoryQuorumEpoch,
		nodeConfig:              cfg.NodeConfig,
		managedPolicy:           cfg.ManagedPolicy.Clone(),
		AllowLoopback:           cfg.AllowLoopback,
		authSuccess:             make(chan struct{}),
		reprovideTrigger:        make(chan struct{}, 1),
		controlPlaneSyncTrigger: make(chan struct{}, 1),
		tokenSource:             cfg.TokenSource,
		BiscuitTimeout:          cfg.BiscuitTimeout,
		entropyInjector:         injectKernelEntropy,
		logger:                  golog.Logger("agentmesh-node"),
	}
	if directoryQuorumEpoch > 0 {
		node.AdvanceQuorumMinEpoch(directoryQuorumEpoch)
	}
	if cfg.Store != nil {
		if qm, ee, cg, vmgen, ok, rErr := cfg.Store.LoadRestoreState(); rErr != nil {
			logger.Warnf("Failed to load persisted post-restore state: %v", rErr)
		} else if ok {
			node.AdvanceQuorumMinEpoch(qm)
			node.entropyEpoch.Store(ee)
			node.cloneGen.Store(cg)
			node.lastVMGenID = vmgen
		}
	}

	node.rateLimiter, err = ratelimit.NewPeerRateLimiterWithRate(RateLimiterSize, 20, 30)
	if err != nil {
		return nil, fmt.Errorf("failed to create rate limiter: %w", err)
	}
	node.handshakeLimiter, err = ratelimit.NewPeerRateLimiter(RateLimiterSize)
	if err != nil {
		return nil, fmt.Errorf("failed to create handshake rate limiter: %w", err)
	}
	node.externalIngressLimiter, err = ratelimit.NewPeerRateLimiterWithRate(RateLimiterSize, 200, 400)
	if err != nil {
		return nil, fmt.Errorf("failed to create external ingress rate limiter: %w", err)
	}
	node.peerLabelGate = newIndexedTokenCache[struct{}](labelGateCacheSize)

	return node, nil
}

// labels reports this node's operator-declared labels, validated at load.
// NewAgentMeshNode always leaves nodeConfig non-nil, but tests build AgentMeshNode
// literals directly, so the guard lives here rather than at each caller.
func (n *AgentMeshNode) labels() map[string]string {
	if n.nodeConfig == nil {
		return nil
	}
	return n.nodeConfig.Labels
}

// Start initializes the libp2p host, DHT, connects to the routers, and starts runtime components.
func (n *AgentMeshNode) Start(ctx context.Context) (startErr error) {
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	n.bgMu.Lock()
	n.bgStopped = false
	n.tearingDown.Store(false)
	n.runCtx = nodeCtx
	n.runCancel = nodeCancel
	n.bgMu.Unlock()
	defer func() {
		if startErr != nil {
			n.bgMu.Lock()
			if n.runCancel != nil {
				n.runCancel()
				n.runCancel = nil
			}
			n.runCtx = nil
			n.bgStopped = true
			n.bgMu.Unlock()
			n.bgWG.Wait()
		}
	}()
	if biscuitBytes := n.GetIdentity(); len(biscuitBytes) > 0 {
		// The identity may be signed by any currently valid control plane
		// key, not only the newest: after a rotation the biscuit's key can
		// legitimately be in its grace period.
		opts := n.scopedVerifyOptions(time.Now())
		if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
			if pubKeyBytes, _, err := n.Store.LoadMeshConfig(); err == nil && len(pubKeyBytes) == ed25519.PublicKeySize {
				opts.TrustedLegacy = []ed25519.PublicKey{ed25519.PublicKey(pubKeyBytes)}
			}
		}
		if len(opts.TrustedTier0) > 0 || len(opts.TrustedLegacy) > 0 {
			expectedPID, _ := n.localPeerID()
			var roleErr error
			if b, key, _, _, vErr := identity.VerifyBiscuitWithScope(biscuitBytes, expectedPID, n.BiscuitTimeout, opts); vErr != nil {
				roleErr = vErr
			} else if n.config.RequiredRole != "" {
				roleErr = identity.RequireRoleWithKey(b, key, n.config.RequiredRole, n.BiscuitTimeout)
			}
			if roleErr != nil {
				// Stale identity (e.g. signing key rotated past its grace
				// period while offline). Two silent recoveries are tried
				// before giving up: /refresh, which the control plane honours
				// on proof of possession alone if an operator opted this node
				// in to autonomous recovery (the only path a bootstrap node
				// has), then re-enrollment with the stored OIDC refresh token.
				logger.Warnf("Loaded identity fails role requirement %q: %v; attempting recovery", n.config.RequiredRole, roleErr)
				if refreshErr := n.RefreshEnrollment(ctx); refreshErr == nil {
					logger.Info("Identity recovered via autonomous refresh.")
				} else {
					logger.Warnf("Autonomous refresh refused (%v); attempting recovery via stored refresh token", refreshErr)
					if recErr := n.reEnrollWithRefreshToken(nodeCtx, false); recErr != nil {
						return fmt.Errorf("loaded identity fails role requirement %q (autonomous refresh: %v; refresh-token recovery: %v): %w", n.config.RequiredRole, refreshErr, recErr, roleErr)
					}
					logger.Info("Identity recovered via refresh-token re-enrollment.")
				}
				// Re-enrollment persisted the response's router addresses; adopt
				// them so the static relay setup below doesn't use stale ones.
				if _, storedAddrs, loadErr := n.Store.LoadMeshConfig(); loadErr == nil {
					var addrs []multiaddr.Multiaddr
					for _, addrStr := range storedAddrs {
						if ma, parseErr := multiaddr.NewMultiaddr(addrStr); parseErr == nil {
							addrs = append(addrs, ma)
						}
					}
					if len(addrs) > 0 {
						n.config.RouterAddrs = addrs
					}
				}
			}
		}
	}

	// Layer 2: Attach the Bouncer (Gater)
	gater := &nodeConnGate{node: n}

	// The routers, one entry per peer with every address it is known by.
	// SyncControlPlane may already have listed them with labels and load;
	// otherwise they are the stored addresses, which say nothing more.
	if len(n.routerCandidates()) == 0 {
		n.setRouterCatalog(candidatesFromAddrs(ctx, n.config.RouterAddrs))
	}
	staticRelays := n.routerCandidates()
	n.mu.Lock()
	if n.RouterPeerID == "" && len(staticRelays) > 0 {
		n.RouterPeerID = staticRelays[0].ID
	}
	n.mu.Unlock()
	logger.Infof("Configured %d routers, attaching to %d: %v", len(staticRelays), n.wantRouters(), staticRelays)

	cm, err := connmgr.NewConnManager(ConnLowWaterMark, ConnHighWaterMark, connmgr.WithGracePeriod(time.Minute))
	if err != nil {
		return fmt.Errorf("failed to create connection manager: %w", err)
	}
	n.connMgr = cm
	rm, err := newResourceManager()
	if err != nil {
		return fmt.Errorf("failed to create resource manager: %w", err)
	}

	// Layer 1: Transports & NAT Services. TLS first: Go peers and the
	// Node/Python SDKs land on it. In FIPS 140-3 mode, Noise, WebRTC, and
	// WebTransport are disabled completely so only libp2p TLS 1.3 over
	// FIPS-validated transports is negotiated.
	fipsActive := n.config.FIPS || fipsmode.Active()
	if err := fipsp2p.ValidatePrivateKey(n.config.PrivKey, fipsActive); err != nil {
		return err
	}
	n.mu.Lock()
	alreadyStratified := n.directory.QuorumW > 0 || n.directory.QuorumR > 0 || (len(n.kademliaEpochSalt) == api.KademliaEpochSaltBytes && len(n.stratum0Roster) > 0)
	n.mu.Unlock()
	if alreadyStratified && n.config.PrivKey != nil && n.config.PrivKey.Type() != crypto.Ed25519 {
		return fmt.Errorf("stratified directory mode requires an Ed25519 node identity key (got %v)", n.config.PrivKey.Type())
	}
	if err := fipsp2p.ValidateListenAddrs(n.config.ListenAddrs, fipsActive); err != nil {
		return err
	}
	opts := []libp2p.Option{
		libp2p.Identity(n.config.PrivKey),
		n.transportOptions(),
		fipsp2p.SecurityOptions(fipsActive),
		libp2p.ConnectionGater(gater),
		libp2p.ListenAddrStrings(n.config.ListenAddrs...),
		libp2p.EnableNATService(),
		libp2p.EnableAutoNATv2(),
		libp2p.EnableRelay(),
		libp2p.EnableHolePunching(),
		libp2p.ConnectionManager(cm),
		libp2p.ResourceManager(rm),
		libp2p.SwarmOpts(swarm.WithDialTimeout(15*time.Second), swarm.WithDialRanker(tcpFirstDialRanker)),
		libp2p.AddrsFactory(n.announceFilter),
	}
	// Private: the node holds a relay reservation whatever AutoNAT finds, so
	// it is reachable through the routers behind any NAT. Auto: AutoNAT v2
	// decides, and a node the routers can dial on a public address is
	// advertised there and skips the relay; see Options.Reachability.
	if n.config.Reachability == ReachabilityPrivate {
		opts = append(opts, libp2p.ForceReachabilityPrivate())
	}

	// If we have routers, configure them as our static fallback relays for NAT hole-punching
	if len(staticRelays) > 0 {
		opts = append(opts, libp2p.EnableAutoRelayWithPeerSource(
			func(ctx context.Context, numPeers int) <-chan peer.AddrInfo {
				logger.Infof("[Relay] AutoRelay called PeerSource for %d peers", numPeers)
				n.mu.Lock()
				currentRelays := n.currentRelays
				n.mu.Unlock()

				c := make(chan peer.AddrInfo, len(currentRelays))
				go func() {
					defer close(c)
					select {
					case <-ctx.Done():
						logger.Infof("[Relay] PeerSource context done")
					case <-n.authSuccess:
						// The routers the node is attached to, which are the
						// ones that will grant it a reservation; shuffled so
						// a fleet spreads its reservations across them.
						n.mu.Lock()
						attachedRelays := n.currentRelays
						n.mu.Unlock()
						logger.Infof("[Relay] Yielding %d attached routers to AutoRelay", len(attachedRelays))
						shuffled := make([]peer.AddrInfo, len(attachedRelays))
						copy(shuffled, attachedRelays)
						rand.Shuffle(len(shuffled), func(i, j int) {
							shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
						})
						for _, r := range shuffled {
							c <- r
						}
					}
				}()
				return c
			},
			autorelay.WithNumRelays(n.config.Routers),
			autorelay.WithBootDelay(n.config.AutoRelayBootDelay),
			autorelay.WithBackoff(n.config.AutoRelayBackoff),
			autorelay.WithMinInterval(n.config.AutoRelayMinInterval),
		))
	}

	// If the user explicitly opts in, allow this node to serve as a relay for others
	if n.config.EnableRelay {
		logger.Infof("[Relay] Enabling Relay Service")
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return err
	}
	n.Host = h

	h.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			remotePeer := c.RemotePeer()
			remoteAddr := c.RemoteMultiaddr()
			if hasCircuit(remoteAddr) || !isPrivateIP(remoteAddr) {
				if err := h.Peerstore().Put(remotePeer, PeerstoreKeyPrivateIPFailed, true); err != nil {
					logger.Errorf("[Discovery] Failed to put peerstore private IP failed key: %v", err)
				}
				logger.Debugf("[Discovery] Peer %s connected via relay/public IP (%s), marking private IP as failed", remotePeer, remoteAddr)
			}
		},
		// The router drops us from its authenticated set the moment our last
		// connection to it closes, so a stale entry here would report a
		// session that no longer exists and skip the re-handshake.
		DisconnectedF: func(_ network.Network, c network.Conn) {
			if n.tearingDown.Load() || nodeCtx.Err() != nil {
				return
			}
			remotePeer := c.RemotePeer()
			// A router advertises several addresses: only the last connection closing ends the session.
			if len(h.Network().ConnsToPeer(remotePeer)) > 0 {
				return
			}
			n.mu.Lock()
			_, wasAuthenticated := n.authenticatedRouters[remotePeer]
			delete(n.authenticatedRouters, remotePeer)
			delete(n.gossipSilent, remotePeer)
			attached := n.attached[remotePeer]
			n.mu.Unlock()
			if wasAuthenticated {
				logger.Warnf("[AuthN] Router %s disconnected; clearing authenticated session so the next check re-handshakes", remotePeer)
				if attached {
					n.redialRouter(nodeCtx, remotePeer)
				}
			}
		},
	})

	// Permanently add the router addresses to the peerstore so we can build relay paths later
	for _, pi := range staticRelays {
		h.Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)
	}

	if n.config.EnableRelay {
		logger.Infof("[Relay] Enabling Relay Service with ACL")
		_, err = relay.New(h, relay.WithACL(&nodeRelayACL{node: n}))
		if err != nil {
			return err
		}
	}

	// Gossip and the directory are served by, and serve, authenticated
	// peers only.
	gated := &meshHost{Host: h, n: n}

	// The directory: the routers this node is attached to answer for it.
	var nextSeqFn func(time.Time) (uint64, error)
	if n.Store != nil {
		nextSeqFn = n.Store.NextDirectorySeqNo
	}
	n.Directory = &routerDirectory{
		host:         gated,
		routers:      n.attachedRouters,
		addrs:        h.Addrs,
		settings:     n.directorySettings,
		epoch:        n.directoryEpoch,
		signer:       n.directorySigner,
		nextSeq:      nextSeqFn,
		committee:    n.directoryCommittee,
		verifyRecord: n.verifySignedDirectoryRecord,
		onEvidence:   n.handleSuppressionEvidence,
	}

	n.services = NewServiceRegistry(n.Directory, n.config.BackendProbeTimeout)
	n.services.node = n
	n.services.reprovideNow = n.triggerReprovide
	n.services.onIngressRegistered = n.logIngressURLs
	n.applyPendingEgress(ctx)

	if _, err := n.admitByRouters(ctx); err != nil {
		return err
	}

	// Initialize pubsub for control plane events. StrictSign is the
	// library default; it is pinned because the event validator and the
	// per-author rate limit key on msg.GetFrom(), which only the signature
	// makes trustworthy.
	// A member is a leaf of the gossip: it speaks floodsub, so a router
	// delivers every event to it outright and it takes no part in the
	// routers' gossipsub mesh, its heartbeats, grafts and peer exchange.
	ps, err := pubsub.NewFloodSub(
		nodeCtx,
		&gossipHost{*gated},
		pubsub.WithMessageSignaturePolicy(pubsub.StrictSign),
		pubsub.WithValidateQueueSize(1024),
		pubsub.WithPeerOutboundQueueSize(1024),
	)
	if err != nil {
		return err
	}
	n.PubSub = ps
	// Validate control-plane events before pubsub accepts or re-forwards
	// them: one signature verify per message, so a peer flooding the topic with
	// junk costs itself the verify and never reaches the subscriber or the
	// next hop. Dedicated /mesh/revocations/v1 accepts ONLY verified priority
	// revocations and bypasses general rate limiters entirely.
	if err := ps.RegisterTopicValidator(api.GossipEvents, n.validateMeshEvent); err != nil {
		return fmt.Errorf("register mesh event validator: %w", err)
	}
	if err := ps.RegisterTopicValidator(api.GossipRevocations, n.validateRevocationEvent); err != nil {
		return fmt.Errorf("register revocation event validator: %w", err)
	}

	// Subscribe to local address updates to reprovide services and log
	sub, err := h.EventBus().Subscribe(new(event.EvtLocalAddressesUpdated))
	if err == nil {
		n.startBackground(func() {
			defer sub.Close() //nolint:errcheck
			for {
				select {
				case <-nodeCtx.Done():
					return
				case e, ok := <-sub.Out():
					if !ok {
						return
					}
					evt, ok := e.(event.EvtLocalAddressesUpdated)
					if !ok {
						logger.Warnf("[Network] Unexpected event type received: %T", e)
						continue
					}

					var addrs []multiaddr.Multiaddr
					for _, a := range evt.Current {
						addrs = append(addrs, a.Address)
					}
					logger.Infof("[Network] Local addresses updated: %v", addrs)

					// Debounce and trigger unified reprovide loop without
					// ignoring nodeCtx cancellation during teardown.
					n.startBackground(func() {
						timer := time.NewTimer(2 * time.Second)
						defer timer.Stop()
						select {
						case <-nodeCtx.Done():
							return
						case <-timer.C:
							n.triggerReprovide()
						}
					})
				}
			}
		})
	}

	// Listen for Network Evictions/Revocations from the control plane
	n.startBackground(func() { n.listenForControlPlaneEvents(nodeCtx) })
	n.startBackground(func() { n.listenForRevocationEvents(nodeCtx) })

	// Layer 3: Open the Lobby Door (Auth Protocol is bypassed by Layer 4)
	n.Host.SetStreamHandler(api.AuthProtocolID, recoverStreamHandler("AuthHandshake", n.HandleAuthHandshake))
	n.Host.SetStreamHandler(api.GoAwayProtocolID, recoverStreamHandler("GoAway", func(s network.Stream) { n.HandleGoAway(nodeCtx, s) }))
	// Direct revocation push is served ONLY to admitted routers via routerHost,
	// then verifies the Control Plane signature BEFORE any rate limiter.
	routerGated := &routerHost{meshHost{Host: h, n: n}}
	routerGated.SetStreamHandler(api.RevocationPushProtocolID, recoverStreamHandler("RevocationPush", n.HandleRevocationPush))

	// Layer 3: Wire up MCP and ACP handlers wrapped in Biscuit auth middleware
	n.Host.SetStreamHandler(api.MCPProtocolID, recoverStreamHandler("MCP", n.WithBiscuitAuth(n.HandleMCPStream)))
	n.Host.SetStreamHandler(api.ACPProtocolID, recoverStreamHandler("ACP", n.WithBiscuitAuth(n.HandleACPStream)))

	// Start key pruning
	n.startKeyPruning(nodeCtx, n.config.KeyGracePeriod)

	// Start Ingress HTTP Server
	if err := n.StartIngressServer(nodeCtx); err != nil {
		return fmt.Errorf("failed to start ingress server: %w", err)
	}
	if err := n.StartExternalIngressServer(nodeCtx); err != nil {
		return fmt.Errorf("failed to start external ingress server: %w", err)
	}

	// Start connection monitor
	n.startConnectionMonitor(nodeCtx, n.config.MonitorBootstrap, n.config.MonitorInterval, 3)
	n.startBackground(func() {
		p2plimits.ObserveStreamPressure(n.Host.Network().Conns, busiestConnStreams, logger.Warnf).Run(nodeCtx, streamPressureInterval)
	})

	// Periodically and on-demand reprovide registered services to the DHT
	n.startReprovideLoop(nodeCtx)

	// Everything read from the control plane (keys, bans, router addresses,
	// policy) in one loop; gossip events only bring the next pull forward.
	n.startControlPlaneSyncLoop(nodeCtx, n.config.ControlPlaneSyncInterval)

	// Periodically self-report local services to the control plane, so an
	// admin can see mesh-wide service topology.
	n.startCatalogReportLoop(nodeCtx, n.config.CatalogReportInitialDelay, n.config.CatalogReportInterval)

	return nil
}

// triggerReprovide asks the reprovide loop to run a cycle now, dropping the
// request when one is already pending.
func (n *AgentMeshNode) triggerReprovide() {
	select {
	case n.reprovideTrigger <- struct{}{}:
	default:
	}
}

func signedIngressDocsExpireTime(signed *api.SignedIngressDocuments) time.Time {
	if signed == nil || len(signed.GetPayload()) == 0 {
		return time.Time{}
	}
	var bundle api.IngressDocumentBundle
	if err := proto.Unmarshal(signed.GetPayload(), &bundle); err != nil || bundle.GetExpireTime() == nil {
		return time.Time{}
	}
	return bundle.GetExpireTime().AsTime()
}

// announceAll is one announcement pass: the node's services, then the
// node itself under its peer key, so a lookup of the node through a router
// that does not hold it finds it at the addresses its records carry. The
// peer record goes last so that, once it names an address, every service
// record of the pass does too. It returns how many services were withheld
// because their backend did not answer.
func (n *AgentMeshNode) announceAll(ctx context.Context) int {
	withheld := n.services.ReprovideAll(ctx)
	peerID := n.Host.ID()
	now := time.Now()
	signedDocs, docErr := n.buildSignedIngressDocuments(now)
	if docErr != nil {
		logger.Warnf("[Directory] %s: building signed ingress documents failed: %v", peerID, docErr)
		// Preserve live published ingress documents instead of overwriting them
		// with nil on a transient build failure (R3-S07-03).
		n.ingressDocsMu.Lock()
		if n.lastPublishedDocs != nil && now.Before(n.lastPublishedDocsExpiry) {
			signedDocs = api.CloneSignedIngressDocuments(n.lastPublishedDocs)
		}
		n.ingressDocsMu.Unlock()
	}
	if signedDocs != nil {
		if dp, ok := n.Directory.(documentDirectoryProvider); ok {
			docCtx, docCancel := context.WithTimeout(ctx, directoryRequestTimeout)
			err := dp.ProvideWithDocuments(docCtx, api.PeerKey(peerID), signedDocs)
			docCancel()
			if err == nil {
				exp := signedIngressDocsExpireTime(signedDocs)
				n.ingressDocsMu.Lock()
				n.lastPublishedDocs = api.CloneSignedIngressDocuments(signedDocs)
				n.lastPublishedDocsExpiry = exp
				n.docPublishFailSince = time.Time{}
				n.ingressDocsMu.Unlock()
				return withheld
			}
			// Only fall back to a plain peer record (Documents: nil) immediately
			// when the router explicitly denied document publication, or when no
			// live published bundle exists to protect. On persistent non-denied
			// failures past half the record TTL, withdraw documents so the peer
			// record itself stays reachable (R3-S07-03).
			isDenied := strings.Contains(strings.ToLower(err.Error()), "denied") || strings.Contains(strings.ToLower(err.Error()), "does not grant")
			if isDenied {
				n.ingressDocsMu.Lock()
				n.lastPublishedDocs = nil
				n.lastPublishedDocsExpiry = time.Time{}
				n.docPublishFailSince = time.Time{}
				n.ingressDocsMu.Unlock()
				if ctx.Err() == nil && !errors.Is(err, errNoDirectoryRouter) {
					logger.Warnf("[Directory] %s: announcing signed ingress documents denied (falling back to plain peer record): %v", peerID, err)
				}
			} else {
				if ctx.Err() != nil || errors.Is(err, errNoDirectoryRouter) {
					return withheld
				}
				recordTTL := n.directorySettings().RecordTTL
				if recordTTL <= 0 {
					recordTTL = api.RecordTTL(api.DefaultReprovideInterval)
				}
				n.ingressDocsMu.Lock()
				hasLiveDocs := n.lastPublishedDocs != nil && now.Before(n.lastPublishedDocsExpiry)
				if n.docPublishFailSince.IsZero() {
					n.docPublishFailSince = now
				}
				persistentlyFailing := !hasLiveDocs || now.Sub(n.docPublishFailSince) >= recordTTL/2
				if persistentlyFailing {
					n.lastPublishedDocs = nil
					n.lastPublishedDocsExpiry = time.Time{}
				}
				n.ingressDocsMu.Unlock()
				if !persistentlyFailing {
					logger.Warnf("[Directory] %s: announcing signed ingress documents failed (will retry without clearing published documents): %v", peerID, err)
					return withheld
				}
				logger.Warnf("[Directory] %s: announcing signed ingress documents persistently failed (falling back to plain peer record to keep peer reachable): %v", peerID, err)
			}
		}
	} else if docErr == nil {
		n.ingressDocsMu.Lock()
		n.lastPublishedDocs = nil
		n.lastPublishedDocsExpiry = time.Time{}
		n.docPublishFailSince = time.Time{}
		n.ingressDocsMu.Unlock()
	}
	provideCtx, cancel := context.WithTimeout(ctx, directoryRequestTimeout)
	defer cancel()
	if err := n.Directory.Provide(provideCtx, api.PeerKey(peerID), ""); err != nil && ctx.Err() == nil && !errors.Is(err, errNoDirectoryRouter) {
		// With no router attached the directory client has said so already.
		logger.Warnf("[Directory] %s: announcing where this node is reached: %v", peerID, err)
	}
	return withheld
}

// LookupPeerDocuments fetches and offline-verifies targetPeer's signed ingress
// documents from the mesh directory via FindPeer.
func (n *AgentMeshNode) LookupPeerDocuments(ctx context.Context, targetPeer peer.ID) (*api.IngressDocumentBundle, error) {
	if n.peerIsRevoked(targetPeer) {
		return nil, fmt.Errorf("peer %s is revoked", targetPeer)
	}
	dl, ok := n.Directory.(documentDirectoryLookup)
	if !ok {
		return nil, errors.New("directory implementation does not support peer document lookup")
	}
	return dl.FindPeerDocuments(ctx, targetPeer)
}

// startReprovideLoop re-announces the node's services and its own record
// every reprovide interval of the mesh, read at each cycle so a control
// plane that changed it is followed at the next one.
func (n *AgentMeshNode) startReprovideLoop(ctx context.Context) {
	n.startBackground(func() {
		initialDelay := 5 * time.Second
		if n.config.DiscoveryInterval != "" {
			if d, err := time.ParseDuration(n.config.DiscoveryInterval); err == nil && d > 0 && d < initialDelay {
				initialDelay = d
			}
		}
		// Initial delay lets DHT bootstrap stabilize.
		timer := time.NewTimer(initialDelay)
		defer timer.Stop()

		retry := reprovideRetryInterval
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			case <-n.reprovideTrigger:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}

			interval := n.directorySettings().Reprovide
			next := interval
			if n.announceAll(ctx) > 0 {
				// A backend that is not answering yet is usually one that is
				// still starting. Waiting the full interval would leave it
				// undiscoverable for minutes after it came up.
				next = retry
				retry = min(retry*2, interval)
			} else {
				retry = reprovideRetryInterval
			}
			timer.Reset(next)
		}
	})
}

// directorySettings is how the mesh keeps its DHT, as last read from the
// control plane.
func (n *AgentMeshNode) directorySettings() api.DirectorySettings {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.directory
}

func (n *AgentMeshNode) directoryEpoch() (uint64, []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.directoryQuorumEpoch, slices.Clone(n.kademliaEpochSalt)
}

func (n *AgentMeshNode) handleSuppressionEvidence(ev *api.SuppressionEvidence, records []*api.SignedProviderRecord) {
	if n.config.OnSuppressionEvidence != nil {
		n.config.OnSuppressionEvidence(ev, records)
		return
	}
	logger.Warnw("[Directory] Candidate directory suppression evidence (pending challenge-window verification)",
		"kind", ev.GetKind().String(),
		"accused_router", ev.GetAccusedRouterPeerId(),
		"records", len(records),
	)
}

func (n *AgentMeshNode) directorySigner() (peer.ID, stdcrypto.Signer, []byte, time.Time, error) {
	if n.Host == nil {
		return "", nil, nil, time.Time{}, errors.New("node host not initialized")
	}
	sk := n.Host.Peerstore().PrivKey(n.Host.ID())
	if sk == nil {
		sk = n.config.PrivKey
	}
	signer, err := api.SignerFromLibp2pPrivKey(sk)
	if err != nil {
		return "", nil, nil, time.Time{}, err
	}
	if n.Store == nil {
		return "", nil, nil, time.Time{}, errors.New("node store not initialized")
	}
	cred, err := n.Store.Credential()
	if err != nil {
		return "", nil, nil, time.Time{}, err
	}
	rawBiscuit := cred.GetBiscuit()
	if len(rawBiscuit) == 0 {
		return "", nil, nil, time.Time{}, errors.New("no identity found")
	}
	var biscuitExpiry time.Time
	if opts := n.scopedVerifyOptions(time.Now()); len(opts.TrustedTier0) > 0 || len(opts.TrustedLegacy) > 0 {
		if _, _, _, exp, vErr := identity.VerifyBiscuitWithScope(rawBiscuit, n.Host.ID(), n.BiscuitTimeout, opts); vErr == nil && !exp.IsZero() {
			biscuitExpiry = exp
		}
	}
	if biscuitExpiry.IsZero() && cred.GetExpireTime() != nil {
		biscuitExpiry = cred.GetExpireTime().AsTime()
	}
	if biscuitExpiry.IsZero() {
		return "", nil, nil, time.Time{}, errors.New("provider biscuit expiry is unknown")
	}
	sealedBiscuit, err := identity.SealBiscuitForWire(rawBiscuit)
	if err != nil {
		return "", nil, nil, time.Time{}, fmt.Errorf("seal provider biscuit for directory: %w", err)
	}
	return n.Host.ID(), signer, sealedBiscuit, biscuitExpiry, nil
}

func (n *AgentMeshNode) directoryCommittee(key []byte) ([]peer.ID, bool, error) {
	n.mu.Lock()
	salt := slices.Clone(n.kademliaEpochSalt)
	roster := make([]*api.RouterInfo, len(n.stratum0Roster))
	for i, ri := range n.stratum0Roster {
		roster[i] = proto.Clone(ri).(*api.RouterInfo)
	}
	settings := n.directory
	n.mu.Unlock()
	stratified := settings.QuorumW > 0 || settings.QuorumR > 0 || (len(salt) == api.KademliaEpochSaltBytes && len(roster) > 0)
	if !stratified {
		return nil, false, nil
	}
	if len(salt) != api.KademliaEpochSaltBytes {
		return nil, true, errors.New("missing 32-byte kademlia epoch salt for stratified directory")
	}
	if len(roster) == 0 {
		return nil, true, errors.New("empty Stratum-0 roster for stratified directory")
	}
	committee, err := api.SelectCommittee(roster, salt, key, max(1, settings.Replication), int(settings.MaxPerHWFamily), int(settings.MaxPerOperator), int(settings.MinDomains))
	if err != nil {
		logger.Warnf("[Directory] SelectCommittee failed closed: %v", err)
		return nil, true, err
	}
	out := make([]peer.ID, 0, len(committee))
	for _, ri := range committee {
		if pid, err := peer.Decode(ri.GetPeerId()); err == nil {
			out = append(out, pid)
		}
	}
	return out, true, nil
}

func (n *AgentMeshNode) verifySignedDirectoryRecord(sr *api.SignedProviderRecord, now time.Time) error {
	pid, err := peer.Decode(sr.GetProviderPeerId())
	if err != nil {
		return err
	}
	if n.revocations.IsPeerIDBanned(pid) {
		return errors.New("provider is banned")
	}
	sealed, sErr := identity.IsBiscuitSealed(sr.GetProviderBiscuit())
	if sErr != nil || !sealed {
		return errors.New("provider_biscuit must be wire-sealed")
	}
	opts := n.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return errors.New("no trusted control plane keys")
	}
	claims, err := identity.InspectVerifiedBiscuitWithScope(sr.GetProviderBiscuit(), n.BiscuitTimeout, opts)
	if err != nil {
		return err
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, pid); err != nil {
		return err
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	if n.revocations.IsBiscuitRevoked(b, now) {
		return errors.New("provider biscuit is revoked")
	}
	if err := n.checkClaimsNotRevoked(claims, now); err != nil {
		return err
	}
	if sr.GetService() != "" {
		svcType, svcName, err := api.ServiceOfRecord(pid, sr.GetKey(), sr.GetService())
		if err != nil {
			return err
		}
		if svcName != "" {
			typeStr, err := api.ServiceTypeToString(svcType)
			if err != nil {
				return err
			}
			peerIDs := claims.PeerIDs()
			if !slices.Contains(peerIDs, pid.String()) {
				peerIDs = append(peerIDs, pid.String())
			}
			auditorFloorRank := n.auditorTierFloorForPeers(peerIDs, now)
			n.MeshPolicyMu.RLock()
			rules := slices.Clone(n.MeshPolicyRules)
			n.MeshPolicyMu.RUnlock()
			if err := identity.RequirePublishWithKey(b, verifyingKey, typeStr, svcName, rules, auditorFloorRank, n.BiscuitTimeout, claims.Tier1Scope); err != nil {
				return err
			}
			if sr.GetIngress() != nil {
				modeStr, err := api.IngressAuthModeToString(api.EffectiveIngressAuthMode(sr.GetIngress()))
				if err != nil {
					return err
				}
				if err := identity.RequireIngressWithKey(b, verifyingKey, typeStr, svcName, modeStr, rules, auditorFloorRank, n.BiscuitTimeout, claims.Tier1Scope); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (n *AgentMeshNode) IsConnected() bool {
	if n == nil || n.restoreFrozen.Load() {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.authenticatedRouters) == 0 {
		return false
	}
	for pid := range n.authenticatedRouters {
		if n.Host.Network().Connectedness(pid) == network.Connected {
			return true
		}
	}
	return false
}

// isAuthenticatedAndConnected reports whether this router was authenticated
// on a session that is still open. The router forgets a peer once its last
// connection drops, so a stale entry must not skip the handshake.
func (n *AgentMeshNode) isAuthenticatedAndConnected(router peer.ID) bool {
	if n == nil || n.restoreFrozen.Load() {
		return false
	}
	n.mu.Lock()
	authed := n.authenticatedRouters[router]
	n.mu.Unlock()
	return authed && n.Host.Network().Connectedness(router) == network.Connected
}

// authenticatedRouterIDs lists the routers this node passed the handshake
// with and is still connected to: the relays that will open a circuit for it.
func (n *AgentMeshNode) authenticatedRouterIDs() []peer.ID {
	n.mu.Lock()
	defer n.mu.Unlock()
	ids := make([]peer.ID, 0, len(n.authenticatedRouters))
	for pid := range n.authenticatedRouters {
		if n.Host.Network().Connectedness(pid) == network.Connected {
			ids = append(ids, pid)
		}
	}
	return ids
}

func (n *AgentMeshNode) LoadMeshConfig() ([]byte, []string, error) {
	return n.Store.LoadMeshConfig()
}

func (n *AgentMeshNode) LoadControlPlaneURL() (string, error) {
	return n.Store.LoadControlPlaneURL()
}

func (n *AgentMeshNode) SaveMeshConfig(pubKey []byte, addrs []string) error {
	return n.Store.SaveMeshConfig(pubKey, addrs)
}

func (n *AgentMeshNode) startConnectionMonitor(ctx context.Context, bootstrapDuration, checkInterval time.Duration, maxFailures int) {
	n.startBackground(func() {
		// Wait for initial bootstrap to complete
		select {
		case <-ctx.Done():
			return
		case <-time.After(bootstrapDuration):
		}

		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()

		consecutiveFailures := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n.sweepAdmissions(time.Now())
				stable, reconnected := checkRouterConnection(ctx, n)

				if stable {
					if consecutiveFailures > 0 {
						logger.Infof("[Monitor] Connection to router is stable. Resetting failure count.")
						consecutiveFailures = 0
					}
					continue
				}

				if reconnected {
					logger.Infof("[Monitor] Reconnected successfully. Announcing services again...")
					n.announceAll(ctx)
					consecutiveFailures = 0
					continue
				}

				consecutiveFailures++
				logger.Errorf("[Monitor] Failed to reconnect to a router. Consecutive failures: %d/%d", consecutiveFailures, maxFailures)
				if consecutiveFailures >= maxFailures {
					if !n.config.DisableFatalExit {
						logger.Fatalf("[Monitor] Failed to reconnect to a router for %d consecutive checks. Exiting to avoid network partition.", maxFailures)
					}
					logger.Errorf("[Monitor] Failed to reconnect to a router for %d consecutive checks; keeping embedded member running for background recovery.", maxFailures)
				}
			}
		}
	})
}

func (n *AgentMeshNode) RegisterStaticServices(ctx context.Context, services []api.ServiceConfig) error {
	// A router has to hold the node before a service can be announced, so
	// a registration right after enrollment waits for the first one.
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	timeout := time.After(10 * time.Second)

attached:
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("timeout waiting for a router before registering static services")
		case <-ticker.C:
			if n.IsConnected() {
				break attached
			}
		}
	}

	var errs []error
	for _, sCfg := range services {
		req, err := buildRegisterRequest(sCfg)
		if err != nil {
			logger.Errorf("[ServiceRegistry] %v", err)
			errs = append(errs, err)
			continue
		}
		if err := n.RegisterService(ctx, req); err != nil {
			logger.Errorf("[ServiceRegistry] Failed to register static service %s: %v", sCfg.Name, err)
			errs = append(errs, fmt.Errorf("failed to register static service %s: %w", sCfg.Name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("failed to register static services: %w", errors.Join(errs...))
	}
	logger.Infof("[ServiceRegistry] Successfully registered %d static services", len(services))
	return nil
}

// admitByRouters attaches the node to the routers it keeps and returns as
// soon as one has admitted it, retrying with RouterRedialDelay doubling
// between attempts, up to RouterAuthAttempts of them. Each attempt chooses
// afresh from the catalog, re-read from the control plane when it can be,
// so a router that is up but slow, as every router is while a fleet joins
// through it, admits the node on the next attempt, and a router that
// restarts with the labels a selector names is found when it is back. A
// router that refuses the credential ends it at once, and no router at all
// is reported as before. authenticated is false with a nil error only when
// the node knows of no router to admit it.
func (n *AgentMeshNode) admitByRouters(ctx context.Context) (authenticated bool, err error) {
	if len(n.routerCandidates()) == 0 {
		return false, nil
	}
	biscuitBytes, err := n.loadIdentityForAuth()
	if err != nil {
		return false, fmt.Errorf("fatal auth failure: %w", err)
	}
	delay := n.config.RouterRedialDelay
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			if refreshErr := n.refreshRouterCatalog(ctx); refreshErr != nil {
				logger.Debugf("[AuthN] Routers not re-read from the control plane: %v", refreshErr)
			}
		}
		targets := n.reserveRoutersToAttach()
		if len(targets) == 0 && n.IsConnected() {
			return true, nil
		}
		var fatal error
		if len(targets) > 0 {
			results := n.dialAndAttach(ctx, targets, biscuitBytes)
			for range targets {
				err := <-results
				if err == nil {
					return true, nil
				}
				if errors.Is(err, ErrFatalAuth) {
					fatal = err
				}
			}
		}
		if fatal != nil {
			return false, fmt.Errorf("fatal auth failure: %w", fatal)
		}
		if n.IsConnected() {
			return true, nil
		}
		if attempt >= n.config.RouterAuthAttempts || delay <= 0 {
			return false, errors.New("failed to authenticate with any router: all connection attempts failed")
		}
		logger.Warnf("[AuthN] No router admitted this node on attempt %d of %d; retrying in %s", attempt, n.config.RouterAuthAttempts, delay)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
}

// dialRouters runs authRouter against every router at once and delivers one
// outcome per router on the returned channel, in completion order. The
// channel is buffered for all of them, so a caller may stop reading early.
func (n *AgentMeshNode) dialRouters(ctx context.Context, routers []peer.AddrInfo, biscuitBytes []byte) <-chan error {
	results := make(chan error, len(routers))
	for _, router := range routers {
		go func() {
			err := n.authRouter(ctx, router, biscuitBytes)
			if err != nil {
				logger.Warnf("[AuthN] Failed to bootstrap and auth with router %s: %v", router.ID, err)
			}
			results <- err
		}()
	}
	return results
}

// redialRouter re-handshakes a router whose session just dropped, in the
// background, with a doubling delay between attempts. The connection monitor
// only acts once no router is left and only on its own interval, so without
// this a rollout that restarts the routers one after another, each faster
// than that interval, takes every session a member has before any is back;
// and a router that restarts alone is never re-handshaken at all, the
// member keeping one router fewer after each rollout. One redial per router
// runs at a time, and a router that stays away is left to the monitor.
func (n *AgentMeshNode) redialRouter(ctx context.Context, router peer.ID) {
	if n.config.RouterRedialDelay < 0 || n.tearingDown.Load() || ctx.Err() != nil {
		return
	}
	n.mu.Lock()
	if n.redialing == nil {
		n.redialing = map[peer.ID]bool{}
	}
	if n.redialing[router] {
		n.mu.Unlock()
		logger.Debugf("[AuthN] Router %s dropped while a redial of it is running; that redial checks the session before it ends", router)
		return
	}
	n.redialing[router] = true
	n.mu.Unlock()

	if !n.startBackground(func() {
		if n.redialUntilUp(ctx, router) {
			return
		}
		n.mu.Lock()
		delete(n.redialing, router)
		n.mu.Unlock()
	}) {
		n.mu.Lock()
		delete(n.redialing, router)
		n.mu.Unlock()
	}
}

// redialUntilUp runs the redial attempts of redialRouter and reports whether
// it released the redial's in-flight mark. It releases it only on a live
// session, through releaseRedialIfUp; on every other exit the mark is left
// to the caller.
func (n *AgentMeshNode) redialUntilUp(ctx context.Context, router peer.ID) bool {
	if n.tearingDown.Load() || ctx.Err() != nil {
		return false
	}
	biscuitBytes, err := n.loadIdentityForAuth()
	if err != nil {
		if n.tearingDown.Load() || ctx.Err() != nil {
			return false
		}
		logger.Errorf("[AuthN] Cannot redial router %s without an identity: %v", router, err)
		return false
	}
	delay := n.config.RouterRedialDelay
	for attempt := 1; attempt <= n.config.RouterRedialAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		if n.releaseRedialIfUp(router) {
			logger.Debugf("[AuthN] Router %s session was restored while its redial waited", router)
			return true
		}
		if !n.isAttached(router) {
			return false
		}
		addrs := n.Host.Peerstore().Addrs(router)
		if len(addrs) == 0 {
			logger.Warnf("[AuthN] Router %s dropped and no address for it is known; replacing it", router)
			n.detach(router)
			return false
		}
		err := n.authRouter(ctx, peer.AddrInfo{ID: router, Addrs: addrs}, biscuitBytes)
		if err == nil {
			if n.releaseRedialIfUp(router) {
				logger.Infof("[AuthN] Router %s re-admitted this node on redial %d", router, attempt)
				// A router that restarted lost this node's records.
				n.triggerReprovide()
				return true
			}
			// A drop since the handshake found this redial's mark and left
			// the session to it, or came before the session was recorded.
			logger.Warnf("[AuthN] Router %s admitted this node on redial %d and dropped it again", router, attempt)
		} else {
			if errors.Is(err, ErrFatalAuth) {
				logger.Warnf("[AuthN] Router %s refused this node's credential on redial: %v", router, err)
				n.detach(router)
				n.shun(router, n.config.RouterShunDuration)
				return false
			}
			logger.Debugf("[AuthN] Redial %d of router %s failed: %v", attempt, router, err)
		}
		delay *= 2
	}
	// Given up: the monitor tops up from the other routers, and this one
	// is a candidate again once it is back on /info and the shun lapses.
	logger.Warnf("[AuthN] Router %s did not keep a session with this node within %d redials; replacing it", router, n.config.RouterRedialAttempts)
	n.detach(router)
	n.shun(router, n.config.RouterShunDuration)
	return false
}

// releaseRedialIfUp ends a redial of router on a live session: it clears the
// redial's in-flight mark only while the session is up, and reports whether
// it did. It holds n.mu, as the disconnect handler does to clear the
// session, so a drop either came first and is seen here, and the redial goes
// on, or comes after, finds no mark and starts a redial of its own. The
// connection is checked as well as the session flag, since a drop that
// lands before the handshake records the session clears nothing.
func (n *AgentMeshNode) releaseRedialIfUp(router peer.ID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.authenticatedRouters[router] || n.Host.Network().Connectedness(router) != network.Connected {
		return false
	}
	delete(n.redialing, router)
	return true
}

func (n *AgentMeshNode) loadIdentityForAuth() ([]byte, error) {
	if n.Store == nil {
		return nil, fmt.Errorf("%w: no identity store", ErrFatalAuth)
	}
	biscuitBytes, err := n.Store.LoadIdentity()
	if err != nil {
		return nil, fmt.Errorf("%w: failed to load identity from store: %w", ErrFatalAuth, err)
	}
	if len(biscuitBytes) == 0 {
		return nil, fmt.Errorf("%w: no identity biscuit found in store", ErrFatalAuth)
	}
	n.SetIdentityCache(biscuitBytes)
	sealed := n.GetSealedIdentity()
	if len(sealed) == 0 {
		return nil, fmt.Errorf("%w: failed to seal identity biscuit for wire authentication", ErrFatalAuth)
	}
	return sealed, nil
}

// authRouter connects to one router over whichever of its addresses answers
// and runs the handshake, unless a live authenticated session to it already
// exists: Host.Connect is a no-op on an existing connection, but the
// handshake is not, and repeating it trips the router's per-peer handshake
// limiter. For the same reason two callers reaching for the same router at
// once, as the attach path and the directory path do when its connection
// comes up, run one handshake: the second waits for the first. The dial is
// bounded by RouterConnectTimeout so a router that is down does not hold
// its caller for long.
func (n *AgentMeshNode) authRouter(ctx context.Context, router peer.AddrInfo, biscuitBytes []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n.isAuthenticatedAndConnected(router.ID) {
		return nil
	}
	var ran atomic.Bool
	ch := n.authRouterSF.DoChan(string(router.ID), func() (any, error) {
		ran.Store(true)
		n.bgMu.Lock()
		if n.bgStopped || n.tearingDown.Load() {
			n.bgMu.Unlock()
			return nil, context.Canceled
		}
		baseCtx := n.runCtx
		n.bgWG.Add(1)
		n.bgMu.Unlock()
		defer n.bgWG.Done()
		if baseCtx == nil {
			baseCtx = context.WithoutCancel(ctx)
		}
		if n.isAuthenticatedAndConnected(router.ID) {
			return nil, nil
		}
		routerCtx, cancel := context.WithTimeout(baseCtx, n.config.RouterConnectTimeout)
		defer cancel()
		if err := n.Host.Connect(routerCtx, router); err != nil {
			if strings.Contains(err.Error(), "peer id mismatch") {
				return nil, fmt.Errorf("%w: %w", ErrFatalAuth, err)
			}
			return nil, fmt.Errorf("failed to connect to router %s at %v: %w", router.ID, router.Addrs, err)
		}
		if err := n.authenticateRouterSession(routerCtx, router.ID, biscuitBytes); err != nil {
			return nil, fmt.Errorf("router %s: %w", router.ID, err)
		}
		n.authOnce.Do(func() {
			close(n.authSuccess)
		})
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			if !ran.Load() && !n.isAuthenticatedAndConnected(router.ID) {
				return fmt.Errorf("router %s: the handshake in flight did not admit this node: %w", router.ID, res.Err)
			}
			return res.Err
		}
		if !n.isAuthenticatedAndConnected(router.ID) {
			return fmt.Errorf("router %s: the handshake in flight did not admit this node", router.ID)
		}
		return nil
	}
}

// ConnectAndAuthWithRouter connects to and authenticates with every router
// behind addr: one peer for a direct address, every router behind the name
// for a dnsaddr. They are dialed at once and all are waited for; it succeeds
// when at least one admitted this node.
func (n *AgentMeshNode) ConnectAndAuthWithRouter(ctx context.Context, addr multiaddr.Multiaddr) error {
	biscuitBytes, err := n.loadIdentityForAuth()
	if err != nil {
		return err
	}

	routers := routerPeers(ctx, []multiaddr.Multiaddr{addr})
	if len(routers) == 0 {
		return fmt.Errorf("no router peer behind %s", addr)
	}
	var connected bool
	var lastFatalErr error
	var errs []error
	results := n.dialRouters(ctx, routers, biscuitBytes)
	for range routers {
		err := <-results
		if err == nil {
			connected = true
			continue
		}
		errs = append(errs, err)
		if errors.Is(err, ErrFatalAuth) {
			lastFatalErr = err
		}
	}

	if connected {
		return nil
	}
	if lastFatalErr != nil {
		return lastFatalErr
	}
	return fmt.Errorf("failed to authenticate with any router addresses: %w", errors.Join(errs...))
}

// authenticateRouterSession runs the auth handshake with a router this host
// is connected to and records the session.
func (n *AgentMeshNode) authenticateRouterSession(ctx context.Context, router peer.ID, biscuitBytes []byte) error {
	if n.restoreFrozen.Load() {
		return ErrRestoreGateFrozen
	}
	s, err := n.Host.NewStream(ctx, router, api.AuthProtocolID)
	if err != nil {
		return fmt.Errorf("failed to open auth stream: %w", err)
	}
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))

	routerTags, _, err := n.performRouterAuthHandshakeWithTags(s, biscuitBytes, router)
	if err != nil {
		_ = s.Reset()
		return fmt.Errorf("handshake failed: %w", err)
	}
	_ = s.Close()

	// A router that closes the connection right after admitting the node can
	// do so before the session is recorded, and the disconnect handler then
	// finds none to clear. Recorded anyway, it would outlive the connection,
	// and the next connection to the router, which AutoRelay opens within
	// milliseconds, would make it look live although the router never
	// authenticated it. The swarm closes a connection before it notifies
	// the handler, and the handler takes n.mu, so a close either came first
	// and is seen here or comes after and clears what is recorded now.
	n.mu.Lock()
	if s.Conn().IsClosed() {
		n.mu.Unlock()
		return fmt.Errorf("router %s closed the connection as it admitted this node", router)
	}
	if n.authenticatedRouters == nil {
		n.authenticatedRouters = map[peer.ID]bool{}
	}
	if n.routerSessionEpoch == nil {
		n.routerSessionEpoch = map[peer.ID]uint64{}
	}
	n.authenticatedRouters[router] = true
	n.routerSessionEpoch[router]++
	n.RouterPeerID = router
	n.mu.Unlock()
	n.authPeerTags.Store(router, routerTags)

	// Post-store TOCTOU barrier: if a revocation or Stage-0 post-restore freeze
	// landed while the router handshake completed, evict and disconnect immediately.
	if n.restoreFrozen.Load() || n.revocations.IsPeerIDBanned(router) || n.isTokenCacheTagsRevoked(routerTags, time.Time{}, time.Now()) {
		n.forgetAdmission(router)
		if n.Host != nil {
			_ = n.Host.Network().ClosePeer(router)
		}
		return fmt.Errorf("%w: router %s credential revoked during handshake", ErrFatalAuth, router)
	}
	logger.Infof("[AuthN] Successfully authenticated with router via libp2p: %s", router)
	return nil
}

// readmitRetryDelays spaces the retries of a re-admission a router refused.
// A credential refreshed right after a key rotation is signed by a key the
// router may not have synced yet; it has within a few seconds, so the node
// asks again instead of waiting a monitor interval with no router.
var readmitRetryDelays = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}

// readmitRouters presents the current credential to every router this node
// holds an authenticated session with. A router admits a peer until the
// biscuit it was shown expires, whatever the connection does, so a refreshed
// credential must be shown on the live session or relay circuits to this
// node are refused once the old one lapses. A router that still refuses
// after the retries is dropped from the authenticated and attached sets so
// the connection monitor can dial and handshake it afresh.
func (n *AgentMeshNode) readmitRouters(ctx context.Context) {
	if n.Host == nil {
		return
	}
	biscuitBytes := n.GetSealedIdentity()
	if len(biscuitBytes) == 0 {
		return
	}
	for _, router := range n.authenticatedRouterIDs() {
		n.readmitRouter(ctx, router, biscuitBytes)
	}
}

func (n *AgentMeshNode) readmitRouter(ctx context.Context, router peer.ID, biscuitBytes []byte) {
	n.mu.Lock()
	startEpoch := n.routerSessionEpoch[router]
	n.mu.Unlock()

	var err error
	for attempt := 0; ; attempt++ {
		routerCtx, cancel := context.WithTimeout(ctx, n.config.RouterConnectTimeout)
		err = n.authenticateRouterSession(routerCtx, router, biscuitBytes)
		cancel()
		if err == nil {
			if attempt > 0 {
				logger.Infow("[AuthN] Router accepted the refreshed credential on retry", "router", router, "attempt", attempt+1)
			}
			return
		}
		if attempt >= len(readmitRetryDelays) {
			break
		}
		logger.Warnw("[AuthN] Router did not accept the refreshed credential; retrying", "router", router, "attempt", attempt+1, "retry_in", readmitRetryDelays[attempt], "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(readmitRetryDelays[attempt]):
		}
	}
	n.mu.Lock()
	// Do not erase a newer session recorded by a concurrent redialRouter or
	// authenticateRouterSession while this readmit was retrying (R3-C02-11).
	if n.routerSessionEpoch[router] != startEpoch && n.authenticatedRouters[router] {
		n.mu.Unlock()
		logger.Debugw("[AuthN] Ignoring stale readmit failure because a newer session is already active", "router", router)
		return
	}
	delete(n.authenticatedRouters, router)
	wasAttached := n.attached[router]
	n.mu.Unlock()
	logger.Warnw("[AuthN] Router did not accept the refreshed credential; detaching so the connection monitor will re-handshake", "router", router, "attempts", len(readmitRetryDelays)+1, "error", err)
	if wasAttached {
		// Remove from attached so reserveRoutersToAttach / TopUp can select
		// and re-handshake this router cleanly instead of orphaning it (R3-S07-02).
		n.detach(router)
	}
}

func (n *AgentMeshNode) performRouterAuthHandshake(s network.Stream, biscuitBytes []byte, expectedRouter peer.ID) (bool, error) {
	_, ok, err := n.performRouterAuthHandshakeWithTags(s, biscuitBytes, expectedRouter)
	return ok, err
}

func (n *AgentMeshNode) performRouterAuthHandshakeWithTags(s network.Stream, biscuitBytes []byte, expectedRouter peer.ID) (tokenCacheTags, bool, error) {
	if n.restoreFrozen.Load() {
		return tokenCacheTags{}, false, ErrRestoreGateFrozen
	}
	writer := msgio.NewVarintWriter(s)
	authFrame := &api.AuthFrame{Biscuit: biscuitBytes, QuorumMinEpoch: n.quorumMinEpoch.Load()}
	data, err := proto.Marshal(authFrame)
	if err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("marshal auth frame: %w", err)
	}
	if err := writer.WriteMsg(data); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("write auth frame: %w", err)
	}

	reader := msgio.NewVarintReaderSize(s, 1024*64)
	respMsg, err := reader.ReadMsg()
	if err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("read auth response: %w", err)
	}
	defer reader.ReleaseMsg(respMsg)

	var resp api.AuthResponse
	if err := proto.Unmarshal(respMsg, &resp); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("unmarshal auth response: %w", err)
	}

	if !resp.Success {
		return tokenCacheTags{}, false, fmt.Errorf("%w: auth failed: %s", ErrFatalAuth, resp.Error)
	}
	if err := n.checkPeerQuorumMinEpoch(resp.GetQuorumMinEpoch()); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("%w: %v", ErrFatalAuth, err)
	}

	// Mutual Auth: Verify server/router biscuit
	if len(resp.Biscuit) == 0 {
		return tokenCacheTags{}, false, fmt.Errorf("%w: remote router returned empty biscuit", ErrFatalAuth)
	}

	now := time.Now()
	opts := n.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return tokenCacheTags{}, false, fmt.Errorf("%w: no trusted control plane keys loaded", ErrFatalAuth)
	}

	if n.revocations.IsPeerIDBanned(expectedRouter) {
		return tokenCacheTags{}, false, fmt.Errorf("%w: router %s is banned", ErrFatalAuth, expectedRouter)
	}
	// Verify the router's biscuit using the control plane keys (supports local-dev, external KMS/HSM, or BFT threshold).
	claims, err := identity.InspectVerifiedBiscuitWithScope(resp.Biscuit, n.BiscuitTimeout, opts)
	if err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("%w: failed to verify router biscuit: %w", ErrFatalAuth, err)
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, expectedRouter); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("%w: failed to verify router biscuit binding: %w", ErrFatalAuth, err)
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	if n.IsBiscuitRevoked(b) {
		return tokenCacheTags{}, false, fmt.Errorf("%w: router %s biscuit is revoked", ErrFatalAuth, expectedRouter)
	}
	if err := n.checkClaimsNotRevoked(claims, now); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("%w: router %s credential revoked: %w", ErrFatalAuth, expectedRouter, err)
	}

	// Enforce role("router") inside the biscuit, under the key that verified.
	if err := identity.RequireRoleWithKey(b, verifyingKey, api.RoleRouter, n.BiscuitTimeout); err != nil {
		return tokenCacheTags{}, false, fmt.Errorf("%w: remote peer lacks router authorization role: %w", ErrFatalAuth, err)
	}

	tags := tagsFromVerifiedClaims(claims)
	if !slices.Contains(tags.PeerIDs, expectedRouter.String()) {
		tags.PeerIDs = append(tags.PeerIDs, expectedRouter.String())
	}
	return tags, true, nil
}

func (n *AgentMeshNode) StartRenewalLoop(ctx context.Context, issuerURL, clientID, clientSecret, jwtPath string) {
	src, continuous, err := ResolveTokenSource(ctx, TokenSourceConfig{
		Node:         n,
		IssuerURL:    issuerURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		JWTPath:      jwtPath,
	})
	if err != nil {
		logger.Warnf("Failed to resolve token source: %v", err)
		src = NewRefreshTokenSource(n, clientSecret)
	}
	if continuous && n.getTokenSource() == nil {
		n.SetTokenSource(src)
	}
	n.StartRenewalLoopWithSource(ctx, src)
}

func (n *AgentMeshNode) StartRenewalLoopWithSource(ctx context.Context, src TokenSource) {
	if src == nil {
		src = n.getTokenSource()
	}
	go func() {
		for {
			var renewAfter = DefaultRenewalFallback // Default fallback

			exp, err := n.Store.LoadIdentityExpiration()
			if err == nil && exp > 0 {
				expTime := time.Unix(exp, 0)
				duration := time.Until(expTime)
				if duration > RenewalThreshold {
					renewAfter = duration - RenewalBuffer
				} else if duration > 0 {
					renewAfter = duration / 2
					if renewAfter < 2*time.Second {
						renewAfter = 2 * time.Second
					}
				} else {
					renewAfter = 1 * time.Second
				}
			}

			fmt.Printf("[Auth] Next renewal in %v\n", renewAfter)
			timer := time.NewTimer(renewAfter)

			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				if n.IsRestoreFrozen() || n.IsCloneReenrollRequired() {
					logger.Debug("Skipping enrollment renewal while post-restore entropy gate is frozen.")
					continue
				}
				fmt.Println("Renewing enrollment...")

				// Try proactive biscuit token refresh first
				refreshErr := n.RefreshEnrollment(ctx)
				if refreshErr == nil {
					logger.Infof("Enrollment renewed successfully via proactive refresh.")
					continue
				}
				if errors.Is(refreshErr, ErrRestoreGateFrozen) || n.IsRestoreFrozen() || n.IsCloneReenrollRequired() {
					logger.Debug("Skipping enrollment renewal fallback while post-restore entropy gate is frozen.")
					continue
				}

				logger.Warnw("Proactive biscuit refresh failed, falling back to full OIDC/JWT re-enrollment", "error", refreshErr)

				var newJWT string
				var fetchErr error
				if src == nil {
					fetchErr = errors.New("no token source configured for renewal")
				} else {
					newJWT, fetchErr = src.FetchToken(ctx)
				}

				if fetchErr == nil {
					controlPlaneURL, loadErr := n.Store.LoadControlPlaneURL()
					if loadErr != nil {
						fetchErr = fmt.Errorf("failed to load control plane URL for renewal: %w", loadErr)
					} else {
						fetchErr = n.enroll(ctx, controlPlaneURL, newJWT, true)
					}
				}

				if fetchErr != nil {
					logger.Errorf("Renewal failed: %v", fetchErr)

					// Check if we are already expired and if so, die to avoid a split brain
					exp, loadErr := n.Store.LoadIdentityExpiration()
					if loadErr == nil && exp > 0 {
						if time.Now().After(time.Unix(exp, 0)) {
							logger.Fatalf("Identity expired and renewal failed. Exiting to avoid network partition.")
						}
					}
				} else {
					logger.Infof("Enrollment renewed successfully.")
				}
			}
		}
	}()
}

type RefreshError struct {
	StatusCode int
	Message    string
}

func (e *RefreshError) Error() string {
	return e.Message
}

// RefreshEnrollment trades the expiring biscuit token for a new one using a cryptographic challenge.
func (n *AgentMeshNode) RefreshEnrollment(ctx context.Context) error {
	n.refreshMu.Lock()
	defer n.refreshMu.Unlock()
	if n.IsRestoreFrozen() || n.IsCloneReenrollRequired() {
		return ErrRestoreGateFrozen
	}

	// 1. Fetch current biscuit
	currentBiscuit, err := n.Store.LoadIdentity()
	if err != nil {
		return fmt.Errorf("failed to load current identity: %w", err)
	}

	// 2. Load private key
	privKeyBytes, err := n.Store.LoadKey()
	if err != nil {
		return fmt.Errorf("failed to load private key: %w", err)
	}
	privKey, err := crypto.UnmarshalPrivateKey(privKeyBytes)
	if err != nil {
		return fmt.Errorf("corrupted private key: %w", err)
	}

	// 3. Derive peer ID from private key
	peerID, err := peer.IDFromPrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("failed to derive peer ID from private key: %w", err)
	}

	// 4. Construct request. peer_id lets the control plane find this node's
	// record when the biscuit's signing key has been retired and the biscuit
	// itself can no longer be verified (autonomous recovery, opt-in
	// server-side); it is cross-checked against the biscuit otherwise.
	var freshJWT string
	if ts := n.getTokenSource(); ts != nil {
		if tok, fetchErr := ts.FetchToken(ctx); fetchErr != nil {
			logger.Warnw("Failed to fetch fresh platform JWT for refresh attestation; attempting session-backed refresh", "error", fetchErr)
		} else {
			freshJWT = tok
		}
	}

	controlPlaneURL, err := n.Store.LoadControlPlaneURL()
	if err != nil {
		return fmt.Errorf("failed to load control plane URL: %w", err)
	}

	if !strings.HasPrefix(controlPlaneURL, "http://") && !strings.HasPrefix(controlPlaneURL, "https://") {
		return fmt.Errorf("control plane address must be an HTTP or HTTPS URL for renewal: %s", controlPlaneURL)
	}

	url := controlPlaneURL + "/refresh"
	b64Biscuit := base64.StdEncoding.EncodeToString(currentBiscuit)
	client := n.cpHTTPClient(30 * time.Second)
	resp, err := cpclient.DoWithChallenge(client, time.Now, func(timestamp int64) (*http.Request, error) {
		sig, err := privKey.Sign(api.RefreshChallenge(peerID.String(), timestamp))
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

	if resp.StatusCode == http.StatusForbidden {
		// Not fatal on its own: a 403 is a claim by whoever answered, and
		// only a verified MeshEvent_BANNED is the control plane's word. The
		// node keeps serving on its current biscuit until that expires.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxControlPlaneBodyBytes))
		return &RefreshError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("refresh refused (403 Forbidden): %s", string(body)),
		}
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxControlPlaneBodyBytes))
		return &RefreshError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("refresh failed with status %s: %s", resp.Status, string(body)),
		}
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

	// Same checks as enrollment: the token must be signed by a key this node
	// already trusts and carry the role it runs as, or a response from the
	// wrong party would replace a good identity with a useless one.
	if err := n.verifyOwnBiscuit(refreshResp.BiscuitToken); err != nil {
		return fmt.Errorf("refreshed biscuit rejected: %w", err)
	}

	// Save new biscuit and its expiration atomically under identityMu, aborting
	// if a post-restore freeze or clone rotation began while /refresh was in flight.
	if err := n.saveIdentityIfUnfrozen(refreshResp.BiscuitToken, expireUnix(refreshResp.ExpireTime)); err != nil {
		return fmt.Errorf("failed to save refreshed identity: %w", err)
	}
	n.recordIdentityKeySet()
	n.readmitRouters(ctx)

	return nil
}

// verifyOwnBiscuit checks a token the control plane handed this node: signed
// by a trusted key, bound to this peer, and carrying the configured role.
func (n *AgentMeshNode) verifyOwnBiscuit(token []byte) error {
	if len(token) == 0 {
		return errors.New("empty biscuit token")
	}
	opts := n.scopedVerifyOptions(time.Now())
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return errors.New("no trusted control plane keys loaded")
	}
	var peerID peer.ID
	if n.Host != nil {
		peerID = n.Host.ID()
	} else {
		privBytes, err := n.Store.LoadKey()
		if err != nil {
			return fmt.Errorf("load node key: %w", err)
		}
		priv, err := crypto.UnmarshalPrivateKey(privBytes)
		if err != nil {
			return fmt.Errorf("corrupted node key: %w", err)
		}
		if peerID, err = peer.IDFromPrivateKey(priv); err != nil {
			return err
		}
	}
	b, key, _, _, err := identity.VerifyBiscuitWithScope(token, peerID, n.BiscuitTimeout, opts)
	if err != nil {
		return err
	}
	if n.config.RequiredRole == "" {
		return nil
	}
	return identity.RequireRoleWithKey(b, key, n.config.RequiredRole, n.BiscuitTimeout)
}

func (n *AgentMeshNode) renewWithRefreshToken(ctx context.Context, clientSecret string) (string, error) {
	if n.Store == nil {
		return "", fmt.Errorf("store is not initialized")
	}

	refreshToken, err := n.Store.LoadRefreshToken()
	if err != nil {
		return "", fmt.Errorf("no refresh token available for renewal: %w", err)
	}

	storedIssuer, storedClientID, _, err := n.Store.LoadOIDCConfig()
	if err != nil {
		return "", fmt.Errorf("failed to load OIDC configuration: %w", err)
	}
	if storedIssuer == "" || storedClientID == "" {
		return "", fmt.Errorf("OIDC configuration is incomplete (issuer or client ID is empty)")
	}

	tokenURL, err := n.DiscoverTokenURL(ctx, storedIssuer)
	if err != nil {
		return "", fmt.Errorf("failed to discover OIDC endpoints for renewal: %w", err)
	}

	newJWT, newRefreshToken, err := n.RefreshJWT(ctx, tokenURL, storedClientID, clientSecret, refreshToken)
	if err != nil {
		return "", fmt.Errorf("failed to refresh JWT: %w", err)
	}

	if newRefreshToken != "" {
		if err := n.Store.SaveRefreshToken(newRefreshToken); err != nil {
			logger.Warnf("Failed to save updated refresh token: %v", err)
		}
	}

	return newJWT, nil
}

const (
	meshEventRateLimitDrop   = "rate_limit_drop"
	meshEventSpoofingAttempt = "spoofing_attempt"
	meshEventStaleEvent      = "stale_event"
	meshEventPolicyUpdate    = "policy_update"
	meshEventBanned          = "banned"
	meshEventKeyRotation     = "key_rotation"
)

// listenForControlPlaneEvents listens to the topic established by the control plane
func (n *AgentMeshNode) listenForControlPlaneEvents(ctx context.Context) {
	topic, err := n.PubSub.Join(api.GossipEvents)
	if err != nil {
		return
	}
	defer func() { _ = topic.Close() }()

	sub, err := topic.Subscribe()
	if err != nil {
		return
	}
	defer sub.Cancel()

	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return
		}

		// validateMeshEvent already rejected anything unsigned, malformed or
		// stale; what arrives here is a genuine control-plane event.
		var event api.MeshEvent
		if err := proto.Unmarshal(msg.Data, &event); err != nil {
			logger.Errorf("[Mesh Event] Failed to unmarshal event from %s: %v", msg.ReceivedFrom, err)
			continue
		}

		// Priority revocation, quarantine, and hardware-tier downgrade events
		// execute BEFORE the shared peer rate limiter so floods can never drop
		// or starve verified revocations.
		if api.IsPriorityRevocationEvent(event.Type) {
			if err := n.applyVerifiedRevocationEvent(&event); err != nil {
				logger.Warnf("[Mesh Event] skipped priority revocation event %v: %v", event.Type, err)
			}
			continue
		}

		if n.rateLimiter != nil && !n.rateLimiter.Allow(msg.GetFrom().String()) {
			logger.Warnw("[Mesh Event] rate limit exceeded, dropping message", "event", meshEventRateLimitDrop, "peer", msg.GetFrom().String())
			continue
		}

		switch event.Type {
		case api.MeshEvent_KEY_ROTATION:
			n.handleKeyRotationEvent(&event)
		case api.MeshEvent_POLICY_UPDATE:
			logger.Infow("[Mesh Event] policy update received, triggering sync", "event", meshEventPolicyUpdate, "peer", msg.ReceivedFrom.String())
			n.triggerControlPlaneSync()
		}
	}
}

func (n *AgentMeshNode) handleBannedEvent(event *api.MeshEvent) {
	if err := n.applyVerifiedRevocationEvent(event); err != nil {
		logger.Warnf("[Mesh Event] Dropping out-of-order BANNED event for peer %s: %v", event.GetPeerId(), err)
	}
}

func containsTrustedKey(keys []TrustedKey, key ed25519.PublicKey) bool {
	for _, tk := range keys {
		if bytes.Equal(tk.Key, key) {
			return true
		}
	}
	return false
}

// addTrustedKey appends a control plane public key to the trust set (no-op
// on duplicates) and persists the updated set so it survives restarts.
func (n *AgentMeshNode) addTrustedKey(key ed25519.PublicKey) {
	n.keysMu.Lock()
	if containsTrustedKey(n.trustedKeys, key) {
		n.keysMu.Unlock()
		return
	}
	n.trustedKeys = append(n.trustedKeys, TrustedKey{Key: key, ReceivedAt: time.Now()})
	snapshot := append([]TrustedKey(nil), n.trustedKeys...)
	n.keysMu.Unlock()
	n.persistTrustedKeys(snapshot)
}

func (n *AgentMeshNode) persistTrustedKeys(keys []TrustedKey) {
	if n.Store == nil {
		return
	}
	if err := n.Store.SaveTrustedKeys(keys); err != nil {
		logger.Errorf("Failed to persist trusted keys: %v", err)
	}
}

func (n *AgentMeshNode) handleKeyRotationEvent(event *api.MeshEvent) {
	if len(event.NewPublicKey) != ed25519.PublicKeySize {
		logger.Errorf("[Mesh Event] Key rotation failed: invalid public key size %d, expected %d", len(event.NewPublicKey), ed25519.PublicKeySize)
		return
	}
	logger.Infow("[Mesh Event] key rotation received", "event", meshEventKeyRotation, "key", fmt.Sprintf("%x", event.NewPublicKey))
	n.addTrustedKey(ed25519.PublicKey(event.NewPublicKey))
	n.triggerControlPlaneSync()
}

// pruneTrustedKeys drops the keys the control plane last vouched for more
// than gracePeriod ago, but always keeps the ones with the latest time: a
// node that cannot reach the control plane must not age out its whole trust
// set and lose the means to verify any peer or router. A /keys answer vouches
// for all its keys at once and its order does not say which is current, so
// the latest time keeps all of them, not the first one in the list.
func pruneTrustedKeys(keys []TrustedKey, now time.Time, gracePeriod time.Duration) []TrustedKey {
	if len(keys) == 0 {
		return keys
	}
	latest := keys[0].ReceivedAt
	for _, tk := range keys {
		if tk.ReceivedAt.After(latest) {
			latest = tk.ReceivedAt
		}
	}
	var active []TrustedKey
	for _, tk := range keys {
		if tk.ReceivedAt.Equal(latest) || now.Sub(tk.ReceivedAt) <= gracePeriod {
			active = append(active, tk)
		}
	}
	return active
}

func (n *AgentMeshNode) startKeyPruning(ctx context.Context, gracePeriod time.Duration) {
	if gracePeriod <= 0 {
		return
	}
	n.startBackground(func() {
		ticker := time.NewTicker(KeyPruningInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				n.sweepAdmissions(time.Now())
				logger.Info("[KeyPruning] Pruning expired keys...")
				n.keysMu.Lock()
				before := n.trustedKeys
				pruned := pruneTrustedKeys(before, time.Now(), gracePeriod)
				changed := len(pruned) != len(before)
				n.trustedKeys = pruned
				snapshot := append([]TrustedKey(nil), pruned...)
				n.keysMu.Unlock()
				for _, tk := range before {
					if !containsTrustedKey(pruned, tk.Key) {
						logger.Infow("[KeyPruning] dropped control plane key", "key", fmt.Sprintf("%x", tk.Key), "last_vouched", tk.ReceivedAt.UTC().Format(time.RFC3339), "grace_period", gracePeriod.String())
					}
				}
				if changed {
					n.persistTrustedKeys(snapshot)
				}
			case <-ctx.Done():
				return
			}
		}
	})
}

func (n *AgentMeshNode) verifyEvent(event *api.MeshEvent) bool {
	tier0 := n.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = n.getTrustedPublicKeys()
	}
	err := api.VerifyMeshEvent(event, legacy, tier0, time.Now(), FreshnessThreshold)
	return err == nil || errors.Is(err, api.ErrStaleMeshEvent)
}

func (n *AgentMeshNode) getTrustedPublicKeys() []ed25519.PublicKey {
	n.keysMu.RLock()
	defer n.keysMu.RUnlock()
	keys := make([]ed25519.PublicKey, 0, len(n.trustedKeys))
	for _, tk := range n.trustedKeys {
		keys = append(keys, tk.Key)
	}
	return keys
}

// authHandshakeTimeout bounds how long an unauthenticated peer may hold a
// /mesh/auth stream open: it has to send its frame and read the reply within
// it. Any internet peer can open these streams, so without a deadline each
// one is a goroutine held for as long as the peer likes. A var so tests can
// shorten it.
var authHandshakeTimeout = 10 * time.Second

// HandleAuthHandshake is the core libp2p stream handler for /mesh/auth/1.0.0.
// This is the "Admission Office" of the mesh node.
func (n *AgentMeshNode) HandleAuthHandshake(s network.Stream) {
	closeStream := func() {
		if err := s.Close(); err != nil {
			logger.Errorf("[AuthN] Failed to close auth stream: %v", err)
		}
	}
	remotePeer := s.Conn().RemotePeer()

	if n.revocations.IsPeerIDBanned(remotePeer) {
		logger.Warnf("[AuthN] Peer %s is revoked", remotePeer)
		closeStream()
		return
	}

	// A reset stream cannot be closed, so this refusal returns before the
	// deferred Close: it is this node's decision, not an error. The code
	// tells the peer why, so it reports a refusal rather than a
	// destination that did not answer (authResponseError).
	if n.handshakeLimiter != nil && !n.handshakeLimiter.Allow(remotePeer.String()) {
		logger.Warnf("[AuthN] Handshake rate limit exceeded for %s", remotePeer)
		_ = s.ResetWithError(network.StreamRateLimited)
		return
	}
	defer closeStream()

	if err := s.SetDeadline(time.Now().Add(authHandshakeTimeout)); err != nil {
		logger.Debugf("[AuthN] Failed to set handshake deadline for %s: %v", remotePeer, err)
	}

	reader := msgio.NewVarintReaderSize(s, 1024*64)
	msg, err := reader.ReadMsg()
	if err != nil {
		logger.Errorf("[AuthN] Failed to read handshake from %s: %v", remotePeer, err)
		return
	}
	defer reader.ReleaseMsg(msg)

	var exchange api.AuthFrame
	if err := proto.Unmarshal(msg, &exchange); err != nil {
		logger.Warnf("[AuthN] Invalid protobuf from %s", remotePeer)
		return
	}
	if n.restoreFrozen.Load() {
		logger.Warnf("[AuthN] Rejecting handshake from %s: post-restore entropy gate is frozen", remotePeer)
		return
	}
	if err := n.checkPeerQuorumMinEpoch(exchange.GetQuorumMinEpoch()); err != nil {
		logger.Warnf("[AuthN] Rejecting handshake from %s: %v", remotePeer, err)
		return
	}

	// Verify signature, expiry, RootKeyID class/Tier-1 scope ceiling, and
	// authority-block peer binding in one scoped verifier pass.
	now := time.Now()
	claims, err := identity.InspectVerifiedBiscuitWithScope(exchange.Biscuit, n.BiscuitTimeout, n.scopedVerifyOptions(now))
	if err != nil {
		logger.Warnf("[AuthN] Authorization failed for %s: %v", remotePeer, err)
		return
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, remotePeer); err != nil {
		logger.Warnf("[AuthN] Peer binding failed for %s: %v", remotePeer, err)
		return
	}
	expiry := claims.Expiration
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	if n.IsBiscuitRevoked(b) {
		logger.Warnf("[AuthN] Rejecting revoked biscuit for %s", remotePeer)
		return
	}
	if err := n.checkClaimsNotRevoked(claims, now); err != nil {
		logger.Warnf("[AuthN] Rejecting revoked credential for %s: %v", remotePeer, err)
		return
	}

	// A router that connects to this node (to forward external ingress, for
	// one) is admitted like any peer, and additionally remembered as a router
	// so routerHost protocols can serve it and refuse everyone else.
	isRouter := identity.RequireRoleWithKey(b, verifyingKey, api.RoleRouter, n.BiscuitTimeout) == nil
	n.admitPeer(remotePeer, expiry, isRouter)
	tags := tagsFromVerifiedClaims(claims)
	if !slices.Contains(tags.PeerIDs, remotePeer.String()) {
		tags.PeerIDs = append(tags.PeerIDs, remotePeer.String())
	}
	n.authPeerTags.Store(remotePeer, tags)
	// Post-store TOCTOU barrier: if a revocation or Stage-0 freeze landed
	// between checkClaimsNotRevoked and admitPeer/authPeerTags.Store, evict
	// and disconnect before writing ACK.
	if n.restoreFrozen.Load() || n.revocations.IsPeerIDBanned(remotePeer) || n.checkClaimsNotRevoked(claims, time.Now()) != nil {
		n.forgetAdmission(remotePeer)
		if n.Host != nil {
			_ = n.Host.Network().ClosePeer(remotePeer)
		}
		return
	}
	if isRouter {
		logger.Infof("[AuthN] Successfully authenticated peer %s as router", remotePeer)
	} else {
		logger.Infof("[AuthN] Successfully authenticated peer %s", remotePeer)
	}

	// Mutual response with our sealed identity, mirroring the router handler, so
	// peers can verify this node's attested facts (e.g. region) without ever
	// receiving an unsealed standing credential they could attenuate offline.
	writer := msgio.NewVarintWriter(s)
	respBytes, _ := proto.Marshal(&api.AuthResponse{Success: true, Biscuit: n.GetSealedIdentity(), QuorumMinEpoch: n.quorumMinEpoch.Load()})
	if err := writer.WriteMsg(respBytes); err != nil {
		logger.Errorf("[AuthN] Failed to write mutual ACK to %s: %v", remotePeer, err)
	}
}

func (n *AgentMeshNode) RegisterService(ctx context.Context, req *api.RegisterServiceRequest) error {
	if req.Service == nil {
		return fmt.Errorf("service field is required")
	}
	if req.Service.Name == "" || req.Service.Type == api.ServiceType_SERVICE_TYPE_UNSPECIFIED {
		return fmt.Errorf("service name and type are required")
	}
	if req.Backend == nil {
		return fmt.Errorf("service backend is required")
	}
	svc, err := NewServiceFromRequest(req)
	if err != nil {
		return err
	}
	return n.services.Register(ctx, svc)
}

func (n *AgentMeshNode) UnregisterService(ctx context.Context, serviceName string) error {
	return n.services.Unregister(ctx, serviceName)
}

// withdrawTimeout bounds what a node leaving the mesh waits for its
// records to be withdrawn: a few round trips to the routers it holds.
const withdrawTimeout = 5 * time.Second

// Teardown withdraws the node's records from the directory, cancels internal
// background loops, detaches all registered services, closes the libp2p host,
// and waits for background goroutines to exit cleanly so post-Teardown store
// closes never race (R3-C02-09). Store is owned by the caller and is not
// closed here.
func (n *AgentMeshNode) Teardown() error {
	n.tearingDown.Store(true)
	if n.services != nil && n.Directory != nil && n.Host != nil {
		ctx, cancel := context.WithTimeout(context.Background(), withdrawTimeout)
		n.services.WithdrawAll(ctx)
		if err := n.Directory.Withdraw(ctx, api.PeerKey(n.Host.ID())); err != nil {
			if errors.Is(err, errNoDirectoryRouter) {
				logger.Debugf("[Directory] Withdrawing this node's record skipped: %v", err)
			} else {
				logger.Warnf("[Directory] Withdrawing this node's record: %v", err)
			}
		}
		cancel()
	}
	n.bgMu.Lock()
	n.bgStopped = true
	cancel := n.runCancel
	n.runCancel = nil
	n.runCtx = nil
	n.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if n.services != nil {
		n.services.TeardownAll()
	}
	var errs []error
	if n.Host != nil {
		if err := n.Host.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	n.bgWG.Wait()
	if n.cpTransport != nil {
		n.cpTransport.CloseIdleConnections()
	}
	return errors.Join(errs...)
}

// transportOptions mirrors libp2p.DefaultTransports, installing the mesh
// custom-CA TLS client config on the WebSocket dialer when --ca-cert is set
// so /tls/ws and /wss dials to agentmesh-one verify against the same CA.
func (n *AgentMeshNode) transportOptions() libp2p.Option {
	fipsActive := n.config.FIPS || fipsmode.Active()
	return fipsp2p.TransportOptionsWithTLS(fipsActive, nil, nil, n.meshTLSConfig())
}

func (n *AgentMeshNode) IsServiceRegistered(serviceName string) bool {
	_, ok := n.services.Get(serviceName)
	return ok
}

// Bound DHT lookups and per-peer catalog fan-out so a partially
// reachable mesh can't wedge a discovery call indefinitely.
const (
	dhtLookupTimeout       = 5 * time.Second
	discoveryFanoutTimeout = 40 * time.Second
)

// findProviders asks the directory who provides key and keeps their
// addresses for the dials that follow.
func (n *AgentMeshNode) findProviders(ctx context.Context, key []byte) ([]peer.AddrInfo, error) {
	if n.Directory == nil {
		return nil, fmt.Errorf("the directory is not up")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, dhtLookupTimeout)
	defer cancel()
	found, err := n.Directory.FindProviders(lookupCtx, key, n.config.DHTLookupLimit)
	if errors.Is(err, errNoDirectoryRouter) {
		// A member not yet on the mesh knows of nobody; the lookup is
		// counted as failed, the caller sees an empty mesh.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	providers := make([]peer.AddrInfo, 0, len(found))
	for _, p := range found {
		// A revoked peer's record outlives its ban, so without this every
		// service lookup fans out a doomed dial and returns one fewer
		// usable provider.
		if n.peerIsRevoked(p.ID) {
			continue
		}
		logger.Debugf("[Discovery] Provider %s is reached at %v", p.ID, p.Addrs)
		rememberAddrs(n.Host.Peerstore(), p)
		providers = append(providers, p)
	}
	return providers, nil
}

// findProvidersStrict asks the directory who provides key and fails closed
// whenever the node has no connected directory router (never swallowing
// errNoDirectoryRouter as an empty result).
func (n *AgentMeshNode) findProvidersStrict(ctx context.Context, key []byte) ([]peer.AddrInfo, error) {
	if n.Host == nil || !n.IsConnected() || n.AttachedRouters() == 0 {
		return nil, fmt.Errorf("mesh is disconnected (%w)", errNoDirectoryRouter)
	}
	if n.Directory == nil {
		return nil, fmt.Errorf("the directory is not up")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, dhtLookupTimeout)
	defer cancel()
	found, err := n.Directory.FindProviders(lookupCtx, key, n.config.DHTLookupLimit)
	if err != nil {
		return nil, err
	}
	providers := make([]peer.AddrInfo, 0, len(found))
	for _, p := range found {
		if n.peerIsRevoked(p.ID) {
			continue
		}
		logger.Debugf("[Discovery] Provider %s is reached at %v", p.ID, p.Addrs)
		rememberAddrs(n.Host.Peerstore(), p)
		providers = append(providers, p)
	}
	return providers, nil
}

// hasRemoteServiceStrict reports whether any remote mesh peer serves
// {serviceType, serviceName}, failing closed on disconnect or directory errors.
func (n *AgentMeshNode) hasRemoteServiceStrict(ctx context.Context, serviceType api.ServiceType, serviceName string) (bool, error) {
	key, err := api.ServiceKey(serviceType, serviceName)
	if err != nil {
		return false, err
	}
	peers, err := n.findProvidersStrict(ctx, key)
	if err != nil {
		return false, err
	}
	for _, p := range peers {
		if p.ID != n.Host.ID() {
			return true, nil
		}
	}
	return false, nil
}

// FindProvidersByName returns peers hosting a specific {type, name} service.
func (n *AgentMeshNode) FindProvidersByName(ctx context.Context, serviceType api.ServiceType, serviceName string) ([]peer.AddrInfo, error) {
	key, err := api.ServiceKey(serviceType, serviceName)
	if err != nil {
		return nil, err
	}
	return n.findProviders(ctx, key)
}

// FindProvidersByType returns peers hosting at least one service of the given type.
func (n *AgentMeshNode) FindProvidersByType(ctx context.Context, serviceType api.ServiceType) ([]peer.AddrInfo, error) {
	key, err := api.ServiceKey(serviceType, "")
	if err != nil {
		return nil, err
	}
	return n.findProviders(ctx, key)
}

// localProxyURL builds the loopback URL clients use to reach a remote service.
func (n *AgentMeshNode) localProxyURL(peerID peer.ID, typeStr, serviceName string) string {
	host := n.BoundHTTPAddr
	if host == "" {
		// Socket-only node: any host works once the caller dials the socket.
		host = "localhost"
	}
	return fmt.Sprintf("http://%s/mesh/%s/%s/%s",
		host, peerID.String(), typeStr, serviceName)
}

// DiscoverRemoteServices dispatches to the named or type-only path
// based on whether serviceName is provided.
func (n *AgentMeshNode) DiscoverRemoteServices(ctx context.Context, serviceType api.ServiceType, serviceName string) ([]*api.DiscoveredProvider, error) {
	typeStr, err := api.ServiceTypeToString(serviceType)
	if err != nil {
		return nil, err
	}
	if serviceName == "" {
		return n.discoverServicesByType(ctx, serviceType, typeStr)
	}
	return n.discoverServicesByName(ctx, serviceType, typeStr, serviceName)
}

// DiscoverRemoteServicesStream performs service discovery and streams results down the returned channel.
// The channel is closed automatically when discovery completes or the context is cancelled.
func (n *AgentMeshNode) DiscoverRemoteServicesStream(ctx context.Context, serviceType api.ServiceType, serviceName string) (<-chan *api.DiscoveredProvider, error) {
	typeStr, err := api.ServiceTypeToString(serviceType)
	if err != nil {
		return nil, err
	}

	out := make(chan *api.DiscoveredProvider, 16)

	go func() {
		defer close(out)

		if serviceName != "" {
			peers, err := n.FindProvidersByName(ctx, serviceType, serviceName)
			if err != nil {
				logger.Errorf("[Discovery] FindProvidersByName failed: %v", err)
				return
			}
			for _, p := range peers {
				if p.ID == n.Host.ID() {
					continue
				}
				select {
				case <-ctx.Done():
					return
				case out <- &api.DiscoveredProvider{
					PeerId:        p.ID.String(),
					LocalProxyUrl: n.localProxyURL(p.ID, typeStr, serviceName),
					SrvName:       serviceName,
				}:
				}
			}
			return
		}

		peers, err := n.FindProvidersByType(ctx, serviceType)
		if err != nil {
			logger.Errorf("[Discovery] FindProvidersByType failed: %v", err)
			return
		}

		fanoutCtx, cancel := context.WithTimeout(ctx, discoveryFanoutTimeout)
		defer cancel()

		concurrency := n.config.DiscoveryConcurrency
		if concurrency <= 0 {
			concurrency = 10
		}
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for _, p := range peers {
			if p.ID == n.Host.ID() {
				continue
			}
			wg.Add(1)
			go func(peerID peer.ID) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-fanoutCtx.Done():
					return
				}
				services, err := n.fetchRemoteServiceCatalog(fanoutCtx, peerID, typeStr)
				if err != nil {
					logger.Warnf("[Discovery] catalog fetch from %s failed: %v", peerID, err)
					return
				}
				for _, info := range services {
					dp := &api.DiscoveredProvider{
						PeerId:         peerID.String(),
						LocalProxyUrl:  n.localProxyURL(peerID, typeStr, info.Name),
						SrvName:        info.Name,
						SrvDescription: info.Description,
					}
					select {
					case <-fanoutCtx.Done():
						return
					case out <- dp:
					}
				}
			}(p.ID)
		}
		wg.Wait()
	}()

	return out, nil
}

// discoverServicesByName: targeted DHT lookup, no fan-out.
func (n *AgentMeshNode) discoverServicesByName(ctx context.Context, serviceType api.ServiceType, typeStr, serviceName string) ([]*api.DiscoveredProvider, error) {
	peers, err := n.FindProvidersByName(ctx, serviceType, serviceName)
	if err != nil {
		return nil, err
	}
	discovered := []*api.DiscoveredProvider{}
	for _, p := range peers {
		if p.ID == n.Host.ID() {
			continue
		}
		discovered = append(discovered, &api.DiscoveredProvider{
			PeerId:        p.ID.String(),
			LocalProxyUrl: n.localProxyURL(p.ID, typeStr, serviceName),
			SrvName:       serviceName,
		})
	}
	return discovered, nil
}

// discoverServicesByType: rendezvous lookup → parallel list_local_services
// fan-out → flat catalog. Failed peers are dropped with a log line.
func (n *AgentMeshNode) discoverServicesByType(ctx context.Context, serviceType api.ServiceType, typeStr string) ([]*api.DiscoveredProvider, error) {
	peers, err := n.FindProvidersByType(ctx, serviceType)
	if err != nil {
		return nil, err
	}
	logger.Infof("[Discovery] FindProvidersByType returned %d peers", len(peers))

	fanoutCtx, cancel := context.WithTimeout(ctx, discoveryFanoutTimeout)
	defer cancel()

	type peerCatalog struct {
		peerID   peer.ID
		services []*api.ServiceInfo
	}
	results := make(chan peerCatalog, len(peers))
	concurrency := n.config.DiscoveryConcurrency
	if concurrency <= 0 {
		concurrency = 10
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.ID == n.Host.ID() {
			continue
		}
		wg.Add(1)
		go func(peerID peer.ID) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-fanoutCtx.Done():
				return
			}
			services, err := n.fetchRemoteServiceCatalog(fanoutCtx, peerID, typeStr)
			if err != nil {
				logger.Warnf("[Discovery] catalog fetch from %s failed: %v", peerID, err)
				return
			}
			results <- peerCatalog{peerID: peerID, services: services}
		}(p.ID)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	discovered := []*api.DiscoveredProvider{}
	for r := range results {
		for _, info := range r.services {
			discovered = append(discovered, &api.DiscoveredProvider{
				PeerId:         r.peerID.String(),
				LocalProxyUrl:  n.localProxyURL(r.peerID, typeStr, info.Name),
				SrvName:        info.Name,
				SrvDescription: info.Description,
			})
		}
	}
	return discovered, nil
}

// ListLocalServices returns services registered on this node. If
// typeFilter is SERVICE_TYPE_UNSPECIFIED, all services are returned.
func (n *AgentMeshNode) ListLocalServices(typeFilter api.ServiceType) []*api.ServiceInfo {
	return n.services.List(typeFilter)
}

type readCloserWithCount struct {
	io.ReadCloser
	bytesRead atomic.Int64
}

func (rc *readCloserWithCount) Read(p []byte) (int, error) {
	n, err := rc.ReadCloser.Read(p)
	rc.bytesRead.Add(int64(n))
	return n, err
}

type responseWriterWithCount struct {
	http.ResponseWriter
	bytesWritten atomic.Int64
	statusCode   int
}

func (w *responseWriterWithCount) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytesWritten.Add(int64(n))
	return n, err
}

func (w *responseWriterWithCount) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *responseWriterWithCount) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriterWithCount) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (n *AgentMeshNode) StartIngressServer(ctx context.Context) error {
	listener, err := gostream.Listen(n.Host, "/libp2p-http")
	if err != nil {
		return err
	}

	server := &http.Server{
		// Bound header-read time only: proxied backend responses can stream.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.restoreFrozen.Load() {
				http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
				return
			}
			rc := &readCloserWithCount{ReadCloser: r.Body}
			r.Body = rc
			wc := &responseWriterWithCount{ResponseWriter: w, statusCode: http.StatusOK}
			w = wc

			var remotePeer peer.ID
			var target string

			defer func() {
				peerIDStr := ""
				if remotePeer != "" {
					peerIDStr = remotePeer.String()
				}
				finalTarget := target
				if finalTarget == "" {
					finalTarget = "unauthenticated_or_failed"
				}
				logger.Infow("Stream Accounting",
					"peer_id", peerIDStr,
					"target", finalTarget,
					"protocol", "/libp2p-http",
					"bytes_read", rc.bytesRead.Load(),
					"bytes_written", wc.bytesWritten.Load(),
				)
			}()

			// The path is remote-controlled and the peer is not yet authorized:
			// it is logged only after VerifyBiscuitToken passes.
			path := r.URL.Path
			// Policy is decided on the /{type}/{name} prefix; a ".." or empty "//"
			// segment in what follows could resolve to a sibling service or bypass
			// egress path_prefix matching on a shared backend.
			if api.HasDotSegment(path) || strings.Contains(path, "//") {
				http.Error(w, "Invalid path", http.StatusBadRequest)
				return
			}
			parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
			if len(parts) < 2 {
				http.Error(w, "Invalid path", http.StatusBadRequest)
				return
			}
			serviceTypeStr := parts[0]
			serviceName := parts[1]
			upstreamPath := ""
			if len(parts) > 2 {
				upstreamPath = parts[2]
			}

			serviceType, err := api.ParseServiceType(serviceTypeStr)
			if err != nil || serviceType == api.ServiceType_SERVICE_TYPE_UNSPECIFIED {
				http.Error(w, "Invalid service type", http.StatusBadRequest)
				return
			}

			// Extract biscuit from X-Mesh-Biscuit header
			biscuitB64 := r.Header.Get(api.HeaderMeshBiscuit)
			if biscuitB64 == "" {
				http.Error(w, "Missing X-Mesh-Biscuit header", http.StatusUnauthorized)
				return
			}
			biscuitBytes, err := base64.StdEncoding.DecodeString(biscuitB64)
			if err != nil {
				http.Error(w, "Invalid X-Mesh-Biscuit encoding", http.StatusBadRequest)
				return
			}

			// Parse remote peer from RemoteAddr
			remotePeer, err = peer.Decode(r.RemoteAddr)
			if err != nil {
				http.Error(w, "Invalid remote peer", http.StatusBadRequest)
				return
			}
			if n.rateLimiter != nil && !n.rateLimiter.Allow(remotePeer.String()) {
				logger.Warnf("[Ingress] Rate limit exceeded for %s", remotePeer)
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}

			target = strings.ToLower(serviceTypeStr) + "://" + serviceName
			reqCtx := RequestContext{
				PeerID:   remotePeer,
				User:     "", // Extracted implicitly if needed, or left empty
				Protocol: "/libp2p-http",
				Target:   target,
				// The path policy sees is the one the backend will see, decided
				// here so it can never be the routing prefix.
				HTTP: &HTTPRequestFacts{Method: r.Method, Path: "/" + upstreamPath},
			}
			var tunnelPort int
			var isTCPTunnel bool
			egressMetricDest := egressDestinationUnknown
			if serviceType == api.ServiceType_SERVICE_TYPE_EGRESS {
				if svc, ok := n.services.GetTyped(serviceType, serviceName); ok {
					reqCtx.Egress = egressFactsFor(svc)
					egressMetricDest = serviceName
				}
				if r.Method == http.MethodConnect || strings.EqualFold(r.Header.Get("Upgrade"), HeaderMeshTunnelUpgrade) {
					p, pErr := strconv.Atoi(strings.TrimSpace(r.Header.Get(HeaderMeshEgressPort)))
					if pErr != nil || p <= 0 || p > 65535 {
						recordEgressDecision(egressMetricDest, egressOutcomeDeny)
						refuse(w, http.StatusBadRequest, "Invalid X-Mesh-Egress-Port header", proxyStatusDenied)
						return
					}
					tunnelPort = p
					isTCPTunnel = true
					reqCtx.HTTP = &HTTPRequestFacts{Method: http.MethodConnect, Path: ""}
					reqCtx.Egress = &EgressFacts{Host: serviceName, Port: tunnelPort}
				}
			}
			if !isTCPTunnel && biscuitHasDeclassifyBlock(biscuitBytes, n.inboundVerifyOptions()) {
				if _, lErr := n.VerifyLocalBiscuit(biscuitBytes); lErr == nil {
					var callerCloneGen uint64
					if rawGen := strings.TrimSpace(r.Header.Get(headerMeshCloneGen)); rawGen != "" {
						parsedGen, gErr := strconv.ParseUint(rawGen, 10, 64)
						if gErr != nil {
							refuse(w, http.StatusBadRequest, "Invalid X-Mesh-Clone-Gen header", proxyStatusDenied)
							return
						}
						callerCloneGen = parsedGen
					}
					payloadDigest, bErr := bufferDeclassifyPayload(r, remotePeer.String(), callerCloneGen, upstreamPath)
					if bErr != nil {
						status := http.StatusBadRequest
						if errors.Is(bErr, errDeclassifyBodyTooLarge) {
							status = http.StatusRequestEntityTooLarge
						}
						refuse(w, status, bErr.Error(), proxyStatusDenied)
						return
					}
					reqCtx.PayloadSHA256 = payloadDigest
				}
			}
			if serviceType == api.ServiceType_SERVICE_TYPE_MCP {
				preCtx := reqCtx
				preCtx.AllowMCPStreamInit = true
				preCtx.PreCheckOnly = true
				if err := n.VerifyBiscuitToken(biscuitBytes, preCtx); err != nil {
					logger.Warnf("[Ingress] AuthZ Denied for %s: %v", remotePeer, err)
					refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
					return
				}
				mcpTool, allowInit, err := inspectMCPHTTPRequestBody(r)
				if err != nil {
					refuse(w, http.StatusRequestEntityTooLarge, err.Error(), proxyStatusDenied)
					return
				}
				reqCtx.MCPTool = mcpTool
				reqCtx.AllowMCPStreamInit = allowInit
			}

			// Verify authorization
			authStartedAt := time.Now()
			verified, err := n.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
			if err != nil {
				logger.Warnf("[Ingress] AuthZ Denied for %s: %v", remotePeer, err)
				if serviceType == api.ServiceType_SERVICE_TYPE_EGRESS {
					recordEgressDecision(egressMetricDest, egressOutcomeDeny)
				}
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			if serviceType == api.ServiceType_SERVICE_TYPE_EGRESS {
				recordEgressDecision(egressMetricDest, egressOutcomeAllow)
			}

			if verified.usedDeclassify {
				sanitizeDeclassifiedHTTPHeaders(r)
			}
			// Strip any caller-nominated Connection hop-by-hop headers (preserving a
			// legitimate Upgrade handshake token) and caller-supplied Cookie /
			// X-Mesh-* headers BEFORE stamping transport-verified identity
			// attribution headers so ReverseProxy cannot strip them.
			sanitizeInboundConnectionHeaders(r.Header)
			for name := range r.Header {
				lower := strings.ToLower(name)
				if lower == "cookie" || strings.HasPrefix(lower, "x-mesh-") {
					delete(r.Header, name)
				}
			}
			r.Header.Set(api.HeaderPeerID, remotePeer.String())
			r.Header.Set(api.HeaderMeshOrigin, api.MeshOriginRemote)
			reqCtxWithCaller := WithCallerBiscuit(r.Context(), biscuitBytes)
			if verified.usedDeclassify && len(reqCtx.PayloadSHA256) == sha256.Size {
				reqCtxWithCaller = withDeclassifiedPayload(reqCtxWithCaller, reqCtx.PayloadSHA256, verified.consumedDeclassifyNonces)
			}
			if isTCPTunnel {
				reqCtxWithCaller = WithEgressTunnelPort(reqCtxWithCaller, tunnelPort)
			}
			claims, cErr := n.VerifyLocalBiscuit(biscuitBytes)
			if cErr != nil {
				logger.Warnf("[Ingress] VerifyLocalBiscuit failed for %s (%s): %v", remotePeer, truncateForLog(target), cErr)
				if serviceType == api.ServiceType_SERVICE_TYPE_ACP {
					refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
					return
				}
			} else if claims != nil {
				if p := claims.Principal(); p != "" {
					r.Header.Set(api.HeaderMeshPrincipal, p)
				}
				if len(claims.Roles) > 0 {
					r.Header.Set(api.HeaderMeshRoles, strings.Join(claims.Roles, ","))
				}
				if formattedClaims := api.FormatClaims(claims.Claims); formattedClaims != "" {
					r.Header.Set(api.HeaderMeshClaims, formattedClaims)
				}
				if formattedLabels := api.FormatLabels(claims.Labels); formattedLabels != "" {
					r.Header.Set(api.HeaderMeshLabels, formattedLabels)
				}
				actorNode := claims.ActorNodePeerID
				if actorNode == "" {
					actorNode = claims.NodePeerID
				}
				if actorNode == "" {
					actorNode = remotePeer.String()
				}
				r.Header.Set(api.HeaderMeshActorNode, actorNode)
				if t := claims.InnermostTaskName(); t != "" {
					r.Header.Set(api.HeaderMeshTask, t)
				}
			}
			if verified != nil {
				actorNode := verified.actorNode
				revIDs := slices.Clone(verified.revocationIDs)
				reqCtxWithCaller = WithVerifiedCaller(reqCtxWithCaller, VerifiedCaller{
					PeerID:     remotePeer.String(),
					NodePeerID: verified.nodePeerID,
					User:       verified.user,
					Email:      verified.email,
					Roles:      slices.Clone(verified.roles),
					Claims:     verified.claims,
					ExpiresAt:  verified.effectiveExp,
					CheckRevoked: func() error {
						return n.checkCallerRevoked(remotePeer, actorNode, revIDs)
					},
				})
			}

			// Under the type the policy was evaluated on: a same-named service
			// of another type is not what the caller was granted.
			svc, ok := n.services.GetTyped(serviceType, serviceName)
			if !ok {
				logger.Errorf("[Ingress] Service not found: %s", truncateForLog(target))
				http.Error(w, "Service not found", http.StatusNotFound)
				return
			}
			if svc.Handler() == nil {
				logger.Errorf("[Ingress] Service %s has nil handler", serviceName)
				http.Error(w, "Service not found", http.StatusNotFound)
				return
			}
			logger.Infof("[Ingress] %s from %s: forwarding to service %s, upstreamPath: %q", r.Method, remotePeer, serviceName, truncateForLog(upstreamPath))

			if upstreamPath == "" {
				r.URL.Path = "/"
				if len(parts) == 2 {
					r.Header.Set(api.HeaderMeshNoTrailingSlash, "true")
				}
			} else {
				r.URL.Path = "/" + upstreamPath
			}
			r.URL.RawPath = ""

			var streamTags tokenCacheTags
			if verified != nil {
				streamTags = verified.streamTags
			}
			reqStreamCtx, cleanupStream, revoked := n.registerHTTPStream(w, r.WithContext(reqCtxWithCaller), streamTags, authStartedAt)
			if revoked {
				refuse(w, http.StatusForbidden, "Authorization revoked", proxyStatusDenied)
				return
			}
			defer cleanupStream()

			outReq := r.WithContext(reqStreamCtx)
			if serviceType == api.ServiceType_SERVICE_TYPE_MCP && verified != nil && len(verified.pinnedManifest) == sha256.Size {
				var digest [sha256.Size]byte
				copy(digest[:], verified.pinnedManifest)
				n.serveHTTPMCPWithPinnedDigest(w, outReq, target, remotePeer.String(), digest, svc.Handler())
				return
			}
			svc.Handler().ServeHTTP(w, outReq)
		}),
	}

	n.startBackground(func() {
		logger.Infof("[Ingress] Starting P2P HTTP server on protocol /libp2p-http")
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorf("[Ingress] Server error: %v", err)
		}
	})

	n.startBackground(func() {
		<-ctx.Done()
		if err := server.Close(); err != nil {
			logger.Errorf("[Ingress] Failed to close server: %v", err)
		}
		if err := listener.Close(); err != nil {
			logger.Errorf("[Ingress] Failed to close listener: %v", err)
		}
	})

	return nil
}

// sanitizeInboundConnectionHeaders removes every header nominated in the
// caller's Connection header and cleans Connection itself (retaining only
// "Upgrade" when a valid Upgrade header is present) so downstream
// httputil.ReverseProxy instances cannot delete verified attribution headers
// stamped by the node (R3-S07-01 / R3-C01-15).
func sanitizeInboundConnectionHeaders(h http.Header) {
	hasUpgradeToken := false
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			if strings.EqualFold(name, "upgrade") {
				hasUpgradeToken = true
				continue
			}
			h.Del(name)
		}
	}
	h.Del("Connection")
	if hasUpgradeToken && strings.TrimSpace(h.Get("Upgrade")) != "" {
		h.Set("Connection", "Upgrade")
	}
}

// announceFilter selects which of the host's addresses are published to the
// mesh (via Identify and DHT provider records). Relay addresses always pass:
// their IP belongs to the router, and dropping one would strand a node behind
// NAT. The routers the node holds a reservation on are added as circuit
// addresses: AutoRelay publishes those only for a router on a public IP, and
// a mesh on private or loopback addresses would otherwise publish no path to
// a node that is reachable through its routers alone.
func (n *AgentMeshNode) announceFilter(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	announcePrivate := n.config.AnnouncePrivateAddrs == nil || *n.config.AnnouncePrivateAddrs
	if !n.config.AllowLoopback || !announcePrivate {
		var filtered []multiaddr.Multiaddr
		for _, addr := range addrs {
			if hasCircuit(addr) {
				filtered = append(filtered, addr)
				continue
			}
			if !n.config.AllowLoopback && isLoopbackOrLinkLocal(addr) {
				continue
			}
			if !announcePrivate && isPrivateIP(addr) {
				continue
			}
			filtered = append(filtered, addr)
		}
		addrs = filtered
	}
	extra := n.reservedCircuitAddrs(addrs)
	if len(extra) == 0 {
		return addrs
	}
	out := make([]multiaddr.Multiaddr, 0, len(addrs)+len(extra))
	out = append(out, addrs...)
	return append(out, extra...)
}

// reservedCircuitAddrs is one <router>/p2p/<id>/p2p-circuit address per
// address of each router AutoRelay holds a reservation on, leaving out those
// already in have.
func (n *AgentMeshNode) reservedCircuitAddrs(have []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	if n.connMgr == nil {
		return nil
	}
	seen := make(map[string]bool, len(have))
	for _, a := range have {
		seen[a.String()] = true
	}
	var out []multiaddr.Multiaddr
	for _, c := range n.routerCandidates() {
		if !n.connMgr.IsProtected(c.ID, autorelayTag) {
			continue
		}
		circuit := multiaddr.StringCast("/p2p/" + c.ID.String() + "/p2p-circuit")
		for _, addr := range c.Addrs {
			full := addr.Encapsulate(circuit)
			if !seen[full.String()] {
				seen[full.String()] = true
				out = append(out, full)
			}
		}
	}
	return out
}

func isLoopbackOrLinkLocal(addr multiaddr.Multiaddr) bool {
	for _, proto := range addr.Protocols() {
		if proto.Code != multiaddr.P_IP4 && proto.Code != multiaddr.P_IP6 {
			continue
		}
		value, err := addr.ValueForProtocol(proto.Code)
		if err != nil {
			continue
		}
		ip := net.ParseIP(value)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return true
		}
	}
	return false
}

func isPrivateIP(addr multiaddr.Multiaddr) bool {
	for _, proto := range addr.Protocols() {
		if proto.Code != multiaddr.P_IP4 && proto.Code != multiaddr.P_IP6 {
			continue
		}
		value, err := addr.ValueForProtocol(proto.Code)
		if err != nil {
			continue
		}
		ip := net.ParseIP(value)
		if ip == nil {
			continue
		}
		if ip.IsPrivate() {
			return true
		}
	}
	return false
}

func hasCircuit(addr multiaddr.Multiaddr) bool {
	for _, proto := range addr.Protocols() {
		if proto.Code == multiaddr.P_CIRCUIT {
			return true
		}
	}
	return false
}

// SetTrustedTier0Keys pins external KMS/HSM or BFT threshold Tier-0 root verifying keys keyed by
// unified 32-bit RootKeyID for /keys v2, /info, /revocations, and /policies
// verification. Invalid key IDs and nil/typed-nil keys are ignored.
func (n *AgentMeshNode) SetTrustedTier0Keys(keys map[uint32]stdcrypto.PublicKey) {
	n.keysMu.Lock()
	if len(keys) == 0 {
		n.trustedTier0Keys = nil
		n.lastKeysEpoch = 0
		n.intermediateCerts = nil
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
		n.trustedTier0Keys = cp
	}
	n.keysMu.Unlock()
}

func (n *AgentMeshNode) cloneTrustedTier0KeysLocked() map[uint32]stdcrypto.PublicKey {
	if len(n.trustedTier0Keys) == 0 {
		return nil
	}
	cp := make(map[uint32]stdcrypto.PublicKey, len(n.trustedTier0Keys))
	for k, v := range n.trustedTier0Keys {
		cp[k] = v
	}
	return cp
}

func (n *AgentMeshNode) getTrustedTier0Keys() map[uint32]stdcrypto.PublicKey {
	n.keysMu.RLock()
	defer n.keysMu.RUnlock()
	return n.cloneTrustedTier0KeysLocked()
}

func (n *AgentMeshNode) syncMeshPolicy(ctx context.Context) error {
	controlPlaneURL, err := n.Store.LoadControlPlaneURL()
	if err != nil || controlPlaneURL == "" {
		return fmt.Errorf("control plane URL not found in store")
	}

	token := n.GetIdentity()
	if len(token) == 0 {
		return fmt.Errorf("node has no identity token to fetch mesh policy")
	}

	policyResp, err := n.controlPlane(controlPlaneURL).FetchPolicy(ctx, token)
	if err != nil {
		return fmt.Errorf("failed to fetch mesh policy: %w", err)
	}

	// The rendered text is the contract every member evaluates; a node does
	// not derive rules from roles and bindings itself. A control plane that
	// still sends those fields predates the contract.
	if len(policyResp.ProtoReflect().GetUnknown()) > 0 {
		return fmt.Errorf("control plane %s predates datalog_rules in its policy response; upgrade the control plane", controlPlaneURL)
	}
	tier0 := n.getTrustedTier0Keys()
	var trusted []ed25519.PublicKey
	if len(tier0) == 0 {
		trusted = n.getTrustedPublicKeys()
	}
	if len(trusted) == 0 && len(tier0) == 0 {
		return errors.New("verify /policies: no trusted control plane keys loaded")
	}
	if len(policyResp.GetSignature()) == 0 {
		return errors.New("verify /policies: unsigned response rejected")
	}
	if err := api.VerifyPolicyResponse(policyResp, trusted, tier0, time.Now()); err != nil {
		return fmt.Errorf("verify /policies: %w", err)
	}
	rules, err := api.ParseDatalogRules(policyResp.DatalogRules)
	if err != nil {
		return fmt.Errorf("mesh policy carries an unparseable rule: %w", err)
	}
	if err := api.ValidateGatewayPolicy(policyResp.GetGatewayPolicy()); err != nil {
		return fmt.Errorf("mesh policy carries an invalid gateway_policy: %w", err)
	}

	var gpClone *api.GatewayPolicy
	if gp := policyResp.GetGatewayPolicy(); gp != nil {
		gpClone = proto.Clone(gp).(*api.GatewayPolicy)
	}

	n.MeshPolicyMu.Lock()
	if n.meshPolicyEpoch > 0 {
		if policyResp.GetPolicyEpoch() < n.meshPolicyEpoch {
			last := n.meshPolicyEpoch
			n.MeshPolicyMu.Unlock()
			return fmt.Errorf("verify /policies: policy_epoch rollback (%d < %d)", policyResp.GetPolicyEpoch(), last)
		}
		if policyResp.GetPolicyEpoch() == n.meshPolicyEpoch && (!slices.Equal(n.meshPolicyTexts, policyResp.DatalogRules) || !proto.Equal(n.gatewayPolicy, gpClone)) {
			n.MeshPolicyMu.Unlock()
			return fmt.Errorf("verify /policies: policy_epoch %d reused with different rules", n.meshPolicyEpoch)
		}
	}
	changed := n.meshPolicyEpoch > 0 && !slices.Equal(n.meshPolicyTexts, policyResp.DatalogRules)
	gpChanged := !proto.Equal(n.gatewayPolicy, gpClone)
	n.MeshPolicyRules = rules
	n.meshPolicyTexts = slices.Clone(policyResp.DatalogRules)
	n.meshPolicyEpoch = policyResp.GetPolicyEpoch()
	n.gatewayPolicy = gpClone
	gpCallback := n.onGatewayPolicyChange
	n.MeshPolicyMu.Unlock()

	logger.Infof("Successfully synchronized mesh policy (%d rules)", len(rules))
	if changed {
		// The publish grants part of the mesh policy feed RequirePublish, which
		// the label gate consults only while it has no cached verdict. Drop the
		// verdicts so a withdrawn grant takes effect now instead of after
		// labelGateTTL.
		n.purgeLabelGateVerdicts()
	}
	if gpChanged && gpCallback != nil {
		var cbCopy *api.GatewayPolicy
		if gpClone != nil {
			cbCopy = proto.Clone(gpClone).(*api.GatewayPolicy)
		}
		gpCallback(cbCopy)
	}
	if changed && n.reprovideTrigger != nil {
		// The policy decides what this node may publish; a record the
		// directory refused under the previous one is announced again now.
		logger.Info("Mesh policy changed; announcing this node's records again")
		n.triggerReprovide()
	}
	return nil
}

// SetOnGatewayPolicyChange registers a callback invoked whenever syncMeshPolicy
// observes a change in the control-plane GatewayPolicy.
func (n *AgentMeshNode) SetOnGatewayPolicyChange(fn func(*api.GatewayPolicy)) {
	if n == nil {
		return
	}
	n.MeshPolicyMu.Lock()
	n.onGatewayPolicyChange = fn
	n.MeshPolicyMu.Unlock()
}

// GatewayPolicy returns a copy of the control-plane-synced GatewayPolicy, or
// nil when none is set.
func (n *AgentMeshNode) GatewayPolicy() *api.GatewayPolicy {
	if n == nil {
		return nil
	}
	n.MeshPolicyMu.RLock()
	gp := n.gatewayPolicy
	n.MeshPolicyMu.RUnlock()
	if gp == nil {
		return nil
	}
	return proto.Clone(gp).(*api.GatewayPolicy)
}

// SetManagedPolicy installs or clears the OS/MDM-managed policy enforced by
// this node's egress label gate. The policy is defensively cloned so callers
// cannot race with concurrent egress floor readers.
func (n *AgentMeshNode) SetManagedPolicy(mp *api.ManagedPolicy) {
	if n == nil {
		return
	}
	cloned := mp.Clone()
	n.MeshPolicyMu.Lock()
	n.managedPolicy = cloned
	n.MeshPolicyMu.Unlock()
	// The floor is part of the verdict cache key, so a change would miss the
	// old entries rather than reuse them; purging keeps the invariant that no
	// verdict outlives the policy it was reached under, and reclaims the
	// entries the new key shape will never look up again.
	n.purgeLabelGateVerdicts()
}

// ManagedPolicy returns a defensive copy of the OS/MDM-managed policy attached
// to this node, or nil.
func (n *AgentMeshNode) ManagedPolicy() *api.ManagedPolicy {
	if n == nil {
		return nil
	}
	n.MeshPolicyMu.RLock()
	mp := n.managedPolicy.Clone()
	n.MeshPolicyMu.RUnlock()
	return mp
}

// reportNodeCatalog self-reports this node's local service list to the
// control plane (see internal/controlplane/catalog.go's HandleNodeCatalog),
// so an admin console can show mesh-wide service topology.
func (n *AgentMeshNode) reportNodeCatalog(ctx context.Context) error {
	controlPlaneURL, err := n.Store.LoadControlPlaneURL()
	if err != nil || controlPlaneURL == "" {
		return fmt.Errorf("control plane URL not found in store")
	}

	token := n.GetIdentity()
	if len(token) == 0 {
		return fmt.Errorf("node has no identity token to report its catalog")
	}

	services := n.ListLocalServices(api.ServiceType_SERVICE_TYPE_UNSPECIFIED)
	if err := n.controlPlane(controlPlaneURL).ReportCatalog(ctx, token, services); err != nil {
		return fmt.Errorf("failed to report node catalog: %w", err)
	}
	return nil
}

// startCatalogReportLoop reports the local catalog once after initialDelay
// and then every interval, each wait stretched by up to a tenth of interval
// so a fleet started together does not hit the control plane in lockstep.
// A failure is logged at Warn once and at Debug while it persists: the
// usual causes (control plane unreachable, path not routed) do not change
// from one tick to the next.
func (n *AgentMeshNode) startCatalogReportLoop(ctx context.Context, initialDelay, interval time.Duration) {
	if interval <= 0 {
		interval = 1 * time.Minute
	}
	if initialDelay <= 0 {
		initialDelay = 5 * time.Second
	}

	n.startBackground(func() {
		wait := initialDelay
		failures := 0
		for {
			timer := time.NewTimer(wait + time.Duration(rand.Int63n(int64(interval/10)+1)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			wait = interval

			err := n.reportNodeCatalog(ctx)
			switch {
			case err != nil && failures == 0:
				logger.Warnf("Node catalog report failed: %v", err)
			case err != nil:
				logger.Debugf("Node catalog report still failing (%d consecutive): %v", failures+1, err)
			case failures > 0:
				logger.Infof("Node catalog report recovered after %d failures", failures)
			}
			if err != nil {
				failures++
			} else {
				failures = 0
			}
		}
	})
}

// Services returns the node's local service registry (available after Start).
func (n *AgentMeshNode) Services() *ServiceRegistry {
	return n.services
}

func (n *AgentMeshNode) rawEgressHandler() http.Handler {
	n.egressOnce.Do(func() {
		n.egressHandler = createEgressProxy(n)
	})
	return n.egressHandler
}

// EgressHandler returns an in-process HTTP handler that routes
// /mesh/<peer_id>/<type>/<name>[/<path>] requests over authenticated libp2p
// streams, enforcing provider Biscuit, label, egress-floor, and publish-grant
// verification as well as A2A AgentCard rewriting.
func (n *AgentMeshNode) EgressHandler() http.Handler {
	return withNotRestoreFrozen(n, withCallerOrTokenAuth(n, "", false, n.rawEgressHandler()))
}

// InferenceHandler returns an OpenAI-compatible HTTP handler serving
// GET /v1/models, POST /v1/chat/completions, and POST /v1/completions backed
// by local and remote inference://* services on the mesh.
func (n *AgentMeshNode) InferenceHandler() http.Handler {
	facade := newOpenAIFacade(n, n.rawEgressHandler())
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", facade.handleModels)
	mux.HandleFunc("/v1/chat/completions", facade.handleCompletions)
	mux.HandleFunc("/v1/completions", facade.handleCompletions)
	return withNotRestoreFrozen(n, withCallerOrTokenAuth(n, "", true, mux))
}
