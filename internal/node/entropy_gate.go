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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

var (
	// ErrRestoreGateFrozen is returned whenever an operation is attempted while
	// the node's 2-stage post-restore entropy gate is frozen awaiting a verified
	// Stage-1 quorum reseed (or post-clone identity adoption).
	ErrRestoreGateFrozen = errors.New("post-restore entropy gate is frozen awaiting quorum reseed")

	// ErrStaleQuorumEpoch is returned when an incoming AuthFrame or AuthResponse
	// advertises a quorum_min_epoch strictly below this peer's monotonic floor.
	ErrStaleQuorumEpoch = errors.New("peer quorum_min_epoch is below local monotonic floor")

	// ErrEntropyUninitialized is returned by EntropyRead before the gate has
	// completed a reseed or been initialized with entropy state.
	ErrEntropyUninitialized = errors.New("post-restore entropy state is not initialized")

	// ErrEntropyInjectorMissing is returned when CompleteRestoreReseed is called
	// without a configured kernel entropy injector (fail closed so Linux
	// crypto/rand is never silently left cloned).
	ErrEntropyInjectorMissing = errors.New("kernel entropy injector is not configured")
)

const (
	restoreMinLocalSeedBytes = 32
	restoreKernelSeedBytes   = 64
	restoreCloneNonceInfo    = "agentmesh:clone-nonce:v1"
	restoreKernelRNGInfo     = "agentmesh:kernel-rng:v1"
	restoreCloneIdentityInfo = "agentmesh:clone-identity:v1"
	restoreEntropyStreamInfo = "agentmesh:entropy-stream:v1:"
)

type pendingRestoreState struct {
	freezeSeq        uint64
	prk0             [sha256.Size]byte
	cloneNonce       [api.RestoreReseedNonceBytes]byte
	vmgenid          []byte
	oldPeerID        peer.ID
	prevEpoch        uint64
	vmgenidChanged   bool
	partitionAllowed bool
}

// RestoreReseedResult reports the outcome of a verified Stage-2 entropy gate
// transition. When CloneReenrollRequired is true, the kernel/HKDF CSPRNG has
// been reseeded, a fresh divergent Ed25519 key persisted via Store.SaveKey, and
// any prior twin Biscuit wiped (unless a verified fresh_biscuit bound to
// NewPeerID was supplied). Because n.Host and n.config.PrivKey are read without
// restoreMu and ingress listeners stay bound to the original host, restoreFrozen
// remains true permanently on this instance; callers must stop/close this node
// and start a fresh AgentMeshNode against the same Store (loading the persisted
// key and re-enrolling under NewPeerID when no identity is present).
type RestoreReseedResult struct {
	CloneDetected         bool
	VMGenIDChanged        bool
	CloneReenrollRequired bool
	CloneGeneration       uint64
	EntropyEpoch          uint64
	QuorumMinEpoch        uint64
	NewPeerID             peer.ID
	NewIdentityKey        crypto.PrivKey
}

// IsRestoreFrozen reports whether the post-restore entropy gate is currently
// frozen (blocking readiness, libp2p dials/accepts, ingress, sidecar handlers,
// and all outbound HTTP except the narrow Stage-1 reseed endpoint on the
// configured control plane).
func (n *AgentMeshNode) IsRestoreFrozen() bool {
	if n == nil {
		return false
	}
	return n.restoreFrozen.Load()
}

// IsCloneReenrollRequired reports whether Stage 2 detected a clone/vmgenid
// change and is holding restoreFrozen permanently on this instance until the
// caller stops it and restarts a fresh AgentMeshNode using the persisted
// divergent Ed25519 key.
func (n *AgentMeshNode) IsCloneReenrollRequired() bool {
	if n == nil {
		return false
	}
	return n.cloneReenrollRequired.Load()
}

// QuorumMinEpoch returns this node's monotonic minimum quorum epoch floor.
// Note: AuthFrame.quorum_min_epoch / AuthResponse.quorum_min_epoch are
// unauthenticated advisory fields enforced against honest stale peers; full
// cryptographic rollback defense is anchored on Tier-0-signed /info and
// Biscuit epoch verification.
func (n *AgentMeshNode) QuorumMinEpoch() uint64 {
	if n == nil {
		return 0
	}
	return n.quorumMinEpoch.Load()
}

// AdvanceQuorumMinEpoch monotonically raises this node's quorum_min_epoch floor.
func (n *AgentMeshNode) AdvanceQuorumMinEpoch(epoch uint64) {
	if n == nil || epoch == 0 {
		return
	}
	for {
		cur := n.quorumMinEpoch.Load()
		if epoch <= cur {
			return
		}
		if n.quorumMinEpoch.CompareAndSwap(cur, epoch) {
			return
		}
	}
}

// EntropyEpoch returns the monotonic count of completed post-restore reseeds.
func (n *AgentMeshNode) EntropyEpoch() uint64 {
	if n == nil {
		return 0
	}
	return n.entropyEpoch.Load()
}

// SetEntropyInjector installs the callback invoked during Stage 2 to inject
// 64 bytes of mixed HKDF-derived seed material into the kernel CSPRNG. Passing
// nil makes CompleteRestoreReseed fail closed with ErrEntropyInjectorMissing.
// Injectors must not call back into n (restoreMu is held during invocation).
func (n *AgentMeshNode) SetEntropyInjector(fn func([]byte) error) {
	if n == nil {
		return
	}
	n.restoreMu.Lock()
	n.entropyInjector = fn
	n.restoreMu.Unlock()
}

// EnableKernelEntropyInjection configures Stage 2 to call ioctl(RNDADDENTROPY)
// followed by ioctl(RNDRESEEDCRNG) on Linux, failing closed if the kernel
// rejects either call (e.g. missing CAP_SYS_ADMIN).
func (n *AgentMeshNode) EnableKernelEntropyInjection() {
	n.SetEntropyInjector(injectKernelEntropy)
}

// DerivedPeerID returns the fresh divergent peer.ID derived during the most
// recent clone-detected Stage-2 restore, or "" if none was derived.
func (n *AgentMeshNode) DerivedPeerID() peer.ID {
	if n == nil {
		return ""
	}
	n.restoreMu.Lock()
	defer n.restoreMu.Unlock()
	return n.derivedPeerID
}

// DerivedIdentityKey returns the fresh Ed25519 libp2p private key derived
// during the most recent clone-detected Stage-2 restore, or nil if none.
func (n *AgentMeshNode) DerivedIdentityKey() crypto.PrivKey {
	if n == nil {
		return nil
	}
	n.restoreMu.Lock()
	defer n.restoreMu.Unlock()
	return n.derivedIdentityKey
}

func normalizedOrigin(raw string) (scheme, host, port string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", "", false
	}
	port = u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme, host, port, true
}

// CheckOutboundAllowed enforces the Stage-1 narrow bootstrap channel while the
// entropy gate is frozen. targetURL must be an absolute URL whose normalized
// (scheme, host, port) matches the configured control plane URL, with no query,
// fragment, userinfo, backslashes, or percent-encoded path ambiguity, and whose
// exact path equals api.RestoreReseedPath (or api.PartitionReseedPath when
// BeginRestoreFreeze enabled partitionAllowed). Fails closed if no control plane URL
// is configured.
func (n *AgentMeshNode) CheckOutboundAllowed(targetURL string) error {
	if n == nil || !n.restoreFrozen.Load() {
		return nil
	}
	if strings.ContainsAny(targetURL, "?#\\") {
		return ErrRestoreGateFrozen
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return ErrRestoreGateFrozen
	}
	if u.RawPath != "" && u.RawPath != u.Path {
		return ErrRestoreGateFrozen
	}
	ts, th, tp, ok := normalizedOrigin(targetURL)
	if !ok {
		return ErrRestoreGateFrozen
	}
	cpURL, err := n.controlPlaneURL()
	if err != nil || cpURL == "" {
		return ErrRestoreGateFrozen
	}
	cs, ch, cp, ok := normalizedOrigin(cpURL)
	if !ok || ts != cs || th != ch || tp != cp {
		return ErrRestoreGateFrozen
	}
	if u.Path == api.RestoreReseedPath {
		return nil
	}
	if u.Path == api.PartitionReseedPath {
		n.restoreMu.Lock()
		allowed := n.pendingRestore != nil && n.pendingRestore.partitionAllowed
		n.restoreMu.Unlock()
		if allowed {
			return nil
		}
	}
	return ErrRestoreGateFrozen
}

func (n *AgentMeshNode) checkPeerQuorumMinEpoch(incoming uint64) error {
	if n == nil {
		return nil
	}
	local := n.quorumMinEpoch.Load()
	if local > 0 && incoming < local {
		return fmt.Errorf("%w: got %d, require >= %d", ErrStaleQuorumEpoch, incoming, local)
	}
	return nil
}

// BeginRestoreFreeze executes Stage 0 of the 2-stage post-restore entropy gate:
//  1. Advances freezeSeq, freezes restoreFrozen, and clears any stale
//     pendingRestore BEFORE validation so an invalid/interrupted freeze stays
//     fail-closed and cannot be unfrozen by an earlier in-flight response.
//  2. Terminates all tracked active streams, clears authenticatedRouters,
//     authPeers, authRouters, and authPeerTags, and closes all libp2p conns.
//  3. Derives PRK_0 = HKDF-Extract(localSeed [|| prevPRK], vmgenid || u64(prevEpoch))
//     and 32-byte clone_nonce_hw = HKDF-Expand(PRK_0, "agentmesh:clone-nonce:v1", 32).
//
// If localSeed is empty, 64 bytes are read from crypto/rand.Reader.
func (n *AgentMeshNode) BeginRestoreFreeze(vmgenid, localSeed []byte, oldPeerID peer.ID, partitionAllowed bool) (*api.RestoreReseedRequest, error) {
	if n == nil {
		return nil, errors.New("node is nil")
	}
	// Advance freezeSeq and freeze FIRST so any concurrent CompleteRestoreReseed
	// cannot clear restoreFrozen and any failed validation stays fail-closed.
	seq := n.freezeSeq.Add(1)
	n.restoreFrozen.Store(true)
	n.restoreMu.Lock()
	n.restoreFrozen.Store(true)
	if n.pendingRestore != nil {
		clear(n.pendingRestore.prk0[:])
		n.pendingRestore = nil
	}
	n.restoreMu.Unlock()

	n.activeStreams.TerminateAll()
	n.mu.Lock()
	clear(n.authenticatedRouters)
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	n.mu.Unlock()
	if delCache != nil {
		delCache.Purge()
	}
	if stsCache != nil {
		stsCache.Purge()
	}
	if n.peerLabelGate != nil {
		n.peerLabelGate.Purge()
	}
	n.purgeEgressBrokerCaches(func(credprovider.CallerRevocationTags) bool { return true })
	n.authPeers.Clear()
	n.authRouters.Clear()
	n.authPeerTags.Clear()
	if n.Host != nil && n.Host.Network() != nil {
		for _, c := range n.Host.Network().Conns() {
			_ = c.Close()
		}
	}

	if err := api.ValidateVMGenID(vmgenid); err != nil {
		return nil, err
	}
	if oldPeerID == "" {
		if derived := n.DerivedPeerID(); derived != "" {
			oldPeerID = derived
		} else if n.Host != nil {
			oldPeerID = n.Host.ID()
		}
	}
	if oldPeerID == "" {
		return nil, errors.New("old peer ID is required for restore freeze")
	}
	canonicalPID, err := peer.Decode(oldPeerID.String())
	if err != nil {
		return nil, fmt.Errorf("invalid old peer ID: %w", err)
	}

	var seedBuf []byte
	if len(localSeed) == 0 {
		seedBuf = make([]byte, restoreKernelSeedBytes)
		if _, err := io.ReadFull(rand.Reader, seedBuf); err != nil {
			clear(seedBuf)
			return nil, fmt.Errorf("read local entropy seed: %w", err)
		}
	} else {
		if len(localSeed) < restoreMinLocalSeedBytes {
			return nil, fmt.Errorf("localSeed must be at least %d bytes (got %d)", restoreMinLocalSeedBytes, len(localSeed))
		}
		seedBuf = slices.Clone(localSeed)
	}
	defer clear(seedBuf)

	n.restoreMu.Lock()
	defer n.restoreMu.Unlock()
	n.restoreFrozen.Store(true)
	if n.freezeSeq.Load() != seq {
		return nil, ErrRestoreGateFrozen
	}
	if n.pendingRestore != nil {
		clear(n.pendingRestore.prk0[:])
		n.pendingRestore = nil
	}

	prevEpoch := n.entropyEpoch.Load()
	if prevEpoch >= math.MaxInt64 {
		return nil, errors.New("entropy epoch overflow")
	}
	vmgenidChanged := len(n.lastVMGenID) > 0 && !bytes.Equal(n.lastVMGenID, vmgenid)

	salt := make([]byte, len(vmgenid)+8)
	copy(salt, vmgenid)
	binary.BigEndian.PutUint64(salt[len(vmgenid):], prevEpoch)
	defer clear(salt)

	ikm := make([]byte, 0, len(seedBuf)+sha256.Size)
	ikm = append(ikm, seedBuf...)
	if n.entropyPRKInitialized {
		ikm = append(ikm, n.entropyPRK[:]...)
	}
	defer clear(ikm)

	prk0, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, fmt.Errorf("derive PRK_0: %w", err)
	}
	defer clear(prk0)

	nonce, err := hkdf.Expand(sha256.New, prk0, restoreCloneNonceInfo, api.RestoreReseedNonceBytes)
	if err != nil {
		return nil, fmt.Errorf("derive clone_nonce_hw: %w", err)
	}
	defer clear(nonce)

	st := &pendingRestoreState{
		freezeSeq:        seq,
		vmgenid:          slices.Clone(vmgenid),
		oldPeerID:        canonicalPID,
		prevEpoch:        prevEpoch,
		vmgenidChanged:   vmgenidChanged,
		partitionAllowed: partitionAllowed,
	}
	copy(st.prk0[:], prk0)
	copy(st.cloneNonce[:], nonce)
	n.pendingRestore = st

	return &api.RestoreReseedRequest{
		CloneNonceHw: slices.Clone(st.cloneNonce[:]),
		Vmgenid:      slices.Clone(vmgenid),
		OldPeerId:    canonicalPID.String(),
		EntropyEpoch: prevEpoch,
	}, nil
}

// ExecuteRestoreReseed runs Stage 1 (invoking fetchFn over the narrow bootstrap
// channel) followed by Stage 2 (CompleteRestoreReseed). Any transport, timeout,
// or verification error leaves the gate permanently frozen (fail closed).
func (n *AgentMeshNode) ExecuteRestoreReseed(
	ctx context.Context,
	req *api.RestoreReseedRequest,
	fetchFn func(context.Context, *api.RestoreReseedRequest) (*api.RestoreReseedResponse, error),
) (*RestoreReseedResult, error) {
	if n == nil {
		return nil, errors.New("node is nil")
	}
	if !n.restoreFrozen.Load() {
		return nil, errors.New("restore entropy gate is not frozen")
	}
	if req == nil || fetchFn == nil {
		return nil, errors.New("restore reseed request and fetch callback are required")
	}
	resp, err := fetchFn(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("stage-1 restore reseed failed (gate remains frozen): %w", err)
	}
	return n.CompleteRestoreReseed(resp, req.GetCloneNonceHw())
}

func (n *AgentMeshNode) cloneIntermediateCerts() map[uint32]*api.IntermediateIssuerCert {
	n.keysMu.RLock()
	defer n.keysMu.RUnlock()
	if len(n.intermediateCerts) == 0 {
		return nil
	}
	out := make(map[uint32]*api.IntermediateIssuerCert, len(n.intermediateCerts))
	for k, v := range n.intermediateCerts {
		if v != nil {
			out[k] = proto.Clone(v).(*api.IntermediateIssuerCert)
		}
	}
	return out
}

func (n *AgentMeshNode) hasTrustedControlPlaneKeys() bool {
	if n == nil {
		return false
	}
	n.keysMu.RLock()
	defer n.keysMu.RUnlock()
	return len(n.trustedTier0Keys) > 0 || len(n.trustedKeys) > 0
}

func (n *AgentMeshNode) scopedVerifyOptions(now time.Time) identity.ScopedVerifyOptions {
	if now.IsZero() {
		now = time.Now()
	}
	n.keysMu.RLock()
	trustedTier0 := n.cloneTrustedTier0KeysLocked()
	var trustedLegacy []ed25519.PublicKey
	if len(trustedTier0) == 0 && len(n.trustedKeys) > 0 {
		trustedLegacy = make([]ed25519.PublicKey, 0, len(n.trustedKeys))
		for _, tk := range n.trustedKeys {
			if len(tk.Key) > 0 {
				trustedLegacy = append(trustedLegacy, slices.Clone(tk.Key))
			}
		}
	}
	var intermediateCerts map[uint32]*api.IntermediateIssuerCert
	if len(n.intermediateCerts) > 0 {
		intermediateCerts = make(map[uint32]*api.IntermediateIssuerCert, len(n.intermediateCerts))
		for k, v := range n.intermediateCerts {
			if v != nil {
				intermediateCerts[k] = proto.Clone(v).(*api.IntermediateIssuerCert)
			}
		}
	}
	ttpKeys := slices.Clone(n.trustedThirdPartyKeys)
	n.keysMu.RUnlock()
	return identity.ScopedVerifyOptions{
		TrustedTier0:           trustedTier0,
		TrustedLegacy:          trustedLegacy,
		IntermediateCerts:      intermediateCerts,
		IsIntermediateRevoked:  func(id uint32) bool { return n.revocations.IsIntermediateKeyRevoked(id, now) },
		RequireStrictRootKeyID: len(trustedTier0) > 0,
		Now:                    now,
		Inbound: identity.InboundVerifyOptions{
			TrustedThirdPartyKeys: ttpKeys,
			RevokedHWKeys: func(hwHash [sha256.Size]byte) bool {
				return n.revocations.IsHWKeyRevoked(hwHash, now)
			},
		},
	}
}

func (n *AgentMeshNode) clearStoredAndCachedIdentityLocked() error {
	n.identityMu.Lock()
	defer n.identityMu.Unlock()
	if n.Store != nil {
		if err := n.Store.SaveIdentity(nil); err != nil {
			return fmt.Errorf("clear cloned twin biscuit: %w", err)
		}
		if err := n.Store.SaveIdentityExpiration(0); err != nil {
			return fmt.Errorf("clear cloned twin biscuit expiration: %w", err)
		}
	}
	n.cachedIdentity.Store([]byte(nil))
	return nil
}

func (n *AgentMeshNode) installStoredAndCachedIdentityLocked(biscuitRaw []byte, expiry time.Time) error {
	n.identityMu.Lock()
	defer n.identityMu.Unlock()
	freshCopy := slices.Clone(biscuitRaw)
	if n.Store != nil {
		if err := n.Store.SaveIdentity(freshCopy); err != nil {
			return fmt.Errorf("persist fresh post-restore biscuit: %w", err)
		}
		if err := n.Store.SaveIdentityExpiration(expiry.Unix()); err != nil {
			return fmt.Errorf("persist fresh post-restore biscuit expiration: %w", err)
		}
	}
	n.cachedIdentity.Store(freshCopy)
	return nil
}

// saveIdentityIfUnfrozen atomically persists biscuitRaw and its expiration
// under identityMu and updates cachedIdentity, aborting with
// ErrRestoreGateFrozen if a post-restore freeze or pending clone rotation is
// active so an in-flight /refresh or /enroll cannot restore a wiped twin token.
func (n *AgentMeshNode) saveIdentityIfUnfrozen(biscuitRaw []byte, expUnix int64) error {
	n.identityMu.Lock()
	defer n.identityMu.Unlock()
	if n.IsRestoreFrozen() || n.IsCloneReenrollRequired() {
		return ErrRestoreGateFrozen
	}
	freshCopy := slices.Clone(biscuitRaw)
	if n.Store != nil {
		if err := n.Store.SaveIdentity(freshCopy); err != nil {
			return fmt.Errorf("failed to save identity: %w", err)
		}
		if err := n.Store.SaveIdentityExpiration(expUnix); err != nil {
			return fmt.Errorf("failed to save identity expiration: %w", err)
		}
	}
	n.cachedIdentity.Store(freshCopy)
	return nil
}

// CompleteRestoreReseed executes Stage 2 of the 2-stage post-restore entropy
// gate. It verifies resp's signature and (reqNonce, oldPeerID) binding, checks
// quorum_min_epoch monotonicity, mixes PRK_1 = HKDF-Extract(quorum_entropy, PRK_0),
// injects 64 bytes into the configured entropy injector (failing closed if nil
// or returning an error), derives and persists a fresh divergent Ed25519
// identity when a clone or vmgenid change is detected, persists monotonic
// restore state, increments cloneGen and entropyEpoch, and unfreezes ONLY when
// freezeSeq is unchanged AND no clone identity rotation is pending.
func (n *AgentMeshNode) CompleteRestoreReseed(resp *api.RestoreReseedResponse, reqNonce []byte) (*RestoreReseedResult, error) {
	if n == nil {
		return nil, errors.New("node is nil")
	}
	n.restoreMu.Lock()
	defer n.restoreMu.Unlock()

	if !n.restoreFrozen.Load() || n.pendingRestore == nil {
		return nil, errors.New("no pending post-restore freeze state")
	}
	st := n.pendingRestore
	if n.freezeSeq.Load() != st.freezeSeq {
		return nil, ErrRestoreGateFrozen
	}
	if n.entropyInjector == nil {
		return nil, ErrEntropyInjectorMissing
	}
	if len(reqNonce) != api.RestoreReseedNonceBytes || subtle.ConstantTimeCompare(reqNonce, st.cloneNonce[:]) != 1 {
		return nil, errors.New("restore reseed response nonce does not match pending Stage-0 freeze")
	}

	trustedTier0 := n.getTrustedTier0Keys()
	var trustedLegacy []ed25519.PublicKey
	if len(trustedTier0) == 0 {
		// Suppress untagged (signing_key_id=0) fallback whenever Tier-0 keys are pinned.
		trustedLegacy = n.getTrustedPublicKeys()
	}
	if err := api.VerifyRestoreReseedResponse(resp, reqNonce, st.oldPeerID.String(), trustedLegacy, trustedTier0); err != nil {
		return nil, err
	}
	if localMin := n.quorumMinEpoch.Load(); localMin > 0 && resp.GetQuorumMinEpoch() < localMin {
		return nil, fmt.Errorf("%w: restore reseed quorum_min_epoch %d < local %d", ErrStaleQuorumEpoch, resp.GetQuorumMinEpoch(), localMin)
	}

	prk1, err := hkdf.Extract(sha256.New, resp.GetQuorumEntropy(), st.prk0[:])
	if err != nil {
		return nil, fmt.Errorf("derive PRK_1: %w", err)
	}
	defer clear(prk1)

	kernelSeed, err := hkdf.Expand(sha256.New, prk1, restoreKernelRNGInfo, restoreKernelSeedBytes)
	if err != nil {
		return nil, fmt.Errorf("derive kernel RNG seed: %w", err)
	}
	defer clear(kernelSeed)

	cloned := resp.GetCloneDetected() || st.vmgenidChanged
	var (
		newPriv     crypto.PrivKey
		newPrivRaw  []byte
		newPID      peer.ID
		freshExpiry time.Time
		freshRaw    = resp.GetFreshBiscuit()
	)
	if cloned {
		idSeed, err := hkdf.Expand(sha256.New, prk1, restoreCloneIdentityInfo, ed25519.SeedSize)
		if err != nil {
			return nil, fmt.Errorf("derive clone identity seed: %w", err)
		}
		stdEd := ed25519.NewKeyFromSeed(idSeed)
		clear(idSeed)
		// UnmarshalEd25519PrivateKey retains the caller's slice without copying;
		// pass a dedicated copy before zeroing stdEd.
		keyCopy := slices.Clone(stdEd)
		clear(stdEd)
		lpPriv, err := crypto.UnmarshalEd25519PrivateKey(keyCopy)
		if err != nil {
			clear(keyCopy)
			return nil, fmt.Errorf("construct divergent Ed25519 identity: %w", err)
		}
		pid, err := peer.IDFromPrivateKey(lpPriv)
		if err != nil {
			clear(keyCopy)
			return nil, fmt.Errorf("derive divergent peer ID: %w", err)
		}
		marshaled, err := crypto.MarshalPrivateKey(lpPriv)
		if err != nil {
			clear(keyCopy)
			return nil, fmt.Errorf("marshal divergent Ed25519 identity: %w", err)
		}
		defer clear(marshaled)
		newPriv = lpPriv
		newPrivRaw = marshaled
		newPID = pid
	}

	if len(freshRaw) > 0 {
		expectedPID := st.oldPeerID
		if cloned {
			expectedPID = newPID
		}
		now := time.Now()
		timeout := n.BiscuitTimeout
		if timeout <= 0 {
			timeout = identity.DefaultAuthorizerTimeout
		}
		b, verifyingKey, _, exp, err := identity.VerifyBiscuitWithScope(freshRaw, expectedPID, timeout, n.scopedVerifyOptions(now))
		if err != nil {
			return nil, fmt.Errorf("verify fresh_biscuit against %s: %w", expectedPID, err)
		}
		if n.IsBiscuitRevoked(b) {
			return nil, errors.New("fresh_biscuit has been revoked")
		}
		if n.config.RequiredRole != "" {
			if err := identity.RequireRoleWithKey(b, verifyingKey, n.config.RequiredRole, timeout); err != nil {
				return nil, fmt.Errorf("fresh_biscuit lacks required role %q: %w", n.config.RequiredRole, err)
			}
		}
		freshExpiry = exp
	}

	if err := n.entropyInjector(kernelSeed); err != nil {
		return nil, fmt.Errorf("kernel entropy injection failed (gate remains frozen): %w", err)
	}

	newCloneGen := n.cloneGen.Load() + 1
	newEntropyEpoch := st.prevEpoch + 1
	newQuorumMin := resp.GetQuorumMinEpoch()
	if cur := n.quorumMinEpoch.Load(); cur > newQuorumMin {
		newQuorumMin = cur
	}

	if cloned && n.Store != nil {
		if err := n.Store.SaveKey(newPrivRaw); err != nil {
			return nil, fmt.Errorf("persist divergent identity key: %w", err)
		}
	}
	if len(freshRaw) > 0 {
		if err := n.installStoredAndCachedIdentityLocked(freshRaw, freshExpiry); err != nil {
			return nil, err
		}
	} else if cloned {
		if err := n.clearStoredAndCachedIdentityLocked(); err != nil {
			return nil, err
		}
	}
	if n.Store != nil {
		if err := n.Store.SaveRestoreState(newQuorumMin, newEntropyEpoch, newCloneGen, st.vmgenid); err != nil {
			return nil, fmt.Errorf("persist post-restore state: %w", err)
		}
	}

	if cloned {
		n.derivedIdentityKey = newPriv
		n.derivedPeerID = newPID
		n.cloneReenrollRequired.Store(true)
	}
	copy(n.entropyPRK[:], prk1)
	n.entropyPRKInitialized = true
	n.entropyPRKFreezeSeq = st.freezeSeq
	n.entropyCounter = 0
	n.lastVMGenID = slices.Clone(st.vmgenid)
	n.cloneGen.Store(newCloneGen)
	n.entropyEpoch.Store(newEntropyEpoch)
	n.AdvanceQuorumMinEpoch(newQuorumMin)

	clear(st.prk0[:])
	n.pendingRestore = nil
	reenrollPending := cloned || n.cloneReenrollRequired.Load()
	if !reenrollPending && n.freezeSeq.Load() == st.freezeSeq {
		n.restoreFrozen.Store(false)
	}

	return &RestoreReseedResult{
		CloneDetected:         resp.GetCloneDetected(),
		VMGenIDChanged:        st.vmgenidChanged,
		CloneReenrollRequired: reenrollPending,
		CloneGeneration:       newCloneGen,
		EntropyEpoch:          newEntropyEpoch,
		QuorumMinEpoch:        n.quorumMinEpoch.Load(),
		NewPeerID:             newPID,
		NewIdentityKey:        newPriv,
	}, nil
}

// EntropyRead fills dst from a thread-safe HKDF-SHA256 counter-mode CSPRNG
// backed by the post-restore PRK_1. Fails closed while a Stage-0/1 restore is
// pending (or before entropy state is initialized). Once Stage 2 finishes for
// the current freezeSeq and only post-clone restart/re-enrollment remains
// (cloneReenrollRequired), EntropyRead is permitted using the freshly mixed
// PRK_1 while mesh traffic stays frozen.
func (n *AgentMeshNode) EntropyRead(dst []byte) (int, error) {
	if n == nil {
		return 0, errors.New("node is nil")
	}
	n.restoreMu.Lock()
	defer n.restoreMu.Unlock()
	if n.restoreFrozen.Load() && (!n.cloneReenrollRequired.Load() || n.pendingRestore != nil || n.entropyPRKFreezeSeq != n.freezeSeq.Load()) {
		return 0, ErrRestoreGateFrozen
	}
	if !n.entropyPRKInitialized {
		return 0, ErrEntropyUninitialized
	}
	written := 0
	const chunkMax = 255 * sha256.Size
	for written < len(dst) {
		if n.entropyCounter == math.MaxUint64 {
			return written, errors.New("post-restore entropy counter exhausted; reseed required")
		}
		ctr := n.entropyCounter
		n.entropyCounter++
		need := len(dst) - written
		if need > chunkMax {
			need = chunkMax
		}
		info := fmt.Sprintf("%s%d", restoreEntropyStreamInfo, ctr)
		chunk, err := hkdf.Expand(sha256.New, n.entropyPRK[:], info, need)
		if err != nil {
			return written, err
		}
		copy(dst[written:], chunk)
		clear(chunk)
		written += need
	}
	return written, nil
}
