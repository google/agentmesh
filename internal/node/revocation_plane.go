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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/revocation"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

const (
	// revocationPushMaxBytes caps a single direct /mesh/revocation-push/1.0.0
	// MeshEvent frame.
	revocationPushMaxBytes = 64 * 1024
	// revocationPushReadTimeout bounds how long a peer may hold a direct
	// revocation-push stream open before delivering its signed event.
	revocationPushReadTimeout = 5 * time.Second
	// revocationPushMaxConcurrentPerPeer bounds concurrent direct push streams
	// per peer to defeat slowloris/stream exhaustion before general rate limits.
	revocationPushMaxConcurrentPerPeer = 4
	// unknownKeySyncCooldown prevents untrusted-key floods from amplifying CP /keys polls.
	unknownKeySyncCooldown = 5 * time.Second
)

// registerHTTPStream registers a live HTTP/SSE stream in activeStreams with a
// per-request handlerDone mutex guard so concurrent revocation callbacks can
// NEVER call ResponseController.Set*Deadline on a recycled http.ResponseWriter
// after the handler returns, and only adjusts socket deadlines on HTTP/1.x
// (relying on context cancellation on multiplexed HTTP/2 so a single revoked
// tenant never poisons a shared router connection).
func (n *AgentMeshNode) registerHTTPStream(w http.ResponseWriter, r *http.Request, tags tokenCacheTags, authStartedAt time.Time) (context.Context, func(), bool) {
	ctx, cleanup, revoked, _ := n.registerHTTPFlowStream(w, r, tags, 0, false, nil, false, 0, authStartedAt)
	return ctx, cleanup, revoked
}

// registerHTTPFlowStream registers a live HTTP/SSE/H2 stream in activeStreams
// atomically under domainID's taint barrier when hasLocalDomain && len(flowRoles) > 0,
// so a concurrent pre-delivery taint barrier hard-closes pre-opened streams
// with zero TOCTOU window while never conflating remote peers into domain 0.
func (n *AgentMeshNode) registerHTTPFlowStream(w http.ResponseWriter, r *http.Request, tags tokenCacheTags, domainID uint64, hasLocalDomain bool, flowRoles []api.FlowRole, allowDeclassified bool, declassifyEpoch uint64, authStartedAt time.Time) (context.Context, func(), bool, error) {
	reqCtx, reqCancel := context.WithCancel(r.Context())
	var mu sync.Mutex
	handlerDone := false
	rcCtrl := http.NewResponseController(w)
	isHTTP1 := r.ProtoMajor == 1
	closeFn := func() {
		reqCancel()
		if isHTTP1 {
			mu.Lock()
			if !handlerDone {
				_ = rcCtrl.SetReadDeadline(time.Now())
				_ = rcCtrl.SetWriteDeadline(time.Now())
			}
			mu.Unlock()
		}
	}
	var unregister func()
	if hasLocalDomain && len(flowRoles) > 0 {
		var err error
		unregister, err = n.taintCtrl.BeginOutboundFlowWithDeclassification(domainID, flowRoles, allowDeclassified, declassifyEpoch, &n.activeStreams, tags, closeFn)
		if err != nil {
			reqCancel()
			return nil, func() {}, false, err
		}
	} else {
		unregister = n.activeStreams.Register(tags, closeFn)
	}
	cleanup := func() {
		mu.Lock()
		handlerDone = true
		mu.Unlock()
		unregister()
		reqCancel()
	}
	if n.restoreFrozen.Load() || n.isTokenCacheTagsRevoked(tags, authStartedAt, time.Now()) {
		cleanup()
		return nil, func() {}, true, nil
	}
	return reqCtx, cleanup, false, nil
}

func mergeTokenCacheTags(a, b tokenCacheTags) tokenCacheTags {
	out := cloneTokenCacheTags(a)
	for _, pid := range b.PeerIDs {
		if pid != "" && !slices.Contains(out.PeerIDs, pid) {
			out.PeerIDs = append(out.PeerIDs, pid)
		}
	}
	for _, d := range b.SubjectDigests {
		if !slices.Contains(out.SubjectDigests, d) {
			out.SubjectDigests = append(out.SubjectDigests, d)
		}
	}
	for _, bid := range b.BiscuitIDs {
		if bid != "" && !slices.Contains(out.BiscuitIDs, bid) {
			out.BiscuitIDs = append(out.BiscuitIDs, bid)
		}
	}
	for _, h := range b.HWKeyHashes {
		if !slices.Contains(out.HWKeyHashes, h) {
			out.HWKeyHashes = append(out.HWKeyHashes, h)
		}
	}
	for _, kid := range b.RootKeyIDs {
		if !slices.Contains(out.RootKeyIDs, kid) {
			out.RootKeyIDs = append(out.RootKeyIDs, kid)
		}
	}
	return out
}

func (n *AgentMeshNode) streamTagsForBiscuit(biscuitBytes []byte, extraPeers ...peer.ID) (tokenCacheTags, error) {
	var tags tokenCacheTags
	if localPID, err := n.localPeerID(); err == nil && localPID != "" {
		if n.revocations.IsPeerIDBanned(localPID) {
			return tags, fmt.Errorf("local peer %s is banned", localPID)
		}
		tags.PeerIDs = append(tags.PeerIDs, localPID.String())
	}
	for _, p := range extraPeers {
		if p == "" {
			continue
		}
		if n.revocations.IsPeerIDBanned(p) {
			return tags, fmt.Errorf("peer %s is banned", p)
		}
		if !slices.Contains(tags.PeerIDs, p.String()) {
			tags.PeerIDs = append(tags.PeerIDs, p.String())
		}
	}
	if len(biscuitBytes) == 0 {
		return tags, nil
	}
	parsed, err := identity.UnmarshalInboundWithOptions(biscuitBytes, n.inboundVerifyOptions())
	if err != nil {
		return tags, fmt.Errorf("invalid biscuit: %w", err)
	}
	b := parsed.Biscuit
	if n.IsBiscuitRevoked(b) {
		return tags, errors.New("biscuit is revoked")
	}
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp == nil || tp.KeyHash == ([sha256.Size]byte{}) {
			continue
		}
		if !slices.Contains(tags.HWKeyHashes, tp.KeyHash) {
			tags.HWKeyHashes = append(tags.HWKeyHashes, tp.KeyHash)
		}
		if n.revocations.IsHWKeyRevoked(tp.KeyHash, time.Now()) {
			return tags, errors.New("hardware key is revoked")
		}
	}
	if rkid := b.RootKeyID(); rkid != nil {
		if n.revocations.IsIntermediateKeyRevoked(*rkid, time.Now()) {
			return tags, errors.New("intermediate issuer key is revoked")
		}
		tags.RootKeyIDs = append(tags.RootKeyIDs, *rkid)
	}
	tags.BiscuitIDs = biscuitIDKeys(b.RevocationIds())
	claims, err := n.VerifyLocalBiscuit(biscuitBytes)
	if err != nil {
		return tags, err
	}
	tags = mergeTokenCacheTags(tags, tagsFromVerifiedClaims(claims))
	return tags, nil
}

// IsPeerBanned reports whether peerID is currently banned in the node's
// non-evictable revocation store.
func (n *AgentMeshNode) IsPeerBanned(peerID string) bool {
	if n == nil {
		return false
	}
	return n.revocations.IsPeerBanned(peerID)
}

// BanPeer records peerID as banned and executes synchronous eviction across
// admissions, token caches, cloud broker caches, live streams, and connections.
func (n *AgentMeshNode) BanPeer(p peer.ID, bannedAt time.Time) {
	if n == nil || p == "" {
		return
	}
	if bannedAt.IsZero() {
		bannedAt = time.Now()
	}
	n.banPeer(p, bannedAt)
}

// UnbanPeer lifts a local peer ban.
func (n *AgentMeshNode) UnbanPeer(p peer.ID) {
	if n == nil || p == "" {
		return
	}
	n.revocations.UnbanPeer(p.String())
}

// RevokeBiscuitID records a Biscuit revocation ID (hex or base64url) as
// revoked until expiry in the non-evictable revocation store and synchronously
// purges matching token caches, admissions, peerLabelGate, and live streams.
func (n *AgentMeshNode) RevokeBiscuitID(revocationID string, expiry time.Time) {
	if n == nil || revocationID == "" {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(api.BiscuitTokenTTL)
	}
	n.revocations.RevokeBiscuitID(revocationID, expiry, now)
	if rawKey, ok := revocation.NormalizeBiscuitRevocationKey(revocationID); ok {
		n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
			return slices.Contains(tags.BiscuitIDs, rawKey)
		})
		n.purgeAllCachesByBiscuitID(rawKey)
		n.activeStreams.TerminateByBiscuitID(rawKey)
	}
}

func (n *AgentMeshNode) revokeBiscuitDigest(raw []byte, expiry time.Time) {
	if n == nil || len(raw) == 0 {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(api.BiscuitTokenTTL)
	}
	n.revocations.RevokeBiscuitDigest(raw, expiry, now)
	rawKey := string(raw)
	n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
		return slices.Contains(tags.BiscuitIDs, rawKey)
	})
	n.purgeAllCachesByBiscuitID(rawKey)
	n.activeStreams.TerminateByBiscuitID(rawKey)
}

// RevokeBiscuitToken revokes the outermost block of a Biscuit token locally.
// Revoking the final block's RevocationId invalidates that task token and any
// further attenuated descendants without revoking the parent token.
func (n *AgentMeshNode) RevokeBiscuitToken(rawToken []byte, expiry time.Time) (string, error) {
	b, _, err := identity.UnmarshalInbound(rawToken)
	if err != nil {
		return "", err
	}
	ids := b.RevocationIds()
	if len(ids) == 0 {
		return "", fmt.Errorf("biscuit has no revocation IDs")
	}
	leaf := ids[len(ids)-1]
	revID := base64.RawURLEncoding.EncodeToString(leaf)
	n.revokeBiscuitDigest(leaf, expiry)
	return revID, nil
}

// IsBiscuitRevoked checks whether any block of b has been revoked in the
// non-evictable revocation store.
func (n *AgentMeshNode) IsBiscuitRevoked(b *biscuit.Biscuit) bool {
	if n == nil || b == nil {
		return false
	}
	return n.revocations.IsBiscuitRevoked(b, time.Now())
}

// RevokeSubjectDigest records a 32-byte targeted subject revocation digest
// SHA-256(issuer || 0x00 || subject) and synchronously purges matching caches,
// admissions, peerLabelGate, and resets ONLY that subject's live streams (zero
// impact on co-located tenants).
func (n *AgentMeshNode) RevokeSubjectDigest(digest [sha256.Size]byte, expiry time.Time) {
	if n == nil {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(api.BiscuitTokenTTL)
	}
	n.revocations.RevokeSubjectDigest(digest, expiry, now)
	n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
		return slices.Contains(tags.SubjectDigests, digest)
	})
	n.purgeAllCachesBySubject(digest)
	n.activeStreams.TerminateBySubject(digest)
}

// RevokeHWKeyHash records a 32-byte canonical H(PK_hw) revocation and
// synchronously purges matching caches, admissions, peerLabelGate, and live streams.
func (n *AgentMeshNode) RevokeHWKeyHash(hwKeyHash [sha256.Size]byte, expiry time.Time) {
	if n == nil {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(api.BiscuitTokenTTL)
	}
	n.revocations.RevokeHWKeyHash(hwKeyHash, expiry, now)
	n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
		return slices.Contains(tags.HWKeyHashes, hwKeyHash)
	})
	n.purgeAllCachesByHWKey(hwKeyHash)
	n.activeStreams.TerminateByHWKey(hwKeyHash)
}

// RevokeIntermediateKeyID records a revoked Tier-1 intermediate cell RootKeyID
// and synchronously evicts all admissions, cached tokens, peerLabelGate entries,
// cloud broker caches, and active streams signed by that cell.
func (n *AgentMeshNode) RevokeIntermediateKeyID(keyID uint32, expiry time.Time) {
	if n == nil {
		return
	}
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(24 * time.Hour)
	}
	n.revocations.RevokeIntermediateKeyID(keyID, expiry, now)
	n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
		return slices.Contains(tags.RootKeyIDs, keyID)
	})
	n.purgeAllCachesByIntermediateKey(keyID)
	n.activeStreams.TerminateByIntermediateKey(keyID)
}

// DowngradePeerTier records a monotonic hardware-tier floor for peerID and
// synchronously purges cached tokens, peerLabelGate, and resets live streams
// for that peer so downgraded peers cannot retain pre-downgrade elevated
// sessions or border JWTs.
func (n *AgentMeshNode) DowngradePeerTier(peerID string, tier api.HardwareTier, expiry time.Time) {
	if n == nil || peerID == "" {
		return
	}
	now := time.Now()
	if expiry.IsZero() {
		expiry = now.Add(api.BiscuitTokenTTL)
	}
	canonical := peerID
	if p, err := peer.Decode(peerID); err == nil {
		canonical = p.String()
	}
	if _, changed := n.revocations.DowngradePeerTier(canonical, tier, expiry, now); changed {
		n.evictAdmittedPeersMatching(func(tags tokenCacheTags) bool {
			return slices.Contains(tags.PeerIDs, canonical)
		})
		if p, err := peer.Decode(canonical); err == nil {
			n.forgetAdmission(p)
			if n.Host != nil {
				_ = n.Host.Network().ClosePeer(p)
			}
		}
		n.purgeAllCachesByPeer(canonical)
		n.activeStreams.TerminateByPeer(canonical)
	}
}

func (n *AgentMeshNode) evictAdmittedPeersMatching(match func(tokenCacheTags) bool) {
	if n == nil || match == nil {
		return
	}
	n.authPeerTags.Range(func(k, v any) bool {
		pid, okPID := k.(peer.ID)
		tags, okTags := v.(tokenCacheTags)
		if okPID && okTags && match(tags) {
			n.forgetAdmission(pid)
			if n.Host != nil {
				_ = n.Host.Network().ClosePeer(pid)
			}
		}
		return true
	})
}

func (n *AgentMeshNode) purgeEgressBrokerCaches(match func(credprovider.CallerRevocationTags) bool) {
	if n == nil || n.services == nil {
		return
	}
	n.services.ForEachService(func(svc Service) {
		es, ok := svc.(*EgressService)
		if !ok || es == nil || es.exchanger == nil {
			return
		}
		if pe, ok := es.exchanger.(credprovider.PurgeableExchanger); ok {
			pe.PurgeMatching(match)
		}
	})
}

func (n *AgentMeshNode) purgeAllCachesByPeer(peerID string) {
	if n == nil || peerID == "" {
		return
	}
	n.mu.Lock()
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	labelGate := n.peerLabelGate
	n.mu.Unlock()
	if delCache != nil {
		delCache.PurgeByPeer(peerID)
	}
	if stsCache != nil {
		stsCache.PurgeByPeer(peerID)
	}
	if labelGate != nil {
		labelGate.PurgeByPeer(peerID)
	}
	n.purgeEgressBrokerCaches(func(tags credprovider.CallerRevocationTags) bool {
		return slices.Contains(tags.PeerIDs, peerID)
	})
}

func (n *AgentMeshNode) purgeAllCachesBySubject(digest [sha256.Size]byte) {
	if n == nil {
		return
	}
	n.mu.Lock()
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	labelGate := n.peerLabelGate
	n.mu.Unlock()
	if delCache != nil {
		delCache.PurgeBySubject(digest)
	}
	if stsCache != nil {
		stsCache.PurgeBySubject(digest)
	}
	if labelGate != nil {
		labelGate.PurgeBySubject(digest)
	}
	n.purgeEgressBrokerCaches(func(tags credprovider.CallerRevocationTags) bool {
		return slices.Contains(tags.SubjectDigests, digest)
	})
}

func (n *AgentMeshNode) purgeAllCachesByBiscuitID(rawKey string) {
	if n == nil || rawKey == "" {
		return
	}
	n.mu.Lock()
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	labelGate := n.peerLabelGate
	n.mu.Unlock()
	if delCache != nil {
		delCache.PurgeByBiscuitID(rawKey)
	}
	if stsCache != nil {
		stsCache.PurgeByBiscuitID(rawKey)
	}
	if labelGate != nil {
		labelGate.PurgeByBiscuitID(rawKey)
	}
	n.purgeEgressBrokerCaches(func(tags credprovider.CallerRevocationTags) bool {
		return slices.Contains(tags.BiscuitIDs, rawKey)
	})
}

func (n *AgentMeshNode) purgeAllCachesByHWKey(hwKeyHash [sha256.Size]byte) {
	if n == nil {
		return
	}
	n.mu.Lock()
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	labelGate := n.peerLabelGate
	n.mu.Unlock()
	if delCache != nil {
		delCache.PurgeByHWKey(hwKeyHash)
	}
	if stsCache != nil {
		stsCache.PurgeByHWKey(hwKeyHash)
	}
	if labelGate != nil {
		labelGate.PurgeByHWKey(hwKeyHash)
	}
	n.purgeEgressBrokerCaches(func(tags credprovider.CallerRevocationTags) bool {
		return slices.Contains(tags.HWKeyHashes, hwKeyHash)
	})
}

func (n *AgentMeshNode) purgeAllCachesByIntermediateKey(keyID uint32) {
	if n == nil {
		return
	}
	n.mu.Lock()
	delCache := n.delegatedBiscuitCache
	stsCache := n.stsTokenCache
	labelGate := n.peerLabelGate
	n.mu.Unlock()
	if delCache != nil {
		delCache.PurgeByIntermediateKey(keyID)
	}
	if stsCache != nil {
		stsCache.PurgeByIntermediateKey(keyID)
	}
	if labelGate != nil {
		labelGate.PurgeByIntermediateKey(keyID)
	}
	n.purgeEgressBrokerCaches(func(tags credprovider.CallerRevocationTags) bool {
		return slices.Contains(tags.RootKeyIDs, keyID)
	})
}

// isTokenCacheTagsRevoked checks whether any peer, subject digest, Biscuit
// revocation ID, or hardware key hash in tags is revoked at now, or (when
// cachedAt is non-zero) whether any peer suffered a hardware-tier downgrade
// at or after cachedAt.
func (n *AgentMeshNode) isTokenCacheTagsRevoked(tags tokenCacheTags, cachedAt, now time.Time) bool {
	if n == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	for _, pid := range tags.PeerIDs {
		if n.revocations.IsPeerBanned(pid) {
			return true
		}
		if !cachedAt.IsZero() {
			if floor, downgraded := n.revocations.PeerTierFloor(pid, now); downgraded && !floor.UpdatedAt.Before(cachedAt) {
				return true
			}
		}
	}
	for _, d := range tags.SubjectDigests {
		if n.revocations.IsSubjectDigestRevoked(d, now) {
			return true
		}
	}
	for _, bid := range tags.BiscuitIDs {
		if n.revocations.IsAnyBiscuitIDRevoked([][]byte{[]byte(bid)}, now) {
			return true
		}
	}
	for _, h := range tags.HWKeyHashes {
		if n.revocations.IsHWKeyRevoked(h, now) {
			return true
		}
	}
	for _, kid := range tags.RootKeyIDs {
		if n.revocations.IsIntermediateKeyRevoked(kid, now) {
			return true
		}
	}
	return false
}

func (n *AgentMeshNode) isBrokerTagsRevoked(tags credprovider.CallerRevocationTags) bool {
	return n.isTokenCacheTagsRevoked(tokenCacheTags{
		PeerIDs:        tags.PeerIDs,
		SubjectDigests: tags.SubjectDigests,
		BiscuitIDs:     tags.BiscuitIDs,
		HWKeyHashes:    tags.HWKeyHashes,
		RootKeyIDs:     tags.RootKeyIDs,
	}, tags.CachedAt, time.Now())
}

// checkClaimsNotRevoked verifies a parsed Biscuit's peers, revocation IDs,
// intermediate issuer key ID, targeted subject digests, and hardware key hashes
// against the non-evictable revocation store.
func (n *AgentMeshNode) checkClaimsNotRevoked(claims *identity.VerifiedBiscuitClaims, now time.Time) error {
	if n == nil || claims == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if claims.Biscuit != nil {
		if rkid := claims.Biscuit.RootKeyID(); rkid != nil && n.revocations.IsIntermediateKeyRevoked(*rkid, now) {
			return errors.New("intermediate issuer key is revoked")
		}
	}
	if n.revocations.IsAnyBiscuitIDRevoked(claims.RevocationIDs, now) {
		return errors.New("biscuit is revoked")
	}
	for _, pid := range claims.PeerIDs() {
		if n.revocations.IsPeerBanned(pid) {
			return fmt.Errorf("peer %s is banned", pid)
		}
	}
	for _, d := range claims.SubjectDigests() {
		if n.revocations.IsSubjectDigestRevoked(d, now) {
			return errors.New("subject is revoked")
		}
	}
	for _, h := range claims.HWKeyHashes() {
		if n.revocations.IsHWKeyRevoked(h, now) {
			return errors.New("hardware key is revoked")
		}
	}
	return nil
}

func tagsFromVerifiedClaims(claims *identity.VerifiedBiscuitClaims) tokenCacheTags {
	if claims == nil {
		return tokenCacheTags{}
	}
	var rootKeyIDs []uint32
	if claims.Biscuit != nil {
		if rkid := claims.Biscuit.RootKeyID(); rkid != nil {
			rootKeyIDs = []uint32{*rkid}
		}
	}
	return tokenCacheTags{
		PeerIDs:        claims.PeerIDs(),
		SubjectDigests: claims.SubjectDigests(),
		BiscuitIDs:     biscuitIDKeys(claims.RevocationIDs),
		HWKeyHashes:    claims.HWKeyHashes(),
		RootKeyIDs:     rootKeyIDs,
	}
}

// checkAuthorizerRevocations queries an already-authorized Biscuit authorizer
// fail-closed for all peer, subject, and hardware-key revocation facts (including
// third-party block signer key hashes) and checks them against the
// non-evictable revocation store.
func (n *AgentMeshNode) checkAuthorizerRevocations(parsed *identity.ParsedInboundBiscuit, authorizer biscuit.Authorizer, remotePeer peer.ID, now time.Time) (tokenCacheTags, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var b *biscuit.Biscuit
	if parsed != nil {
		b = parsed.Biscuit
	}
	tags := tokenCacheTags{
		BiscuitIDs: biscuitIDKeys(b.RevocationIds()),
	}
	if b != nil {
		if rkid := b.RootKeyID(); rkid != nil {
			if n.revocations.IsIntermediateKeyRevoked(*rkid, now) {
				return tokenCacheTags{}, errors.New("intermediate issuer key is revoked")
			}
			tags.RootKeyIDs = append(tags.RootKeyIDs, *rkid)
		}
	}
	if remotePeer != "" {
		tags.PeerIDs = append(tags.PeerIDs, remotePeer.String())
		if n.revocations.IsPeerIDBanned(remotePeer) {
			return tokenCacheTags{}, fmt.Errorf("peer %s is banned", remotePeer)
		}
	}
	if n.revocations.IsAnyBiscuitIDRevoked(b.RevocationIds(), now) {
		return tokenCacheTags{}, errors.New("biscuit is revoked")
	}
	userFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_u", IDs: []biscuit.Term{biscuit.Variable("u")}},
		Body: []biscuit.Predicate{{Name: api.FactUser, IDs: []biscuit.Term{biscuit.Variable("u")}}},
	})
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("failed to query user facts: %w", err)
	}
	var users []string
	for _, f := range userFacts {
		if len(f.IDs) == 1 {
			if s, ok := f.IDs[0].(biscuit.String); ok && string(s) != "" && !slices.Contains(users, string(s)) {
				users = append(users, string(s))
			}
		}
	}
	actorFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_a", IDs: []biscuit.Term{biscuit.Variable("a")}},
		Body: []biscuit.Predicate{{Name: api.FactActorNode, IDs: []biscuit.Term{biscuit.Variable("a")}}},
	})
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("failed to query actor_node facts: %w", err)
	}
	for _, f := range actorFacts {
		if len(f.IDs) == 1 {
			if s, ok := f.IDs[0].(biscuit.String); ok && string(s) != "" {
				canonical := string(s)
				if p, pErr := peer.Decode(canonical); pErr == nil {
					canonical = p.String()
				}
				if !slices.Contains(tags.PeerIDs, canonical) {
					tags.PeerIDs = append(tags.PeerIDs, canonical)
				}
				if n.revocations.IsPeerBanned(canonical) {
					return tokenCacheTags{}, fmt.Errorf("actor_node %s is banned", canonical)
				}
			}
		}
	}
	claims, err := queryClaimFacts(authorizer)
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("failed to query claim facts: %w", err)
	}
	if len(claims) > 0 {
		subjects := append([]string(nil), users...)
		for _, sub := range claims["sub"] {
			if sub != "" && !slices.Contains(subjects, sub) {
				subjects = append(subjects, sub)
			}
		}
		for _, iss := range claims["iss"] {
			for _, sub := range subjects {
				d, dErr := api.SubjectRevocationDigest(iss, sub)
				if dErr != nil {
					continue
				}
				if !slices.Contains(tags.SubjectDigests, d) {
					tags.SubjectDigests = append(tags.SubjectDigests, d)
				}
				if n.revocations.IsSubjectDigestRevoked(d, now) {
					return tokenCacheTags{}, errors.New("subject is revoked")
				}
			}
		}
	}
	for _, factName := range []string{"hw_key_hash", "actor_hw_key_hash"} {
		facts, qErr := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_hw", IDs: []biscuit.Term{biscuit.Variable("h")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("h")}}},
		})
		if qErr != nil {
			return tokenCacheTags{}, fmt.Errorf("failed to query %s facts: %w", factName, qErr)
		}
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if raw, ok := f.IDs[0].(biscuit.Bytes); ok && len(raw) == sha256.Size {
					var h [sha256.Size]byte
					copy(h[:], raw)
					if !slices.Contains(tags.HWKeyHashes, h) {
						tags.HWKeyHashes = append(tags.HWKeyHashes, h)
					}
					if n.revocations.IsHWKeyRevoked(h, now) {
						return tokenCacheTags{}, errors.New("hardware key is revoked")
					}
				}
			}
		}
	}
	if parsed != nil {
		for _, tp := range parsed.ThirdPartyBlocks {
			if tp == nil || tp.KeyHash == ([sha256.Size]byte{}) {
				continue
			}
			if !slices.Contains(tags.HWKeyHashes, tp.KeyHash) {
				tags.HWKeyHashes = append(tags.HWKeyHashes, tp.KeyHash)
			}
			if n.revocations.IsHWKeyRevoked(tp.KeyHash, now) {
				return tokenCacheTags{}, errors.New("hardware key is revoked")
			}
		}
	}
	return tags, nil
}

func (n *AgentMeshNode) allowRevocationReplay(p peer.ID) bool {
	if n == nil || p == "" {
		return true
	}
	n.revReplayOnce.Do(func() {
		rl, err := ratelimit.NewPeerRateLimiterWithRate(1024, 10, 20)
		if err == nil {
			n.revReplayLimiter = rl
		}
	})
	if n.revReplayLimiter == nil {
		return true
	}
	return n.revReplayLimiter.Allow(p.String())
}

func (n *AgentMeshNode) acquireRevocationPushSlot(p peer.ID) (func(), bool) {
	key := p.String()
	n.revPushMu.Lock()
	if n.revPushInFlight == nil {
		n.revPushInFlight = make(map[string]int)
	}
	if n.revPushInFlight[key] >= revocationPushMaxConcurrentPerPeer {
		n.revPushMu.Unlock()
		return nil, false
	}
	n.revPushInFlight[key]++
	n.revPushMu.Unlock()
	return func() {
		n.revPushMu.Lock()
		if n.revPushInFlight[key] <= 1 {
			delete(n.revPushInFlight, key)
		} else {
			n.revPushInFlight[key]--
		}
		n.revPushMu.Unlock()
	}, true
}

func (n *AgentMeshNode) triggerUnknownKeySync(now time.Time) {
	if n == nil || n.controlPlaneSyncTrigger == nil {
		return
	}
	n.revUnknownKeySyncMu.Lock()
	if !n.lastUnknownKeySync.IsZero() && now.Sub(n.lastUnknownKeySync) < unknownKeySyncCooldown {
		n.revUnknownKeySyncMu.Unlock()
		return
	}
	n.lastUnknownKeySync = now
	n.revUnknownKeySyncMu.Unlock()
	n.triggerControlPlaneSync()
}

// validateMeshEvent is the GossipSub/FloodSub topic validator for
// api.GossipEvents. Signatures are verified BEFORE any rate limiter or
// forwarding decision; stale-but-valid events return ValidationIgnore.
func (n *AgentMeshNode) validateMeshEvent(_ context.Context, from peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	var event api.MeshEvent
	if err := proto.Unmarshal(msg.Data, &event); err != nil {
		logger.Warnw("[Mesh Event] rejecting undecodable event", "event", meshEventSpoofingAttempt, "peer", from.String())
		return pubsub.ValidationReject
	}
	now := time.Now()
	tier0 := n.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = n.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, now, FreshnessThreshold); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			logger.Warnw("[Mesh Event] dropping stale or future event", "event", meshEventStaleEvent, "peer", from.String(), "error", err.Error())
			return pubsub.ValidationIgnore
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) {
			n.triggerUnknownKeySync(now)
		}
		logger.Warnw("[Mesh Event] potential spoofing attempt: invalid event", "event", meshEventSpoofingAttempt, "peer", from.String(), "error", err.Error())
		return pubsub.ValidationReject
	}
	return pubsub.ValidationAccept
}

// validateRevocationEvent is the topic validator for the dedicated
// flood-exempt api.GossipRevocations (/mesh/revocations/v1) topic. Only
// cryptographically verified priority revocation events are accepted. Strikes
// are attributed to the signed PubSub message author (msg.GetFrom() under
// StrictSign), NEVER disconnecting honest relay routers during a key rotation.
func (n *AgentMeshNode) validateRevocationEvent(_ context.Context, from peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	now := time.Now()
	author := msg.GetFrom()
	if author == "" {
		author = from
	}
	if n.revocationStrikes.IsBlocked(author.String(), now) {
		return pubsub.ValidationReject
	}
	var event api.MeshEvent
	if err := proto.Unmarshal(msg.Data, &event); err != nil {
		n.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	if !api.IsPriorityRevocationEvent(event.Type) {
		n.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	tier0 := n.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = n.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, now, FreshnessThreshold); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			return pubsub.ValidationIgnore
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) && (n.isAuthenticatedRouter(author) || n.isAuthenticatedRouter(from)) {
			// Honest router may have learned a newly rotated CP key (K2) before
			// this node synced /keys: reject fail-closed and trigger async sync
			// without disconnecting the router, while bounding unknown-key floods.
			n.triggerUnknownKeySync(now)
			if !n.allowRevocationReplay(from) {
				n.recordRevocationStrike(from, now, true)
			}
			return pubsub.ValidationReject
		}
		n.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	return pubsub.ValidationAccept
}

func (n *AgentMeshNode) recordRevocationStrike(target peer.ID, now time.Time, structural bool) {
	if target == "" {
		return
	}
	strikes, shouldDisconnect := n.revocationStrikes.RecordInvalid(target.String(), now)
	disconnect := shouldDisconnect && (structural || !n.isAuthenticatedRouter(target))
	logger.Warnw("[Revocation] invalid revocation event from peer",
		"event", meshEventSpoofingAttempt,
		"peer", target.String(),
		"strikes", strikes,
		"disconnect", disconnect,
	)
	if disconnect && n.Host != nil {
		_ = n.Host.Network().ClosePeer(target)
	}
}

// HandleRevocationPush handles direct point-to-point priority revocation
// pushes over api.RevocationPushProtocolID (/mesh/revocation-push/1.0.0)
// mounted on routerHost. Cryptographic signature verification executes BEFORE
// general peer rate limiters so valid revocations are never starved by traffic
// floods; concurrent streams per peer are bounded, duplicate seen hashes are
// short-circuited before verification, and 2 invalid strikes disconnect the peer.
func (n *AgentMeshNode) HandleRevocationPush(s network.Stream) {
	remotePeer := s.Conn().RemotePeer()
	now := time.Now()
	if n.revocationStrikes.IsBlocked(remotePeer.String(), now) {
		_ = s.Reset()
		return
	}
	releaseSlot, ok := n.acquireRevocationPushSlot(remotePeer)
	if !ok {
		n.recordRevocationStrike(remotePeer, now, true)
		_ = s.Reset()
		return
	}
	defer releaseSlot()

	_ = s.SetReadDeadline(now.Add(revocationPushReadTimeout))
	reader := msgio.NewVarintReaderSize(s, revocationPushMaxBytes)
	raw, err := reader.ReadMsg()
	if err != nil {
		n.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	defer reader.ReleaseMsg(raw)

	var event api.MeshEvent
	if err := proto.Unmarshal(raw, &event); err != nil {
		n.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	if !api.IsPriorityRevocationEvent(event.Type) {
		n.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	verifyNow := time.Now()
	// Short-circuit duplicate verified events BEFORE expensive signature
	// verification, while lightly rate-limiting replays to defeat CPU DoS.
	if evHash, hErr := api.MeshEventHash(&event); hErr == nil && n.revocations.HasSeenEventHash(evHash, verifyNow) {
		if !n.allowRevocationReplay(remotePeer) {
			n.recordRevocationStrike(remotePeer, verifyNow, true)
			_ = s.Reset()
			return
		}
		_ = s.Close()
		return
	}
	tier0 := n.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = n.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, verifyNow, FreshnessThreshold); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			if !n.allowRevocationReplay(remotePeer) {
				n.recordRevocationStrike(remotePeer, verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) && n.isAuthenticatedRouter(remotePeer) {
			// Honest router during CP key rotation: trigger async key sync without
			// blackholing the router; still disconnect if an unknown-key flood
			// exceeds the replay budget.
			n.triggerUnknownKeySync(verifyNow)
			if !n.allowRevocationReplay(remotePeer) {
				n.recordRevocationStrike(remotePeer, verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		n.recordRevocationStrike(remotePeer, verifyNow, true)
		_ = s.Reset()
		return
	}
	if err := n.applyVerifiedRevocationEvent(&event); err != nil {
		logger.Warnf("[Revocation Push] dropped invalid event from %s: %v", remotePeer, err)
	}
	_ = s.Close()
}

// listenForRevocationEvents subscribes to the dedicated flood-exempt
// /mesh/revocations/v1 topic and applies every verified priority revocation
// directly without consulting general peer rate limiters.
func (n *AgentMeshNode) listenForRevocationEvents(ctx context.Context) {
	if n.PubSub == nil {
		return
	}
	topic, err := n.PubSub.Join(api.GossipRevocations)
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
		var event api.MeshEvent
		if err := proto.Unmarshal(msg.Data, &event); err != nil {
			continue
		}
		if !api.IsPriorityRevocationEvent(event.Type) {
			continue
		}
		if err := n.applyVerifiedRevocationEvent(&event); err != nil {
			logger.Warnf("[Revocation Topic] skipped event %v: %v", event.Type, err)
		}
	}
}

func eventRevocationExpiry(event *api.MeshEvent, now time.Time) time.Time {
	if ts := event.GetRevocationExpireTime(); ts != nil && ts.IsValid() && ts.AsTime().After(now) {
		return ts.AsTime()
	}
	return now.Add(api.BiscuitTokenTTL)
}

// applyVerifiedRevocationEvent enforces CRDT deduplication, equivocation
// detection, and hash-chain verification, then executes synchronous fan-out
// for a cryptographically verified priority revocation or tier downgrade event.
func (n *AgentMeshNode) applyVerifiedRevocationEvent(event *api.MeshEvent) error {
	if event == nil {
		return errors.New("mesh event is nil")
	}
	gapDetected, err := n.revocations.AcceptEventOrder(event)
	if err != nil {
		if errors.Is(err, revocation.ErrDuplicateEvent) {
			return nil
		}
		return err
	}
	if gapDetected {
		n.triggerControlPlaneSync()
	}
	now := time.Now()
	expiry := eventRevocationExpiry(event, now)
	switch event.Type {
	case api.MeshEvent_BANNED:
		n.applyBannedPeerFromEvent(event, now)
	case api.MeshEvent_QUARANTINE_COMMIT:
		if event.GetPeerId() != "" {
			n.applyBannedPeerFromEvent(event, now)
		}
		if len(event.GetRevokedHwKeyHash()) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], event.GetRevokedHwKeyHash())
			n.RevokeHWKeyHash(h, expiry)
		}
	case api.MeshEvent_SUBJECT_REVOKED:
		if len(event.GetRevocationDigest()) == sha256.Size {
			var d [sha256.Size]byte
			copy(d[:], event.GetRevocationDigest())
			n.RevokeSubjectDigest(d, expiry)
		}
	case api.MeshEvent_BISCUIT_REVOKED:
		if len(event.GetRevocationDigest()) > 0 {
			n.revokeBiscuitDigest(event.GetRevocationDigest(), expiry)
		}
	case api.MeshEvent_HW_KEY_REVOKED:
		if len(event.GetRevokedHwKeyHash()) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], event.GetRevokedHwKeyHash())
			n.RevokeHWKeyHash(h, expiry)
		}
	case api.MeshEvent_HW_TIER_DOWNGRADED:
		n.DowngradePeerTier(event.GetPeerId(), event.GetDowngradedHwTier(), expiry)
	case api.MeshEvent_INTERMEDIATE_REVOKED:
		n.RevokeIntermediateKeyID(event.GetRevokedIntermediateKeyId(), expiry)
	}
	return nil
}

func (n *AgentMeshNode) applyBannedPeerFromEvent(event *api.MeshEvent, now time.Time) {
	p, err := peer.Decode(event.GetPeerId())
	if err != nil {
		logger.Warnf("[Mesh Event] Ignoring BANNED event with undecodable peer ID %q: %v", event.GetPeerId(), err)
		return
	}
	bannedAt := now
	if et := event.GetEventTime(); et != nil && et.IsValid() && et.AsTime().After(bannedAt) {
		bannedAt = et.AsTime()
	}
	logger.Infow("[Mesh Event] peer banned", "event", meshEventBanned, "peer", p.String())
	n.banPeer(p, bannedAt)
}
