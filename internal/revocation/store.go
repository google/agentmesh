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

// Package revocation implements the unified non-evictable, expiry-pruned
// revocation store and invalid-signature strike tracker shared by AgentMesh
// nodes and routers.
//
// Unlike capacity-bounded LRU caches, entries in Store are NEVER evicted by
// volume: high-churn revocation floods cannot push active peer bans, Biscuit
// revocations, targeted subject revocations, hardware-key revocations,
// intermediate-key revocations, or hardware-tier downgrades out of memory.
package revocation

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	pruneMinEntries     = 64
	storePruneInterval  = 5 * time.Minute
	eventDedupTTL       = 10 * time.Minute
	maxSeenSeqEvents    = 8192
	maxSeenUnseqEvents  = 8192
	maxLegacyPeerEvents = 8192
	maxTrackedEpochs    = 1024
	// DefaultRevocationTTL is applied when a revocation event does not specify
	// an explicit revocation_expire_time.
	DefaultRevocationTTL = 24 * time.Hour
)

var (
	// ErrDuplicateEvent reports an identical (quorum_epoch, seq_no, hash) event
	// that was already applied (safe idempotent no-op).
	ErrDuplicateEvent = errors.New("duplicate mesh event sequence")
	// ErrRegressedEvent reports an out-of-order or replayed (quorum_epoch, seq_no).
	ErrRegressedEvent = errors.New("regressed mesh event sequence")
	// ErrEquivocatingEvent reports two distinct hashes for the same (quorum_epoch, seq_no).
	ErrEquivocatingEvent = errors.New("equivocating mesh event for same sequence")
	// ErrBrokenEventChain reports a prev_event_hash mismatch against the preceding event.
	ErrBrokenEventChain = errors.New("broken mesh event prev_event_hash chain")
)

// DowngradedTierEntry records a monotonic hardware-tier floor for a peer.
type DowngradedTierEntry struct {
	Tier      api.HardwareTier
	Rank      int64
	UpdatedAt time.Time
	ExpiresAt time.Time
}

type eventSeqKey struct {
	epoch uint64
	seq   uint64
}

type seenSeqEvent struct {
	hash     [sha256.Size]byte
	hasPrev  bool
	prevHash [sha256.Size]byte
	seenAt   time.Time
}

type legacyPeerEvent struct {
	eventMs int64
	seenAt  time.Time
}

// Store is a concurrency-safe, zero-value-usable, non-evictable revocation
// store pruned strictly by entry expiration.
type Store struct {
	mu sync.RWMutex

	peers         map[string]time.Time
	biscuits      map[string]time.Time
	subjects      map[[sha256.Size]byte]time.Time
	hwKeys        map[[sha256.Size]byte]time.Time
	intermediates map[uint32]time.Time
	downgrades    map[string]DowngradedTierEntry

	pruneAtBiscuits        int
	pruneAtSubjects        int
	pruneAtHWKeys          int
	pruneAtIntermediates   int
	pruneAtDowngrades      int
	lastPruneBiscuits      time.Time
	lastPruneSubjects      time.Time
	lastPruneHWKeys        time.Time
	lastPruneIntermediates time.Time
	lastPruneDowngrades    time.Time

	seenSeq            map[eventSeqKey]seenSeqEvent
	seenSeqByHash      map[[sha256.Size]byte]time.Time
	maxSeqByEpoch      map[uint64]uint64
	maxSeqHashByEpoch  map[uint64][sha256.Size]byte
	hasHighestEpoch    bool
	highestEpoch       uint64
	lastPruneSeenSeq   time.Time
	seenUnseq          map[[sha256.Size]byte]time.Time
	lastPruneSeenUnseq time.Time
	legacyPeerEvents   map[string]legacyPeerEvent
	lastPruneLegacy    time.Time
}

func shouldPruneMap(count, pruneAt int, lastPrune, now time.Time) bool {
	if count == 0 {
		return false
	}
	if count >= max(pruneMinEntries, pruneAt) {
		return true
	}
	return !lastPrune.IsZero() && now.Sub(lastPrune) >= storePruneInterval
}

// NewStore creates an initialized empty Store. The zero value of Store is
// equally ready to use.
func NewStore() *Store {
	return &Store{}
}

func canonicalPeerIDString(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if p, err := peer.Decode(raw); err == nil {
		return p.String(), true
	}
	return raw, true
}

// NormalizeBiscuitRevocationKey converts a hex-, raw/padded base64url-, or
// raw/padded standard base64-encoded Biscuit revocation ID into its canonical
// raw-byte map key so alternate encodings map to a single slot (preventing 2x
// memory use and encoding mismatch bugs).
func NormalizeBiscuitRevocationKey(revID string) (string, bool) {
	revID = strings.TrimSpace(revID)
	if revID == "" {
		return "", false
	}
	if (len(revID) == 64 || len(revID) == 128) && isHexDigits(revID) {
		if raw, err := hex.DecodeString(revID); err == nil && len(raw) > 0 {
			return string(raw), true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if raw, err := enc.DecodeString(revID); err == nil && (len(raw) == 32 || len(raw) == 64) {
			return string(raw), true
		}
	}
	return revID, true
}

func isHexDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// BanPeer records peerID as banned at bannedAt (retaining the latest timestamp
// if already banned so concurrent gossips cannot move the ban earlier).
func (s *Store) BanPeer(peerID string, bannedAt time.Time) {
	if s == nil {
		return
	}
	key, ok := canonicalPeerIDString(peerID)
	if !ok {
		return
	}
	if bannedAt.IsZero() {
		bannedAt = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers == nil {
		s.peers = make(map[string]time.Time)
	}
	if prev, exists := s.peers[key]; !exists || bannedAt.After(prev) {
		s.peers[key] = bannedAt
	}
}

// UnbanPeer removes peerID from the banned set and clears its legacy event watermark.
func (s *Store) UnbanPeer(peerID string) {
	if s == nil {
		return
	}
	key, ok := canonicalPeerIDString(peerID)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.peers, key)
	delete(s.legacyPeerEvents, key)
}

// IsPeerBanned reports whether peerID is currently banned.
func (s *Store) IsPeerBanned(peerID string) bool {
	if s == nil {
		return false
	}
	key, ok := canonicalPeerIDString(peerID)
	if !ok {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, banned := s.peers[key]
	return banned
}

// IsPeerIDBanned is a convenience helper for decoded peer.ID values.
func (s *Store) IsPeerIDBanned(p peer.ID) bool {
	if s == nil || p == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, banned := s.peers[p.String()]
	return banned
}

// BannedPeerCount returns the number of currently banned peers.
func (s *Store) BannedPeerCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peers)
}

// ReconcilePeers replaces the banned peer set with peerIDs as of effectiveAt.
// Any existing ban recorded at or after effectiveAt is preserved (cannot be
// unbanned by an older snapshot). Returns newly banned peer IDs and lifted peer IDs.
func (s *Store) ReconcilePeers(peerIDs []string, effectiveAt time.Time) (newlyBanned []peer.ID, unbanned []string) {
	if s == nil {
		return nil, nil
	}
	desired := make(map[string]peer.ID, len(peerIDs))
	for _, raw := range peerIDs {
		p, err := peer.Decode(raw)
		if err != nil {
			continue
		}
		desired[p.String()] = p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers == nil {
		s.peers = make(map[string]time.Time)
	}
	for existing, bannedAt := range s.peers {
		if _, still := desired[existing]; still {
			continue
		}
		if !bannedAt.Before(effectiveAt) {
			continue
		}
		delete(s.peers, existing)
		delete(s.legacyPeerEvents, existing)
		unbanned = append(unbanned, existing)
	}
	for key, p := range desired {
		if _, exists := s.peers[key]; exists {
			continue
		}
		s.peers[key] = effectiveAt
		newlyBanned = append(newlyBanned, p)
	}
	return newlyBanned, unbanned
}

// RevokeBiscuitID records an encoded (hex or base64url) Biscuit revocation ID
// until expiry. Never evicted by capacity.
func (s *Store) RevokeBiscuitID(revID string, expiry, now time.Time) {
	if s == nil {
		return
	}
	key, ok := NormalizeBiscuitRevocationKey(revID)
	if !ok {
		return
	}
	s.revokeBiscuitKey(key, expiry, now)
}

// RevokeBiscuitDigest records a raw binary Biscuit revocation ID until expiry.
func (s *Store) RevokeBiscuitDigest(raw []byte, expiry, now time.Time) {
	if s == nil || len(raw) == 0 {
		return
	}
	s.revokeBiscuitKey(string(raw), expiry, now)
}

func (s *Store) revokeBiscuitKey(key string, expiry, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	if expiry.IsZero() {
		expiry = now.Add(DefaultRevocationTTL)
	}
	if !now.Before(expiry) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.biscuits == nil {
		s.biscuits = make(map[string]time.Time)
	}
	if shouldPruneMap(len(s.biscuits), s.pruneAtBiscuits, s.lastPruneBiscuits, now) {
		for k, exp := range s.biscuits {
			if !now.Before(exp) {
				delete(s.biscuits, k)
			}
		}
		s.pruneAtBiscuits = max(pruneMinEntries, 2*len(s.biscuits))
		s.lastPruneBiscuits = now
	}
	if s.lastPruneBiscuits.IsZero() {
		s.lastPruneBiscuits = now
	}
	if prev, ok := s.biscuits[key]; !ok || expiry.After(prev) {
		s.biscuits[key] = expiry
	}
}

// IsBiscuitRevoked checks whether any block revocation ID of b is active at now.
func (s *Store) IsBiscuitRevoked(b *biscuit.Biscuit, now time.Time) bool {
	if s == nil || b == nil {
		return false
	}
	return s.IsAnyBiscuitIDRevoked(b.RevocationIds(), now)
}

// IsBiscuitIDRevoked checks whether an encoded (hex or base64url) Biscuit
// revocation ID is active at now.
func (s *Store) IsBiscuitIDRevoked(revID string, now time.Time) bool {
	if s == nil || revID == "" {
		return false
	}
	key, ok := NormalizeBiscuitRevocationKey(revID)
	if !ok {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	exp, exists := s.biscuits[key]
	return exists && now.Before(exp)
}

// IsAnyBiscuitIDRevoked checks whether any raw revocation ID in ids is active at now.
func (s *Store) IsAnyBiscuitIDRevoked(ids [][]byte, now time.Time) bool {
	if s == nil || len(ids) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	if len(s.biscuits) == 0 {
		s.mu.RUnlock()
		return false
	}
	for _, id := range ids {
		if exp, ok := s.biscuits[string(id)]; ok && now.Before(exp) {
			s.mu.RUnlock()
			return true
		}
	}
	s.mu.RUnlock()
	return false
}

// ActiveBiscuitCount returns the number of unexpired Biscuit revocation entries at now.
func (s *Store) ActiveBiscuitCount(now time.Time) int {
	if s == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, exp := range s.biscuits {
		if now.Before(exp) {
			n++
		} else {
			delete(s.biscuits, k)
		}
	}
	return n
}

// RevokeSubjectDigest records a 32-byte SHA-256(issuer || 0x00 || subject)
// digest as revoked until expiry. Never evicted by capacity.
func (s *Store) RevokeSubjectDigest(digest [sha256.Size]byte, expiry, now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	if expiry.IsZero() {
		expiry = now.Add(DefaultRevocationTTL)
	}
	if !now.Before(expiry) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subjects == nil {
		s.subjects = make(map[[sha256.Size]byte]time.Time)
	}
	if shouldPruneMap(len(s.subjects), s.pruneAtSubjects, s.lastPruneSubjects, now) {
		for k, exp := range s.subjects {
			if !now.Before(exp) {
				delete(s.subjects, k)
			}
		}
		s.pruneAtSubjects = max(pruneMinEntries, 2*len(s.subjects))
		s.lastPruneSubjects = now
	}
	if s.lastPruneSubjects.IsZero() {
		s.lastPruneSubjects = now
	}
	if prev, ok := s.subjects[digest]; !ok || expiry.After(prev) {
		s.subjects[digest] = expiry
	}
}

// IsSubjectDigestRevoked reports whether digest is actively revoked at now.
func (s *Store) IsSubjectDigestRevoked(digest [sha256.Size]byte, now time.Time) bool {
	if s == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	exp, ok := s.subjects[digest]
	s.mu.RUnlock()
	return ok && now.Before(exp)
}

// IsSubjectRevoked computes SHA-256(issuer || 0x00 || subject) and checks revocation.
func (s *Store) IsSubjectRevoked(issuer, subject string, now time.Time) bool {
	if s == nil || issuer == "" || subject == "" {
		return false
	}
	digest, err := api.SubjectRevocationDigest(issuer, subject)
	if err != nil {
		return false
	}
	return s.IsSubjectDigestRevoked(digest, now)
}

// RevokeHWKeyHash records a 32-byte canonical H(PK_hw) digest as revoked until expiry.
func (s *Store) RevokeHWKeyHash(hwKeyHash [sha256.Size]byte, expiry, now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	if expiry.IsZero() {
		expiry = now.Add(DefaultRevocationTTL)
	}
	if !now.Before(expiry) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hwKeys == nil {
		s.hwKeys = make(map[[sha256.Size]byte]time.Time)
	}
	if shouldPruneMap(len(s.hwKeys), s.pruneAtHWKeys, s.lastPruneHWKeys, now) {
		for k, exp := range s.hwKeys {
			if !now.Before(exp) {
				delete(s.hwKeys, k)
			}
		}
		s.pruneAtHWKeys = max(pruneMinEntries, 2*len(s.hwKeys))
		s.lastPruneHWKeys = now
	}
	if s.lastPruneHWKeys.IsZero() {
		s.lastPruneHWKeys = now
	}
	if prev, ok := s.hwKeys[hwKeyHash]; !ok || expiry.After(prev) {
		s.hwKeys[hwKeyHash] = expiry
	}
}

// IsHWKeyRevoked reports whether hwKeyHash is actively revoked at now.
func (s *Store) IsHWKeyRevoked(hwKeyHash [sha256.Size]byte, now time.Time) bool {
	if s == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	exp, ok := s.hwKeys[hwKeyHash]
	s.mu.RUnlock()
	return ok && now.Before(exp)
}

// RevokeIntermediateKeyID records a revoked Tier-1 intermediate key ID until expiry.
func (s *Store) RevokeIntermediateKeyID(keyID uint32, expiry, now time.Time) {
	if s == nil {
		return
	}
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	if expiry.IsZero() {
		expiry = now.Add(DefaultRevocationTTL)
	}
	if !now.Before(expiry) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.intermediates == nil {
		s.intermediates = make(map[uint32]time.Time)
	}
	if shouldPruneMap(len(s.intermediates), s.pruneAtIntermediates, s.lastPruneIntermediates, now) {
		for k, exp := range s.intermediates {
			if !now.Before(exp) {
				delete(s.intermediates, k)
			}
		}
		s.pruneAtIntermediates = max(pruneMinEntries, 2*len(s.intermediates))
		s.lastPruneIntermediates = now
	}
	if s.lastPruneIntermediates.IsZero() {
		s.lastPruneIntermediates = now
	}
	if prev, ok := s.intermediates[keyID]; !ok || expiry.After(prev) {
		s.intermediates[keyID] = expiry
	}
}

// IsIntermediateKeyRevoked reports whether Tier-1 keyID is actively revoked at now.
func (s *Store) IsIntermediateKeyRevoked(keyID uint32, now time.Time) bool {
	if s == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	exp, ok := s.intermediates[keyID]
	s.mu.RUnlock()
	return ok && now.Before(exp)
}

// DowngradePeerTier records a monotonic hardware-tier floor for peerID.
// A downgrade can only weaken (increase rank toward TIER_4 = 40) or extend
// expiry at the same rank; a stronger tier rank never overwrites a weaker active floor.
func (s *Store) DowngradePeerTier(peerID string, tier api.HardwareTier, expiry, now time.Time) (DowngradedTierEntry, bool) {
	if s == nil {
		return DowngradedTierEntry{}, false
	}
	key, ok := canonicalPeerIDString(peerID)
	if !ok {
		return DowngradedTierEntry{}, false
	}
	if tier == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		return DowngradedTierEntry{}, false
	}
	if err := api.ValidateHardwareTier(tier); err != nil {
		return DowngradedTierEntry{}, false
	}
	rank := api.HardwareTierRank(tier)
	if now.IsZero() {
		now = time.Now()
	}
	if expiry.IsZero() {
		expiry = now.Add(DefaultRevocationTTL)
	}
	if !now.Before(expiry) {
		return DowngradedTierEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.downgrades == nil {
		s.downgrades = make(map[string]DowngradedTierEntry)
	}
	if shouldPruneMap(len(s.downgrades), s.pruneAtDowngrades, s.lastPruneDowngrades, now) {
		for k, ent := range s.downgrades {
			if !now.Before(ent.ExpiresAt) {
				delete(s.downgrades, k)
			}
		}
		s.pruneAtDowngrades = max(pruneMinEntries, 2*len(s.downgrades))
		s.lastPruneDowngrades = now
	}
	if s.lastPruneDowngrades.IsZero() {
		s.lastPruneDowngrades = now
	}
	if prev, exists := s.downgrades[key]; exists && now.Before(prev.ExpiresAt) {
		if rank < prev.Rank {
			// Monotonic: never silently re-promote an active downgrade floor.
			return prev, false
		}
		if rank == prev.Rank {
			// Extending TTL at an unchanged downgrade rank refreshes ExpiresAt
			// in place WITHOUT bumping UpdatedAt or returning changed=true, so
			// periodic /revocations syncs do not terminate post-downgrade streams.
			if expiry.After(prev.ExpiresAt) {
				prev.ExpiresAt = expiry
				s.downgrades[key] = prev
			}
			return prev, false
		}
	}
	entry := DowngradedTierEntry{Tier: tier, Rank: rank, UpdatedAt: now, ExpiresAt: expiry}
	s.downgrades[key] = entry
	return entry, true
}

// PeerTierFloor returns the active downgraded hardware tier floor for peerID at now.
func (s *Store) PeerTierFloor(peerID string, now time.Time) (DowngradedTierEntry, bool) {
	if s == nil {
		return DowngradedTierEntry{}, false
	}
	key, ok := canonicalPeerIDString(peerID)
	if !ok {
		return DowngradedTierEntry{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	ent, exists := s.downgrades[key]
	s.mu.RUnlock()
	if !exists || !now.Before(ent.ExpiresAt) {
		return DowngradedTierEntry{}, false
	}
	return ent, true
}

// ActiveEntryCount returns the total count of active entries across all maps
// (used for telemetry and non-eviction tests).
func (s *Store) ActiveEntryCount(now time.Time) int {
	if s == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.peers)
	for _, exp := range s.biscuits {
		if now.Before(exp) {
			n++
		}
	}
	for _, exp := range s.subjects {
		if now.Before(exp) {
			n++
		}
	}
	for _, exp := range s.hwKeys {
		if now.Before(exp) {
			n++
		}
	}
	for _, exp := range s.intermediates {
		if now.Before(exp) {
			n++
		}
	}
	for _, ent := range s.downgrades {
		if now.Before(ent.ExpiresAt) {
			n++
		}
	}
	return n
}

// HasSeenEventHash reports whether a verified MeshEvent with hash has already
// been applied within the recent deduplication window. Callers can use this
// before expensive signature verification on direct push replays.
func (s *Store) HasSeenEventHash(hash [sha256.Size]byte, now time.Time) bool {
	if s == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if seenAt, ok := s.seenSeqByHash[hash]; ok && now.Sub(seenAt) <= eventDedupTTL {
		return true
	}
	if seenAt, ok := s.seenUnseq[hash]; ok && now.Sub(seenAt) <= eventDedupTTL {
		return true
	}
	return false
}

func (s *Store) pruneSeenSeqLocked(now time.Time) {
	if len(s.seenSeq) == 0 {
		return
	}
	if len(s.seenSeq) < maxSeenSeqEvents && !s.lastPruneSeenSeq.IsZero() && now.Sub(s.lastPruneSeenSeq) < storePruneInterval {
		return
	}
	for k, ent := range s.seenSeq {
		if now.Sub(ent.seenAt) > eventDedupTTL {
			delete(s.seenSeq, k)
			delete(s.seenSeqByHash, ent.hash)
		}
	}
	for h, ts := range s.seenSeqByHash {
		if now.Sub(ts) > eventDedupTTL {
			delete(s.seenSeqByHash, h)
		}
	}
	for len(s.seenSeq) >= maxSeenSeqEvents {
		var oldestKey eventSeqKey
		var oldestTime time.Time
		first := true
		for k, ent := range s.seenSeq {
			if first || ent.seenAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = ent.seenAt
				first = false
			}
		}
		if first {
			break
		}
		delete(s.seenSeqByHash, s.seenSeq[oldestKey].hash)
		delete(s.seenSeq, oldestKey)
	}
	if len(s.maxSeqByEpoch) > maxTrackedEpochs {
		for ep := range s.maxSeqByEpoch {
			if ep != s.highestEpoch {
				delete(s.maxSeqByEpoch, ep)
				delete(s.maxSeqHashByEpoch, ep)
				if len(s.maxSeqByEpoch) <= maxTrackedEpochs/2 {
					break
				}
			}
		}
	}
	s.lastPruneSeenSeq = now
}

func (s *Store) pruneSeenUnseqLocked(now time.Time) {
	if len(s.seenUnseq) == 0 {
		return
	}
	if len(s.seenUnseq) < maxSeenUnseqEvents && !s.lastPruneSeenUnseq.IsZero() && now.Sub(s.lastPruneSeenUnseq) < storePruneInterval {
		return
	}
	for h, ts := range s.seenUnseq {
		if now.Sub(ts) > eventDedupTTL {
			delete(s.seenUnseq, h)
		}
	}
	for len(s.seenUnseq) >= maxSeenUnseqEvents {
		var oldestHash [sha256.Size]byte
		var oldestTime time.Time
		first := true
		for h, ts := range s.seenUnseq {
			if first || ts.Before(oldestTime) {
				oldestHash = h
				oldestTime = ts
				first = false
			}
		}
		if first {
			break
		}
		delete(s.seenUnseq, oldestHash)
	}
	s.lastPruneSeenUnseq = now
}

func (s *Store) pruneLegacyPeerEventsLocked(now time.Time) {
	if len(s.legacyPeerEvents) == 0 {
		return
	}
	if len(s.legacyPeerEvents) < maxLegacyPeerEvents && !s.lastPruneLegacy.IsZero() && now.Sub(s.lastPruneLegacy) < storePruneInterval {
		return
	}
	for k, ent := range s.legacyPeerEvents {
		if now.Sub(ent.seenAt) > eventDedupTTL {
			delete(s.legacyPeerEvents, k)
		}
	}
	for len(s.legacyPeerEvents) >= maxLegacyPeerEvents {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, ent := range s.legacyPeerEvents {
			if first || ent.seenAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = ent.seenAt
				first = false
			}
		}
		if first {
			break
		}
		delete(s.legacyPeerEvents, oldestKey)
	}
	s.lastPruneLegacy = now
}

// AcceptEventOrder enforces CRDT deduplication, equivocation detection, and
// bidirectional hash-chain verification on cryptographically verified MeshEvents.
//
// For sequenced events (quorum_epoch > 0 || seq_no > 0), valid unseen events
// arriving out of order (e.g. seq=2 before seq=1 over GossipSub or concurrent
// push) are ACCEPTED rather than dropped, preventing revocation suppression.
// Exact duplicates return ErrDuplicateEvent, conflicting hashes at the same
// (quorum_epoch, seq_no) return ErrEquivocatingEvent, and prev_event_hash
// mismatches against either seq-1 (forward check) or seq+1 (backward check)
// return ErrBrokenEventChain. When a sequence gap is observed, gapDetected is
// true so callers can schedule an asynchronous /revocations catch-up sync.
//
// For legacy unsequenced local-dev events (quorum_epoch == 0 && seq_no == 0),
// exact duplicates are deduplicated by MeshEventHash within eventDedupTTL, and
// peer-targeted BANNED events enforce per-peer monotonic event_time_ms.
func (s *Store) AcceptEventOrder(event *api.MeshEvent) (gapDetected bool, err error) {
	if s == nil || event == nil {
		return false, errors.New("store or event is nil")
	}
	curHash, err := api.MeshEventHash(event)
	if err != nil {
		return false, err
	}
	now := time.Now()
	epoch := event.GetQuorumEpoch()
	seq := event.GetSeqNo()
	if epoch > 0 || seq > 0 {
		var prevHash [sha256.Size]byte
		hasPrev := len(event.GetPrevEventHash()) == sha256.Size
		if hasPrev {
			copy(prevHash[:], event.GetPrevEventHash())
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		if s.seenSeq == nil {
			s.seenSeq = make(map[eventSeqKey]seenSeqEvent)
			s.seenSeqByHash = make(map[[sha256.Size]byte]time.Time)
			s.lastPruneSeenSeq = now
		}
		if s.maxSeqByEpoch == nil {
			s.maxSeqByEpoch = make(map[uint64]uint64)
		}
		if s.maxSeqHashByEpoch == nil {
			s.maxSeqHashByEpoch = make(map[uint64][sha256.Size]byte)
		}
		s.pruneSeenSeqLocked(now)

		key := eventSeqKey{epoch: epoch, seq: seq}
		if prev, exists := s.seenSeq[key]; exists {
			if prev.hash == curHash {
				return false, ErrDuplicateEvent
			}
			return false, fmt.Errorf("%w: epoch %d seq %d", ErrEquivocatingEvent, epoch, seq)
		}
		// Forward hash-chain check against (epoch, seq-1) when present.
		if seq > 0 {
			if pred, ok := s.seenSeq[eventSeqKey{epoch: epoch, seq: seq - 1}]; ok {
				if hasPrev && prevHash != pred.hash {
					return false, fmt.Errorf("%w: epoch %d seq %d prev_event_hash mismatch", ErrBrokenEventChain, epoch, seq)
				}
			}
		}
		// Backward hash-chain check against (epoch, seq+1) when seq+1 arrived earlier.
		if seq < math.MaxUint64 {
			if succ, ok := s.seenSeq[eventSeqKey{epoch: epoch, seq: seq + 1}]; ok {
				if succ.hasPrev && succ.prevHash != curHash {
					return false, fmt.Errorf("%w: epoch %d seq %d disagrees with seq %d prev_event_hash", ErrBrokenEventChain, epoch, seq, seq+1)
				}
			}
		}

		s.seenSeq[key] = seenSeqEvent{
			hash:     curHash,
			hasPrev:  hasPrev,
			prevHash: prevHash,
			seenAt:   now,
		}
		s.seenSeqByHash[curHash] = now

		if prevMax, ok := s.maxSeqByEpoch[epoch]; ok {
			if prevMax < math.MaxUint64 && seq > prevMax+1 {
				gapDetected = true
			}
			if seq > prevMax {
				s.maxSeqByEpoch[epoch] = seq
				s.maxSeqHashByEpoch[epoch] = curHash
			}
		} else {
			if s.hasHighestEpoch && epoch > s.highestEpoch && seq > 1 {
				gapDetected = true
			}
			s.maxSeqByEpoch[epoch] = seq
			s.maxSeqHashByEpoch[epoch] = curHash
		}
		if !s.hasHighestEpoch || epoch > s.highestEpoch {
			s.hasHighestEpoch = true
			s.highestEpoch = epoch
		}
		return gapDetected, nil
	}

	// Legacy unsequenced event (local-dev): deduplicate by hash and enforce
	// per-peer monotonic event_time_ms for peer-targeted BANNED events.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seenUnseq == nil {
		s.seenUnseq = make(map[[sha256.Size]byte]time.Time)
		s.lastPruneSeenUnseq = now
	}
	s.pruneSeenUnseqLocked(now)
	if seenAt, exists := s.seenUnseq[curHash]; exists && now.Sub(seenAt) <= eventDedupTTL {
		return false, ErrDuplicateEvent
	}

	if event.GetType() == api.MeshEvent_BANNED && event.GetPeerId() != "" {
		if key, ok := canonicalPeerIDString(event.GetPeerId()); ok {
			if s.legacyPeerEvents == nil {
				s.legacyPeerEvents = make(map[string]legacyPeerEvent)
				s.lastPruneLegacy = now
			}
			s.pruneLegacyPeerEventsLocked(now)
			var eventMs int64
			if ts := event.GetEventTime(); ts != nil && ts.IsValid() {
				eventMs = ts.AsTime().UnixMilli()
			}
			if prev, exists := s.legacyPeerEvents[key]; exists && eventMs < prev.eventMs {
				return false, fmt.Errorf("%w: legacy event_time %d < %d for peer %s", ErrRegressedEvent, eventMs, prev.eventMs, key)
			}
			s.legacyPeerEvents[key] = legacyPeerEvent{eventMs: eventMs, seenAt: now}
		}
	}
	s.seenUnseq[curHash] = now
	return false, nil
}

// SyncFromResponse ingests every revocation and downgrade field from a
// verified RevocationsResponse into the store (except peer reconciliation,
// which callers invoke via ReconcilePeers so they can close connections on
// newly banned peers). It returns the peer IDs whose hardware-tier floor was
// newly installed or strictly weakened (changed == true).
func (s *Store) SyncFromResponse(resp *api.RevocationsResponse, now time.Time) (downgradedPeers []peer.ID, err error) {
	if s == nil || resp == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if seq := resp.GetRevocationHeadSeq(); seq > 0 && len(resp.GetRevocationHeadHash()) == sha256.Size {
		var h [sha256.Size]byte
		copy(h[:], resp.GetRevocationHeadHash())
		if err := s.checkRevocationHeadConflict(resp.GetQuorumEpoch(), seq, h); err != nil {
			return nil, err
		}
	}
	expiry := now.Add(DefaultRevocationTTL)
	for _, revID := range resp.GetRevocationIds() {
		s.RevokeBiscuitID(revID, expiry, now)
	}
	for _, raw := range resp.GetRevokedHwKeyHashes() {
		if len(raw) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], raw)
			s.RevokeHWKeyHash(h, expiry, now)
		}
	}
	for _, raw := range resp.GetRevokedSubjectDigests() {
		if len(raw) == sha256.Size {
			var d [sha256.Size]byte
			copy(d[:], raw)
			s.RevokeSubjectDigest(d, expiry, now)
		}
	}
	for _, kid := range resp.GetRevokedIntermediateKeyIds() {
		s.RevokeIntermediateKeyID(kid, expiry, now)
	}
	for _, d := range resp.GetDowngradedPeerTiers() {
		if d == nil {
			continue
		}
		if _, changed := s.DowngradePeerTier(d.GetPeerId(), d.GetDowngradedHwTier(), expiry, now); changed {
			if p, err := peer.Decode(d.GetPeerId()); err == nil {
				downgradedPeers = append(downgradedPeers, p)
			}
		}
	}
	if seq := resp.GetRevocationHeadSeq(); seq > 0 && len(resp.GetRevocationHeadHash()) == sha256.Size {
		var h [sha256.Size]byte
		copy(h[:], resp.GetRevocationHeadHash())
		if err := s.RecordRevocationHead(resp.GetQuorumEpoch(), seq, h); err != nil {
			return downgradedPeers, err
		}
	}
	return downgradedPeers, nil
}

func (s *Store) checkRevocationHeadConflict(epoch, seq uint64, hash [sha256.Size]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.maxSeqByEpoch[epoch]; ok && seq == prev && s.maxSeqHashByEpoch[epoch] != hash {
		return fmt.Errorf("%w: epoch %d seq %d", ErrEquivocatingEvent, epoch, seq)
	}
	return nil
}

// RecordRevocationHead monotonically records the highest verified revocation
// sequence and hash for epoch. It returns ErrEquivocatingEvent if an equal
// (epoch, seq) carries a different hash, and prunes tracked epochs above
// maxTrackedEpochs (never pruning highestEpoch or epoch).
func (s *Store) RecordRevocationHead(epoch, seq uint64, hash [sha256.Size]byte) error {
	if s == nil {
		return nil
	}
	if seq == 0 {
		return errors.New("revocation head seq must be >= 1")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxSeqByEpoch == nil {
		s.maxSeqByEpoch = make(map[uint64]uint64)
	}
	if s.maxSeqHashByEpoch == nil {
		s.maxSeqHashByEpoch = make(map[uint64][sha256.Size]byte)
	}
	if prev, ok := s.maxSeqByEpoch[epoch]; ok {
		if seq == prev && s.maxSeqHashByEpoch[epoch] != hash {
			return fmt.Errorf("%w: epoch %d seq %d", ErrEquivocatingEvent, epoch, seq)
		}
		if seq > prev {
			s.maxSeqByEpoch[epoch] = seq
			s.maxSeqHashByEpoch[epoch] = hash
		}
	} else {
		s.maxSeqByEpoch[epoch] = seq
		s.maxSeqHashByEpoch[epoch] = hash
	}
	if !s.hasHighestEpoch || epoch > s.highestEpoch {
		s.hasHighestEpoch = true
		s.highestEpoch = epoch
	}
	if len(s.maxSeqByEpoch) > maxTrackedEpochs {
		for ep := range s.maxSeqByEpoch {
			if ep != s.highestEpoch && ep != epoch {
				delete(s.maxSeqByEpoch, ep)
				delete(s.maxSeqHashByEpoch, ep)
				if len(s.maxSeqByEpoch) <= maxTrackedEpochs/2 {
					break
				}
			}
		}
	}
	return nil
}

// RevocationHead returns the highest tracked (epoch, seq, hash) across all
// sequenced revocation events and verified /revocations syncs.
func (s *Store) RevocationHead() (epoch, seq uint64, hash [sha256.Size]byte, ok bool) {
	if s == nil {
		return 0, 0, hash, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.hasHighestEpoch {
		return 0, 0, hash, false
	}
	ep := s.highestEpoch
	seq, ok = s.maxSeqByEpoch[ep]
	if !ok {
		return 0, 0, hash, false
	}
	return ep, seq, s.maxSeqHashByEpoch[ep], true
}

// RevocationHeadForEpoch returns the highest tracked (seq, hash) for epoch.
func (s *Store) RevocationHeadForEpoch(epoch uint64) (seq uint64, hash [sha256.Size]byte, ok bool) {
	if s == nil {
		return 0, hash, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	seq, ok = s.maxSeqByEpoch[epoch]
	if !ok {
		return 0, hash, false
	}
	return seq, s.maxSeqHashByEpoch[epoch], true
}
