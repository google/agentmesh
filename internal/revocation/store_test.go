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

package revocation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func testPeerID(t *testing.T) peer.ID {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func TestStoreNonEvictableUnder20kEntries(t *testing.T) {
	var st Store // verify zero-value safety
	now := time.Now().UTC()
	exp := now.Add(time.Hour)

	aliceDigest, err := api.SubjectRevocationDigest("https://idp.example", "alice")
	if err != nil {
		t.Fatal(err)
	}
	st.RevokeSubjectDigest(aliceDigest, exp, now)
	firstPeer := testPeerID(t)
	st.BanPeer(firstPeer.String(), now)
	firstBiscuit := sha256.Sum256([]byte("biscuit-0"))
	st.RevokeBiscuitID(hex.EncodeToString(firstBiscuit[:]), exp, now)

	// Flood 20,000 additional live entries across biscuits, subjects, and hwKeys
	// (2x the old 10,000-entry LRU limit).
	for i := 0; i < 20000; i++ {
		d := sha256.Sum256([]byte(fmt.Sprintf("flood-%d", i)))
		switch i % 3 {
		case 0:
			st.RevokeBiscuitDigest(d[:], exp, now)
		case 1:
			st.RevokeSubjectDigest(d, exp, now)
		case 2:
			st.RevokeHWKeyHash(d, exp, now)
		}
	}

	// None of the live entries may be evicted.
	if !st.IsSubjectDigestRevoked(aliceDigest, now) {
		t.Fatal("alice subject revocation was evicted under 20k load")
	}
	if !st.IsPeerBanned(firstPeer.String()) {
		t.Fatal("firstPeer ban was evicted under 20k load")
	}
	// Hex and all 4 base64 encodings must normalize to the exact same slot.
	for _, encoded := range []string{
		hex.EncodeToString(firstBiscuit[:]),
		base64.RawURLEncoding.EncodeToString(firstBiscuit[:]),
		base64.URLEncoding.EncodeToString(firstBiscuit[:]),
		base64.StdEncoding.EncodeToString(firstBiscuit[:]),
		base64.RawStdEncoding.EncodeToString(firstBiscuit[:]),
	} {
		k, ok := NormalizeBiscuitRevocationKey(encoded)
		if !ok || k != string(firstBiscuit[:]) {
			t.Fatalf("NormalizeBiscuitRevocationKey(%q) = (%x, %v), want %x", encoded, k, ok, firstBiscuit)
		}
		st.RevokeBiscuitID(encoded, exp, now)
	}
	if !st.IsAnyBiscuitIDRevoked([][]byte{firstBiscuit[:]}, now) {
		t.Fatal("firstBiscuit revocation was evicted or mismatched encoding")
	}
	if got := st.ActiveEntryCount(now); got < 20003 {
		t.Fatalf("ActiveEntryCount = %d, want >= 20003", got)
	}
	// After expiry, time-based pruning (>5m) reclaims expired entries even on a single insert.
	afterExp := exp.Add(10 * time.Minute)
	if st.IsSubjectDigestRevoked(aliceDigest, afterExp) {
		t.Fatal("expired subject revocation should not be active")
	}
	if st.IsAnyBiscuitIDRevoked([][]byte{firstBiscuit[:]}, afterExp) {
		t.Fatal("expired biscuit revocation should not be active")
	}
	fresh := sha256.Sum256([]byte("post-expiry-fresh"))
	st.RevokeBiscuitDigest(fresh[:], afterExp.Add(time.Hour), afterExp)
	st.mu.RLock()
	remainingBiscuits := len(st.biscuits)
	st.mu.RUnlock()
	if remainingBiscuits != 1 {
		t.Fatalf("expected time-based prune to leave only 1 active biscuit, got %d", remainingBiscuits)
	}
}

func TestStoreMonotonicTierDowngradeAndIntermediateRevocation(t *testing.T) {
	st := NewStore()
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	pid := testPeerID(t).String()

	// Downgrade from Tier 1 to Tier 3.
	ent, changed := st.DowngradePeerTier(pid, api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, exp, now)
	if !changed || ent.Rank != 30 {
		t.Fatalf("expected downgrade to rank 30, got changed=%v ent=%+v", changed, ent)
	}
	origUpdatedAt := ent.UpdatedAt

	// Extending expiry at the SAME rank (periodic /revocations poll) must update
	// ExpiresAt in place WITHOUT changing UpdatedAt or returning changed=true.
	laterNow := now.Add(30 * time.Second)
	laterExp := exp.Add(24 * time.Hour)
	ent, changed = st.DowngradePeerTier(pid, api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, laterExp, laterNow)
	if changed {
		t.Fatalf("same-rank expiry extension must return changed=false, got changed=true ent=%+v", ent)
	}
	if !ent.UpdatedAt.Equal(origUpdatedAt) || !ent.ExpiresAt.Equal(laterExp) {
		t.Fatalf("same-rank expiry extension mutated UpdatedAt or skipped ExpiresAt: got %+v, want UpdatedAt=%v ExpiresAt=%v", ent, origUpdatedAt, laterExp)
	}

	// Attempt to re-promote to Tier 2 must be ignored monotonically.
	ent, changed = st.DowngradePeerTier(pid, api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE, exp.Add(time.Hour), laterNow)
	if changed || ent.Rank != 30 {
		t.Fatalf("downgrade floor silently re-promoted: changed=%v ent=%+v", changed, ent)
	}
	// Further downgrade to Tier 4 must succeed and bump UpdatedAt.
	ent, changed = st.DowngradePeerTier(pid, api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, laterExp, laterNow)
	if !changed || ent.Rank != 40 || !ent.UpdatedAt.Equal(laterNow) {
		t.Fatalf("expected further downgrade to rank 40 at %v, got changed=%v ent=%+v", laterNow, changed, ent)
	}
	got, ok := st.PeerTierFloor(pid, laterNow)
	if !ok || got.Rank != 40 {
		t.Fatalf("PeerTierFloor = (%+v, %v), want rank 40", got, ok)
	}

	// SyncFromResponse must only report newly/strictly downgraded peers.
	resp := &api.RevocationsResponse{
		DowngradedPeerTiers: []*api.PeerTierDowngrade{
			{PeerId: pid, DowngradedHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY},
		},
	}
	if changedPeers, err := st.SyncFromResponse(resp, laterNow.Add(30*time.Second)); err != nil || len(changedPeers) != 0 {
		t.Fatalf("SyncFromResponse re-reported unchanged downgraded peers: peers=%v err=%v", changedPeers, err)
	}

	// Tier-0 key ID cannot be recorded as a revoked intermediate key; Tier-1 can.
	tier0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	tier1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 2)
	st.RevokeIntermediateKeyID(tier0ID, exp, now)
	if st.IsIntermediateKeyRevoked(tier0ID, now) {
		t.Fatal("Tier-0 key ID must not be recorded in intermediate revocation set")
	}
	st.RevokeIntermediateKeyID(tier1ID, exp, now)
	if !st.IsIntermediateKeyRevoked(tier1ID, now) {
		t.Fatal("Tier-1 key ID should be active in intermediate revocation set")
	}
}

func TestStoreCRDTEventOrderOutOfOrderAndHashChain(t *testing.T) {
	st := NewStore()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p1 := testPeerID(t).String()
	p2 := testPeerID(t).String()
	p3 := testPeerID(t).String()

	e1 := &api.MeshEvent{
		Type:        api.MeshEvent_BANNED,
		PeerId:      p1,
		QuorumEpoch: 2,
		SeqNo:       10,
		EventTime:   timestamppb.New(now),
	}
	if err := api.SignMeshEvent(e1, 0, priv, now); err != nil {
		t.Fatal(err)
	}
	h1, err := api.MeshEventHash(e1)
	if err != nil {
		t.Fatal(err)
	}
	if gap, err := st.AcceptEventOrder(e1); err != nil || gap {
		t.Fatalf("AcceptEventOrder(e1) = (%v, %v), want (false, nil)", gap, err)
	}
	if !st.HasSeenEventHash(h1, now) {
		t.Fatal("HasSeenEventHash returned false for applied sequenced event")
	}
	// Exact duplicate returns ErrDuplicateEvent.
	if _, err := st.AcceptEventOrder(e1); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("duplicate event got %v, want ErrDuplicateEvent", err)
	}
	// Equivocating event at same (epoch=2, seq=10) returns ErrEquivocatingEvent.
	eq := &api.MeshEvent{
		Type:        api.MeshEvent_BANNED,
		PeerId:      p2,
		QuorumEpoch: 2,
		SeqNo:       10,
		EventTime:   timestamppb.New(now),
	}
	if _, err := st.AcceptEventOrder(eq); !errors.Is(err, ErrEquivocatingEvent) {
		t.Fatalf("equivocating event got %v, want ErrEquivocatingEvent", err)
	}
	// Broken prev_event_hash on consecutive seq=11 returns ErrBrokenEventChain.
	badChain := &api.MeshEvent{
		Type:          api.MeshEvent_BANNED,
		PeerId:        p2,
		QuorumEpoch:   2,
		SeqNo:         11,
		PrevEventHash: make([]byte, sha256.Size),
		EventTime:     timestamppb.New(now),
	}
	if _, err := st.AcceptEventOrder(badChain); !errors.Is(err, ErrBrokenEventChain) {
		t.Fatalf("broken chain got %v, want ErrBrokenEventChain", err)
	}

	// Build valid seq=11 and seq=12, then deliver OUT OF ORDER: seq=12 BEFORE seq=11!
	e2 := &api.MeshEvent{
		Type:          api.MeshEvent_BANNED,
		PeerId:        p2,
		QuorumEpoch:   2,
		SeqNo:         11,
		PrevEventHash: h1[:],
		EventTime:     timestamppb.New(now),
	}
	if err := api.SignMeshEvent(e2, 0, priv, now); err != nil {
		t.Fatal(err)
	}
	h2, err := api.MeshEventHash(e2)
	if err != nil {
		t.Fatal(err)
	}
	e3 := &api.MeshEvent{
		Type:          api.MeshEvent_BANNED,
		PeerId:        p3,
		QuorumEpoch:   2,
		SeqNo:         12,
		PrevEventHash: h2[:],
		EventTime:     timestamppb.New(now),
	}
	if err := api.SignMeshEvent(e3, 0, priv, now); err != nil {
		t.Fatal(err)
	}

	// seq=12 arrives first -> accepted and reports gapDetected=true so caller triggers catch-up sync.
	if gap, err := st.AcceptEventOrder(e3); err != nil || !gap {
		t.Fatalf("out-of-order e3 got (gap=%v, err=%v), want (true, nil)", gap, err)
	}
	// Forged seq=11 whose hash disagrees with e3.PrevEventHash is caught by backward chain check!
	forgedMid := &api.MeshEvent{
		Type:          api.MeshEvent_BANNED,
		PeerId:        testPeerID(t).String(),
		QuorumEpoch:   2,
		SeqNo:         11,
		PrevEventHash: h1[:],
		EventTime:     timestamppb.New(now),
	}
	if _, err := st.AcceptEventOrder(forgedMid); !errors.Is(err, ErrBrokenEventChain) {
		t.Fatalf("forged middle event got %v, want ErrBrokenEventChain", err)
	}
	// Genuine seq=11 arriving AFTER seq=12 MUST be accepted (CRDT monotone union — no revocation suppression!).
	if gap, err := st.AcceptEventOrder(e2); err != nil || gap {
		t.Fatalf("late genuine e2 got (gap=%v, err=%v), want (false, nil)", gap, err)
	}
	// Replaying e1 now returns ErrDuplicateEvent (already in sliding window).
	if _, err := st.AcceptEventOrder(e1); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("replayed e1 got %v, want ErrDuplicateEvent", err)
	}

	// Unsequenced local-dev SUBJECT_REVOKED (no peer_id) is deduplicated by hash.
	d, _ := api.SubjectRevocationDigest("https://idp.example", "alice")
	unseq := &api.MeshEvent{
		Type:             api.MeshEvent_SUBJECT_REVOKED,
		RevocationDigest: d[:],
		EventTime:        timestamppb.New(now),
	}
	if _, err := st.AcceptEventOrder(unseq); err != nil {
		t.Fatalf("first unsequenced event: %v", err)
	}
	if _, err := st.AcceptEventOrder(unseq); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("duplicate unsequenced event got %v, want ErrDuplicateEvent", err)
	}

	// MaxUint64 seq_no must not wrap around into seq 0.
	maxSeqEv := &api.MeshEvent{
		Type:             api.MeshEvent_SUBJECT_REVOKED,
		QuorumEpoch:      3,
		SeqNo:            math.MaxUint64,
		RevocationDigest: d[:],
		EventTime:        timestamppb.New(now),
	}
	if _, err := st.AcceptEventOrder(maxSeqEv); err != nil {
		t.Fatalf("MaxUint64 seq event failed: %v", err)
	}
}

func TestStrikeTrackerDisconnectsAfterTwoStrikesAndBoundsMemory(t *testing.T) {
	st := NewStrikeTracker(2, time.Minute, 8)
	now := time.Now().UTC()

	if got := st.StrikeCount("evil-peer", now); got != 0 {
		t.Fatalf("initial StrikeCount = %d, want 0", got)
	}
	strikes, disc := st.RecordInvalid("evil-peer", now)
	if strikes != 1 || disc || st.IsBlocked("evil-peer", now) || st.StrikeCount("evil-peer", now) != 1 {
		t.Fatalf("1st strike = (%d, %v, count=%d), want (1, false, 1)", strikes, disc, st.StrikeCount("evil-peer", now))
	}
	strikes, disc = st.RecordInvalid("evil-peer", now.Add(5*time.Second))
	if strikes != 2 || !disc || !st.IsBlocked("evil-peer", now.Add(5*time.Second)) || st.StrikeCount("evil-peer", now.Add(5*time.Second)) != 2 {
		t.Fatalf("2nd strike = (%d, %v), want (2, true)", strikes, disc)
	}
	// After window expires, peer is cleared.
	if st.IsBlocked("evil-peer", now.Add(2*time.Minute)) || st.StrikeCount("evil-peer", now.Add(2*time.Minute)) != 0 {
		t.Fatal("strike should expire after window")
	}
	// Sybil peer flood stays bounded at maxPeers=8.
	for i := 0; i < 50; i++ {
		st.RecordInvalid(fmt.Sprintf("sybil-%d", i), now.Add(3*time.Minute))
	}
	st.mu.Lock()
	n := len(st.entries)
	st.mu.Unlock()
	if n > 8 {
		t.Fatalf("StrikeTracker entries = %d, want <= 8", n)
	}
}

func TestStoreIsBiscuitIDRevoked(t *testing.T) {
	now := time.Now().UTC()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	hexID := fmt.Sprintf("%x", raw)
	b64URLID := base64.RawURLEncoding.EncodeToString(raw)
	b64StdID := base64.StdEncoding.EncodeToString(raw)
	var st Store
	st.RevokeBiscuitDigest(raw, now.Add(time.Minute), now)

	tests := []struct {
		name string
		id   string
		at   time.Time
		want bool
	}{
		{name: "active hex encoding", id: hexID, at: now, want: true},
		{name: "active base64url encoding", id: b64URLID, at: now, want: true},
		{name: "active standard base64 encoding", id: b64StdID, at: now, want: true},
		{name: "expired entry", id: hexID, at: now.Add(2 * time.Minute), want: false},
		{name: "empty id", id: "", at: now, want: false},
		{name: "unknown id", id: "unknown-id", at: now, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := st.IsBiscuitIDRevoked(tt.id, tt.at); got != tt.want {
				t.Fatalf("IsBiscuitIDRevoked(%q) = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}

func TestSyncFromResponseRejectsEquivocatingHeadBeforeMutating(t *testing.T) {
	var st Store
	now := time.Now().UTC()
	h1 := sha256.Sum256([]byte("head-1"))
	h2 := sha256.Sum256([]byte("head-2"))
	if err := st.RecordRevocationHead(2, 10, h1); err != nil {
		t.Fatal(err)
	}
	var hw [sha256.Size]byte
	hw[0] = 0xab
	_, err := st.SyncFromResponse(&api.RevocationsResponse{
		QuorumEpoch:        2,
		RevocationHeadSeq:  10,
		RevocationHeadHash: h2[:],
		RevokedHwKeyHashes: [][]byte{hw[:]},
	}, now)
	if !errors.Is(err, ErrEquivocatingEvent) {
		t.Fatalf("expected ErrEquivocatingEvent, got %v", err)
	}
	if st.IsHWKeyRevoked(hw, now) {
		t.Fatal("SyncFromResponse mutated revocation store before rejecting equivocating head")
	}
}
