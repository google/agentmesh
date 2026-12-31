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
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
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
	revocationPushDialTimeout          = 2 * time.Second
	revocationPushReadTimeout          = 5 * time.Second
	revocationPushMaxBytes             = 64 * 1024
	revocationPushMaxConcurrentPerPeer = 4
	maxConcurrentRevocationPushes      = 32
	unknownKeySyncCooldown             = 5 * time.Second
)

// IsPeerBanned reports whether p is currently banned in the router's
// non-evictable revocation store.
func (r *Router) IsPeerBanned(p peer.ID) bool {
	if r == nil || p == "" {
		return false
	}
	return r.revocations.IsPeerIDBanned(p)
}

// BanPeer records p as banned at bannedAt and evicts its session, peer-router
// protection, and directory records.
func (r *Router) BanPeer(p peer.ID, bannedAt time.Time) {
	r.banPeerWithDefense(p, bannedAt, nil)
}

func (r *Router) banPeerWithDefense(p peer.ID, bannedAt time.Time, defense *SuppressionDefenseRecord) {
	if r == nil || p == "" {
		return
	}
	if bannedAt.IsZero() {
		bannedAt = time.Now()
	}
	r.revocations.BanPeer(p.String(), bannedAt)
	var keys [][]byte
	if r.records != nil {
		keys = r.records.keysOf(p)
	}
	r.forgetPeer(p)
	r.peerRouters.Delete(p)
	if r.records != nil {
		if err := r.records.removePeerWithDefense(p, defense, time.Now()); err != nil {
			r.handleDirectoryWALErr("evict banned peer", err)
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

func (r *Router) recordRevokedBiscuitID(revID string, expiry time.Time) {
	if r == nil {
		return
	}
	r.revocations.RevokeBiscuitID(revID, expiry, time.Now())
}

func (r *Router) isBiscuitRevoked(b *biscuit.Biscuit) bool {
	if r == nil || b == nil {
		return false
	}
	return r.revocations.IsBiscuitRevoked(b, time.Now())
}

func (r *Router) isPeerRouter(p peer.ID) bool {
	if r == nil || p == "" {
		return false
	}
	_, ok := r.peerRouters.Load(p)
	return ok
}

func (r *Router) checkClaimsNotRevoked(claims *identity.VerifiedBiscuitClaims, now time.Time) error {
	if r == nil || claims == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if claims.Biscuit != nil {
		if rkid := claims.Biscuit.RootKeyID(); rkid != nil && r.revocations.IsIntermediateKeyRevoked(*rkid, now) {
			return errors.New("intermediate issuer key is revoked")
		}
	}
	if r.revocations.IsAnyBiscuitIDRevoked(claims.RevocationIDs, now) {
		return errors.New("biscuit is revoked")
	}
	for _, pid := range claims.PeerIDs() {
		if r.revocations.IsPeerBanned(pid) {
			return fmt.Errorf("peer %s is banned", pid)
		}
	}
	for _, d := range claims.SubjectDigests() {
		if r.revocations.IsSubjectDigestRevoked(d, now) {
			return errors.New("subject is revoked")
		}
	}
	for _, h := range claims.HWKeyHashes() {
		if r.revocations.IsHWKeyRevoked(h, now) {
			return errors.New("hardware key is revoked")
		}
	}
	return nil
}

func (r *Router) allowRevocationReplay(p peer.ID) bool {
	if r == nil || p == "" {
		return true
	}
	r.revReplayOnce.Do(func() {
		rl, err := ratelimit.NewPeerRateLimiterWithRate(1024, 10, 20)
		if err == nil {
			r.revReplayLimiter = rl
		}
	})
	if r.revReplayLimiter == nil {
		return true
	}
	return r.revReplayLimiter.Allow(p.String())
}

func (r *Router) acquireRevocationPushSlot(p peer.ID) (func(), bool) {
	key := p.String()
	r.revPushMu.Lock()
	if r.revPushInFlight == nil {
		r.revPushInFlight = make(map[string]int)
	}
	if r.revPushInFlight[key] >= revocationPushMaxConcurrentPerPeer {
		r.revPushMu.Unlock()
		return nil, false
	}
	r.revPushInFlight[key]++
	r.revPushMu.Unlock()
	return func() {
		r.revPushMu.Lock()
		if r.revPushInFlight[key] <= 1 {
			delete(r.revPushInFlight, key)
		} else {
			r.revPushInFlight[key]--
		}
		r.revPushMu.Unlock()
	}, true
}

func (r *Router) triggerUnknownKeySync(now time.Time) {
	if r == nil || r.syncTrigger == nil {
		return
	}
	r.revUnknownKeySyncMu.Lock()
	if !r.lastUnknownKeySync.IsZero() && now.Sub(r.lastUnknownKeySync) < unknownKeySyncCooldown {
		r.revUnknownKeySyncMu.Unlock()
		return
	}
	r.lastUnknownKeySync = now
	r.revUnknownKeySyncMu.Unlock()
	r.triggerSync()
}

// validateMeshEvent is the GossipSub validator for api.GossipEvents: reject
// (drop and do not forward) anything undecodable or not signed by a trusted
// control plane, ignore anything stale, and strike/disconnect non-router
// members flooding invalid messages so they cannot starve the shared PubSub queue.
func (r *Router) validateMeshEvent(_ context.Context, from peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	now := time.Now()
	author := msg.GetFrom()
	if author == "" {
		author = from
	}
	if r.revocationStrikes.IsBlocked(author.String(), now) {
		return pubsub.ValidationReject
	}
	var event api.MeshEvent
	if err := proto.Unmarshal(msg.Data, &event); err != nil {
		logger.Warnf("[Router Event] Rejecting undecodable event from %s (author %s)", from, author)
		r.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	tier0 := r.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = r.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, now, meshEventFreshness); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			logger.Warnf("[Router Event] Dropping stale or future event from %s: %v", from, err)
			return pubsub.ValidationIgnore
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) && (r.isPeerRouter(author) || r.isPeerRouter(from)) {
			r.triggerUnknownKeySync(now)
			if !r.allowRevocationReplay(from) {
				r.recordRevocationStrike(from, now, true)
			}
			return pubsub.ValidationReject
		}
		logger.Warnf("[Router Event] Potential spoofing attempt from %s (author %s): %v", from, author, err)
		r.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	return pubsub.ValidationAccept
}

// validateRevocationEvent is the topic validator for the dedicated
// flood-exempt api.GossipRevocations (/mesh/revocations/v1) topic. Strikes are
// keyed on the signed PubSub message author (msg.GetFrom() under StrictSign),
// never disconnecting honest peer routers on unknown signing keys during rotation.
func (r *Router) validateRevocationEvent(_ context.Context, from peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	now := time.Now()
	author := msg.GetFrom()
	if author == "" {
		author = from
	}
	if r.revocationStrikes.IsBlocked(author.String(), now) {
		return pubsub.ValidationReject
	}
	var event api.MeshEvent
	if err := proto.Unmarshal(msg.Data, &event); err != nil {
		r.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	if !api.IsPriorityRevocationEvent(event.Type) {
		r.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	tier0 := r.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = r.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, now, meshEventFreshness); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			return pubsub.ValidationIgnore
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) && (r.isPeerRouter(author) || r.isPeerRouter(from)) {
			r.triggerUnknownKeySync(now)
			if !r.allowRevocationReplay(from) {
				r.recordRevocationStrike(from, now, true)
			}
			return pubsub.ValidationReject
		}
		r.recordRevocationStrike(author, now, true)
		return pubsub.ValidationReject
	}
	return pubsub.ValidationAccept
}

func (r *Router) recordRevocationStrike(target peer.ID, now time.Time, structural bool) {
	if target == "" {
		return
	}
	strikes, shouldDisconnect := r.revocationStrikes.RecordInvalid(target.String(), now)
	disconnect := shouldDisconnect && (structural || !r.isPeerRouter(target))
	logger.Warnf("[Router Revocation] Invalid revocation event from %s (strikes=%d disconnect=%v)", target, strikes, disconnect)
	if disconnect && r.Host != nil {
		_ = r.Host.Network().ClosePeer(target)
	}
}

// HandleRevocationPush handles direct router-to-router priority revocation
// pushes over api.RevocationPushProtocolID, providing a PubSub-bypass fallback
// between federated routers. Non-router members are rejected immediately.
func (r *Router) HandleRevocationPush(s network.Stream) {
	remotePeer := s.Conn().RemotePeer()
	if !r.isPeerRouter(remotePeer) {
		_ = s.Reset()
		return
	}
	now := time.Now()
	if r.revocationStrikes.IsBlocked(remotePeer.String(), now) {
		_ = s.Reset()
		return
	}
	releaseSlot, ok := r.acquireRevocationPushSlot(remotePeer)
	if !ok {
		r.recordRevocationStrike(remotePeer, now, true)
		_ = s.Reset()
		return
	}
	defer releaseSlot()

	_ = s.SetReadDeadline(now.Add(revocationPushReadTimeout))
	reader := msgio.NewVarintReaderSize(s, revocationPushMaxBytes)
	raw, err := reader.ReadMsg()
	if err != nil {
		r.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	defer reader.ReleaseMsg(raw)

	var event api.MeshEvent
	if err := proto.Unmarshal(raw, &event); err != nil {
		r.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	if !api.IsPriorityRevocationEvent(event.Type) {
		r.recordRevocationStrike(remotePeer, time.Now(), true)
		_ = s.Reset()
		return
	}
	verifyNow := time.Now()
	if evHash, hErr := api.MeshEventHash(&event); hErr == nil && r.revocations.HasSeenEventHash(evHash, verifyNow) {
		if !r.allowRevocationReplay(remotePeer) {
			r.recordRevocationStrike(remotePeer, verifyNow, true)
			_ = s.Reset()
			return
		}
		_ = s.Close()
		return
	}
	tier0 := r.getTrustedTier0Keys()
	var legacy []ed25519.PublicKey
	if len(tier0) == 0 {
		legacy = r.getTrustedPublicKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, verifyNow, meshEventFreshness); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			if !r.allowRevocationReplay(remotePeer) {
				r.recordRevocationStrike(remotePeer, verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) {
			r.triggerUnknownKeySync(verifyNow)
			if !r.allowRevocationReplay(remotePeer) {
				r.recordRevocationStrike(remotePeer, verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		r.recordRevocationStrike(remotePeer, verifyNow, true)
		_ = s.Reset()
		return
	}
	applied, err := r.applyVerifiedRevocationEvent(&event)
	if err != nil {
		logger.Warnf("[Router Revocation Push] Dropped invalid event from %s: %v", remotePeer, err)
	} else if applied {
		r.pushRevocationToPeers(&event, remotePeer)
	}
	_ = s.Close()
}

func (r *Router) listenForRevocationEvents(ctx context.Context) {
	defer r.wg.Done()
	if r.RevocationTopic == nil {
		return
	}
	sub, err := r.RevocationTopic.Subscribe()
	if err != nil {
		logger.Errorf("[Router Revocation] Failed to subscribe to GossipRevocations topic: %v", err)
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
		applied, err := r.applyVerifiedRevocationEvent(&event)
		if err != nil {
			logger.Warnf("[Router Revocation] Skipped event %v: %v", event.Type, err)
			continue
		}
		if applied {
			r.pushRevocationToPeers(&event)
		}
	}
}

func routerEventExpiry(event *api.MeshEvent, now time.Time) time.Time {
	if ts := event.GetRevocationExpireTime(); ts != nil && ts.IsValid() && ts.AsTime().After(now) {
		return ts.AsTime()
	}
	return now.Add(api.BiscuitTokenTTL)
}

func (r *Router) applyVerifiedRevocationEvent(event *api.MeshEvent) (bool, error) {
	if event == nil {
		return false, errors.New("mesh event is nil")
	}
	gapDetected, err := r.revocations.AcceptEventOrder(event)
	if err != nil {
		if errors.Is(err, revocation.ErrDuplicateEvent) {
			return false, nil
		}
		return false, err
	}
	if gapDetected {
		r.triggerSync()
	}
	now := time.Now()
	expiry := routerEventExpiry(event, now)
	evDef := &SuppressionDefenseRecord{Event: proto.Clone(event).(*api.MeshEvent)}
	switch event.Type {
	case api.MeshEvent_BANNED:
		r.applyBannedPeerFromEvent(event, now)
		if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
			r.handleDirectoryWALErr("evict credentials after BANNED event", err)
		}
	case api.MeshEvent_QUARANTINE_COMMIT:
		if event.GetPeerId() != "" {
			r.applyBannedPeerFromEvent(event, now)
		}
		if len(event.GetRevokedHwKeyHash()) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], event.GetRevokedHwKeyHash())
			r.revocations.RevokeHWKeyHash(h, expiry, now)
		}
		if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
			r.handleDirectoryWALErr("evict credentials after QUARANTINE_COMMIT event", err)
		}
	case api.MeshEvent_SUBJECT_REVOKED:
		if len(event.GetRevocationDigest()) == sha256.Size {
			var d [sha256.Size]byte
			copy(d[:], event.GetRevocationDigest())
			r.revocations.RevokeSubjectDigest(d, expiry, now)
			if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
				r.handleDirectoryWALErr("evict credentials after SUBJECT_REVOKED event", err)
			}
		}
	case api.MeshEvent_BISCUIT_REVOKED:
		if len(event.GetRevocationDigest()) > 0 {
			r.revocations.RevokeBiscuitDigest(event.GetRevocationDigest(), expiry, now)
			if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
				r.handleDirectoryWALErr("evict credentials after BISCUIT_REVOKED event", err)
			}
		}
	case api.MeshEvent_HW_KEY_REVOKED:
		if len(event.GetRevokedHwKeyHash()) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], event.GetRevokedHwKeyHash())
			r.revocations.RevokeHWKeyHash(h, expiry, now)
			if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
				r.handleDirectoryWALErr("evict credentials after HW_KEY_REVOKED event", err)
			}
		}
	case api.MeshEvent_HW_TIER_DOWNGRADED:
		if event.GetPeerId() != "" {
			if p, err := peer.Decode(event.GetPeerId()); err == nil {
				if _, changed := r.revocations.DowngradePeerTier(p.String(), event.GetDowngradedHwTier(), expiry, now); changed {
					var keys [][]byte
					if r.records != nil {
						keys = r.records.keysOf(p)
					}
					r.forgetPeer(p)
					r.peerRouters.Delete(p)
					if r.records != nil {
						if err := r.records.removePeerWithDefense(p, evDef, now); err != nil {
							r.handleDirectoryWALErr("evict downgraded peer", err)
						}
					}
					if r.Host != nil {
						r.Host.ConnManager().Unprotect(p, federationTag)
						_ = r.Host.Network().ClosePeer(p)
					}
					if len(keys) > 0 {
						r.withdrawPeerReplicas(p, keys)
					}
					if err := r.pruneRevokedDirectoryRecords(evDef); err != nil {
						r.handleDirectoryWALErr("prune directory after HW_TIER_DOWNGRADED event", err)
					}
				}
			}
		}
	case api.MeshEvent_INTERMEDIATE_REVOKED:
		r.revocations.RevokeIntermediateKeyID(event.GetRevokedIntermediateKeyId(), expiry, now)
		if err := r.evictRevokedCredentialsWithDefense(evDef); err != nil {
			r.handleDirectoryWALErr("evict credentials after INTERMEDIATE_REVOKED event", err)
		}
	}
	if event.GetSeqNo() > 0 {
		ep := event.GetQuorumEpoch()
		if seq, h, ok := r.revocations.RevocationHeadForEpoch(ep); ok && seq > 0 {
			persisted := true
			if r.records != nil {
				if err := r.records.saveRevocationHead(ep, seq, h); err != nil {
					r.handleDirectoryWALErr("persist revocation head after event", err)
					persisted = false
				}
			}
			if persisted {
				if wm, err := r.SignEventWatermarkReceipt(ep, seq, h[:], now); err == nil {
					r.watermarkMu.Lock()
					if r.latestWatermarks == nil {
						r.latestWatermarks = make(map[uint64]*api.EventWatermarkReceipt)
					}
					if prev := r.latestWatermarks[ep]; prev == nil || seq > prev.GetSeqNo() {
						r.latestWatermarks[ep] = wm
					}
					r.watermarkMu.Unlock()
				}
			}
		}
	}
	return true, nil
}

// LatestWatermarkReceipt returns the router's latest signed EventWatermarkReceipt
// for epoch, or nil if none has been acknowledged.
func (r *Router) LatestWatermarkReceipt(epoch uint64) *api.EventWatermarkReceipt {
	if r == nil {
		return nil
	}
	r.watermarkMu.Lock()
	defer r.watermarkMu.Unlock()
	wm := r.latestWatermarks[epoch]
	if wm == nil {
		return nil
	}
	return proto.Clone(wm).(*api.EventWatermarkReceipt)
}

func (r *Router) applyBannedPeerFromEvent(event *api.MeshEvent, now time.Time) {
	if event.GetPeerId() == "" {
		return
	}
	bannedPeer, err := peer.Decode(event.GetPeerId())
	if err != nil {
		return
	}
	bannedAt := now
	if et := event.GetEventTime(); et != nil && et.IsValid() && et.AsTime().After(bannedAt) {
		bannedAt = et.AsTime()
	}
	logger.Infof("[Router Event] Received BANNED event for peer %s, evicting from authenticated peers and adding to blocklist", bannedPeer)
	r.banPeerWithDefense(bannedPeer, bannedAt, &SuppressionDefenseRecord{Event: proto.Clone(event).(*api.MeshEvent)})
}

func (r *Router) isMemberCredentialRevoked(cred memberCredential, now time.Time) bool {
	if cred.hasRootKeyID && r.revocations.IsIntermediateKeyRevoked(cred.rootKeyID, now) {
		return true
	}
	if r.isBiscuitRevoked(cred.biscuit) {
		return true
	}
	for _, pid := range cred.peerIDs {
		if r.revocations.IsPeerBanned(pid) {
			return true
		}
	}
	for _, d := range cred.subjectDigests {
		if r.revocations.IsSubjectDigestRevoked(d, now) {
			return true
		}
	}
	for _, h := range cred.hwKeyHashes {
		if r.revocations.IsHWKeyRevoked(h, now) {
			return true
		}
	}
	return false
}

func (r *Router) evictRevokedCredentials() {
	_ = r.evictRevokedCredentialsWithDefense(nil)
}

func (r *Router) evictRevokedCredentialsWithDefense(defense *SuppressionDefenseRecord) error {
	// Prune signed records first so each evicted record gets full claim-level
	// defense matching (never attaching an unrelated revocation event or
	// dropping a distinct unrevoked SignedProviderRecord when only a separate
	// session biscuit was revoked).
	pruneErr := r.pruneRevokedDirectoryRecords(defense)
	type revokedPeerKeys struct {
		pid  peer.ID
		keys [][]byte
	}
	var toWithdraw []revokedPeerKeys
	now := time.Now()
	r.credentials.Range(func(k, v any) bool {
		pid, ok := k.(peer.ID)
		cred, credOK := v.(memberCredential)
		if ok && credOK && r.isMemberCredentialRevoked(cred, now) {
			logger.Infof("[Revocations] Evicting peer %s with revoked credential", pid)
			var keys [][]byte
			if r.records != nil {
				keys = r.records.keysOf(pid)
				r.records.removePeerUnsigned(pid)
			}
			r.forgetPeer(pid)
			r.peerRouters.Delete(pid)
			if r.Host != nil {
				r.Host.ConnManager().Unprotect(pid, federationTag)
				_ = r.Host.Network().ClosePeer(pid)
			}
			if len(keys) > 0 {
				toWithdraw = append(toWithdraw, revokedPeerKeys{pid: pid, keys: keys})
			}
		}
		return true
	})
	for _, item := range toWithdraw {
		r.withdrawPeerReplicas(item.pid, item.keys)
	}
	return pruneErr
}

func defenseMatchesRecord(def *SuppressionDefenseRecord, pid peer.ID, claims *identity.VerifiedBiscuitClaims, revIDs [][]byte, rootKeyID uint32) bool {
	if def == nil {
		return false
	}
	var hwHashes [][sha256.Size]byte
	var subDigests [][sha256.Size]byte
	if claims != nil {
		hwHashes = claims.HWKeyHashes()
		if claims.Parsed != nil {
			for _, tp := range claims.Parsed.ThirdPartyBlocks {
				if tp != nil && !slices.Contains(hwHashes, tp.KeyHash) {
					hwHashes = append(hwHashes, tp.KeyHash)
				}
			}
		}
		subDigests = claims.SubjectDigests()
		if len(revIDs) == 0 {
			revIDs = claims.RevocationIDs
		}
	}
	hasHW := func(raw []byte) bool {
		for _, h := range hwHashes {
			if bytes.Equal(h[:], raw) {
				return true
			}
		}
		return false
	}
	hasSub := func(raw []byte) bool {
		for _, d := range subDigests {
			if bytes.Equal(d[:], raw) {
				return true
			}
		}
		return false
	}
	hasRev := func(raw []byte) bool {
		for _, id := range revIDs {
			if bytes.Equal(id, raw) {
				return true
			}
		}
		return false
	}
	if ev := def.Event; ev != nil {
		switch ev.GetType() {
		case api.MeshEvent_BANNED, api.MeshEvent_HW_TIER_DOWNGRADED:
			p, err := peer.Decode(ev.GetPeerId())
			return err == nil && p == pid
		case api.MeshEvent_QUARANTINE_COMMIT:
			if ev.GetPeerId() != "" {
				if p, err := peer.Decode(ev.GetPeerId()); err == nil && p == pid {
					return true
				}
			}
			return hasHW(ev.GetRevokedHwKeyHash())
		case api.MeshEvent_BISCUIT_REVOKED:
			return hasRev(ev.GetRevocationDigest())
		case api.MeshEvent_SUBJECT_REVOKED:
			return hasSub(ev.GetRevocationDigest())
		case api.MeshEvent_HW_KEY_REVOKED:
			return hasHW(ev.GetRevokedHwKeyHash())
		case api.MeshEvent_INTERMEDIATE_REVOKED:
			return rootKeyID != 0 && ev.GetRevokedIntermediateKeyId() == rootKeyID
		}
		return false
	}
	if rr := def.RevocationsResponse; rr != nil {
		for _, bp := range rr.GetBannedPeerIds() {
			if p, err := peer.Decode(bp); err == nil && p == pid {
				return true
			}
		}
		for _, d := range rr.GetDowngradedPeerTiers() {
			if d != nil {
				if p, err := peer.Decode(d.GetPeerId()); err == nil && p == pid {
					return true
				}
			}
		}
		for _, id := range rr.GetRevocationIds() {
			if norm, ok := revocation.NormalizeBiscuitRevocationKey(id); ok && hasRev([]byte(norm)) {
				return true
			}
		}
		for _, sd := range rr.GetRevokedSubjectDigests() {
			if hasSub(sd) {
				return true
			}
		}
		for _, hh := range rr.GetRevokedHwKeyHashes() {
			if hasHW(hh) {
				return true
			}
		}
		if rootKeyID != 0 {
			for _, kid := range rr.GetRevokedIntermediateKeyIds() {
				if kid == rootKeyID {
					return true
				}
			}
		}
		return false
	}
	if qn := def.PartitionQuarantine; qn != nil {
		if qn.GetTargetPeerId() != "" {
			if p, err := peer.Decode(qn.GetTargetPeerId()); err == nil && p == pid {
				return true
			}
		}
		return hasHW(qn.GetTargetHwKeyHash())
	}
	if info := def.ControlPlaneInfo; info != nil {
		for _, bp := range info.GetBannedPeerIds() {
			if p, err := peer.Decode(bp); err == nil && p == pid {
				return true
			}
		}
	}
	return false
}

// pruneRevokedDirectoryRecords re-verifies every stored SignedProviderRecord
// against the active epoch, expiry, trusted keys, and full revocation store
// (WITHOUT evaluating mesh policy publish/ingress grants, so startup before
// syncPolicy or transient policy sync failures never wipe receipted records).
// When defense is non-nil, it is attached only to records it actually matches.
func (r *Router) pruneRevokedDirectoryRecords(defense *SuppressionDefenseRecord) error {
	if r == nil || r.records == nil || !r.hasTrustedControlPlaneKeys() {
		return nil
	}
	now := time.Now()
	if _, err := r.records.pruneSignedRecords(func(sr *api.SignedProviderRecord) (bool, *SuppressionDefenseRecord) {
		pid, err := peer.Decode(sr.GetProviderPeerId())
		if err != nil {
			return true, nil
		}
		_, _, claims, revIDs, rootKeyID, err := r.verifySignedProviderRecordWithPolicy(sr, sr.GetKey(), pid, sr.GetService(), sr.GetAddrs(), sr.GetIngress(), now, false)
		if err != nil {
			if defenseMatchesRecord(defense, pid, claims, revIDs, rootKeyID) {
				return true, defense
			}
			return true, nil
		}
		return false, nil
	}, now); err != nil {
		r.handleDirectoryWALErr("prune revoked records", err)
		return err
	}
	return nil
}

func (r *Router) peerSupportsRevocationPush(pid peer.ID) bool {
	if r == nil || r.Host == nil {
		return false
	}
	protos, err := r.Host.Peerstore().GetProtocols(pid)
	if err != nil || len(protos) == 0 {
		// Peerstore has not recorded identify protocols yet; let NewStream
		// with WithNoDial negotiate directly on the live connection.
		return true
	}
	return slices.Contains(protos, api.RevocationPushProtocolID)
}

// pushRevocationToPeers fans out a newly applied priority revocation event over
// direct api.RevocationPushProtocolID streams to currently connected
// authenticated peers using a bounded concurrency semaphore tracked by r.wg
// and network.WithNoDial so pushes never trigger dial storms or Close() races.
func (r *Router) pushRevocationToPeers(event *api.MeshEvent, excludePeers ...peer.ID) {
	if r == nil || r.Host == nil || event == nil || r.shutdown.Load() {
		return
	}
	payload, err := proto.Marshal(event)
	if err != nil {
		return
	}
	var targets []peer.ID
	r.authenticatedPeers.Range(func(k, _ any) bool {
		pid, ok := k.(peer.ID)
		if !ok || pid == "" || slices.Contains(excludePeers, pid) || r.IsPeerBanned(pid) {
			return true
		}
		if r.Host.Network().Connectedness(pid) != network.Connected {
			return true
		}
		if !r.peerSupportsRevocationPush(pid) {
			return true
		}
		targets = append(targets, pid)
		return true
	})
	if len(targets) == 0 {
		return
	}
	r.revPushSemOnce.Do(func() {
		r.revPushSem = make(chan struct{}, maxConcurrentRevocationPushes)
	})
	baseCtx := r.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	r.revPushMu.Lock()
	if r.revPushClosed || r.shutdown.Load() {
		r.revPushMu.Unlock()
		return
	}
	r.wg.Add(1)
	r.revPushMu.Unlock()

	go func() {
		defer r.wg.Done()
		for _, pid := range targets {
			if r.shutdown.Load() || baseCtx.Err() != nil {
				return
			}
			select {
			case r.revPushSem <- struct{}{}:
			case <-baseCtx.Done():
				return
			}
			r.revPushMu.Lock()
			if r.revPushClosed || r.shutdown.Load() {
				r.revPushMu.Unlock()
				<-r.revPushSem
				return
			}
			r.wg.Add(1)
			r.revPushMu.Unlock()

			pid := pid
			go func() {
				defer r.wg.Done()
				defer func() { <-r.revPushSem }()
				ctx, cancel := context.WithTimeout(network.WithNoDial(baseCtx, "revocation-push"), revocationPushDialTimeout)
				defer cancel()
				s, err := r.Host.NewStream(ctx, pid, api.RevocationPushProtocolID)
				if err != nil {
					return
				}
				_ = s.SetWriteDeadline(time.Now().Add(revocationPushDialTimeout))
				if err := msgio.NewVarintWriter(s).WriteMsg(payload); err != nil {
					_ = s.Reset()
					return
				}
				_ = s.Close()
			}()
		}
	}()
}
