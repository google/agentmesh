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
	stdcrypto "crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

const (
	// PushMaxBytes caps a single direct /mesh/revocation-push/1.0.0 MeshEvent frame.
	PushMaxBytes = 64 * 1024
	// PushReadTimeout bounds how long a peer may hold a direct revocation-push
	// stream open before delivering its signed event.
	PushReadTimeout = 5 * time.Second
	// PushMaxConcurrentPerPeer bounds concurrent direct push streams per peer
	// to defeat slowloris/stream exhaustion before general rate limits.
	PushMaxConcurrentPerPeer = 4
	// UnknownKeySyncCooldown prevents untrusted-key floods from amplifying CP /keys polls.
	UnknownKeySyncCooldown = 5 * time.Second
)

// EventExpiry returns the effective expiration timestamp for a revocation event,
// falling back to now + api.BiscuitTokenTTL when no future expiry is set.
func EventExpiry(event *api.MeshEvent, now time.Time) time.Time {
	if ts := event.GetRevocationExpireTime(); ts != nil && ts.IsValid() && ts.AsTime().After(now) {
		return ts.AsTime()
	}
	return now.Add(api.BiscuitTokenTTL)
}

// CheckClaimsNotRevoked verifies a parsed Biscuit's intermediate issuer key ID,
// revocation IDs, peer IDs, targeted subject digests, and hardware key hashes
// against the non-evictable revocation store.
func (s *Store) CheckClaimsNotRevoked(claims *identity.VerifiedBiscuitClaims, now time.Time) error {
	if s == nil || claims == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if claims.Biscuit != nil {
		if rkid := claims.Biscuit.RootKeyID(); rkid != nil && s.IsIntermediateKeyRevoked(*rkid, now) {
			return errors.New("intermediate issuer key is revoked")
		}
	}
	if s.IsAnyBiscuitIDRevoked(claims.RevocationIDs, now) {
		return errors.New("biscuit is revoked")
	}
	for _, pid := range claims.PeerIDs() {
		if s.IsPeerBanned(pid) {
			return fmt.Errorf("peer %s is banned", pid)
		}
	}
	for _, d := range claims.SubjectDigests() {
		if s.IsSubjectDigestRevoked(d, now) {
			return errors.New("subject is revoked")
		}
	}
	for _, h := range claims.HWKeyHashes() {
		if s.IsHWKeyRevoked(h, now) {
			return errors.New("hardware key is revoked")
		}
	}
	return nil
}

// PushGuard coordinates per-peer concurrency limits, replay rate limiting, and
// unknown-key control-plane sync cooldowns for revocation streams and gossip.
// Its zero value is ready to use.
type PushGuard struct {
	pushMu       sync.Mutex
	pushInFlight map[string]int

	replayOnce    sync.Once
	replayLimiter *ratelimit.PeerRateLimiter

	syncMu             sync.Mutex
	lastUnknownKeySync time.Time
}

// AllowReplay applies a per-peer token bucket to duplicate/stale/unknown-key
// revocation traffic to prevent CPU exhaustion without starving honest retries.
func (g *PushGuard) AllowReplay(p peer.ID) bool {
	if g == nil || p == "" {
		return true
	}
	g.replayOnce.Do(func() {
		rl, err := ratelimit.NewPeerRateLimiterWithRate(1024, 10, 20)
		if err == nil {
			g.replayLimiter = rl
		}
	})
	if g.replayLimiter == nil {
		return true
	}
	return g.replayLimiter.Allow(p.String())
}

// AcquirePushSlot reserves one of PushMaxConcurrentPerPeer in-flight revocation
// push slots for p. Callers must invoke the returned release function when done.
func (g *PushGuard) AcquirePushSlot(p peer.ID) (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	key := p.String()
	g.pushMu.Lock()
	if g.pushInFlight == nil {
		g.pushInFlight = make(map[string]int)
	}
	if g.pushInFlight[key] >= PushMaxConcurrentPerPeer {
		g.pushMu.Unlock()
		return nil, false
	}
	g.pushInFlight[key]++
	g.pushMu.Unlock()
	return func() {
		g.pushMu.Lock()
		if g.pushInFlight[key] <= 1 {
			delete(g.pushInFlight, key)
		} else {
			g.pushInFlight[key]--
		}
		g.pushMu.Unlock()
	}, true
}

// TriggerUnknownKeySync invokes trigger at most once per UnknownKeySyncCooldown
// when an event references an unknown signing key.
func (g *PushGuard) TriggerUnknownKeySync(now time.Time, trigger func()) {
	if g == nil || trigger == nil {
		return
	}
	g.syncMu.Lock()
	if !g.lastUnknownKeySync.IsZero() && now.Sub(g.lastUnknownKeySync) < UnknownKeySyncCooldown {
		g.syncMu.Unlock()
		return
	}
	g.lastUnknownKeySync = now
	g.syncMu.Unlock()
	trigger()
}

// PushStreamConfig parameterizes HandlePushStream for node and router callers.
type PushStreamConfig struct {
	Store               *Store
	Strikes             *StrikeTracker
	Guard               *PushGuard
	Freshness           time.Duration
	AllowPeer           func(peer.ID) bool
	AllowUnknownKeySync func(peer.ID) bool
	TrustedKeys         func() (legacy []ed25519.PublicKey, tier0 map[uint32]stdcrypto.PublicKey)
	OnUnknownKeySync    func(time.Time)
	OnStrike            func(peer.ID, time.Time, bool)
	OnVerifiedEvent     func(peer.ID, *api.MeshEvent)
}

// HandlePushStream handles one direct /mesh/revocation-push/1.0.0 stream with
// per-peer concurrency bounds, seen-hash fast-path deduplication, strike
// tracking, and cryptographic MeshEvent verification.
func HandlePushStream(s network.Stream, cfg PushStreamConfig) {
	remotePeer := s.Conn().RemotePeer()
	if cfg.AllowPeer != nil && !cfg.AllowPeer(remotePeer) {
		_ = s.Reset()
		return
	}
	now := time.Now()
	if cfg.Strikes != nil && cfg.Strikes.IsBlocked(remotePeer.String(), now) {
		_ = s.Reset()
		return
	}
	strike := func(at time.Time, structural bool) {
		if cfg.OnStrike != nil {
			cfg.OnStrike(remotePeer, at, structural)
		}
	}
	releaseSlot, ok := cfg.Guard.AcquirePushSlot(remotePeer)
	if !ok {
		strike(now, true)
		_ = s.Reset()
		return
	}
	defer releaseSlot()

	_ = s.SetReadDeadline(now.Add(PushReadTimeout))
	reader := msgio.NewVarintReaderSize(s, PushMaxBytes)
	raw, err := reader.ReadMsg()
	if err != nil {
		strike(time.Now(), true)
		_ = s.Reset()
		return
	}
	defer reader.ReleaseMsg(raw)

	var event api.MeshEvent
	if err := proto.Unmarshal(raw, &event); err != nil {
		strike(time.Now(), true)
		_ = s.Reset()
		return
	}
	if !api.IsPriorityRevocationEvent(event.Type) {
		strike(time.Now(), true)
		_ = s.Reset()
		return
	}
	verifyNow := time.Now()
	if evHash, hErr := api.MeshEventHash(&event); hErr == nil && cfg.Store != nil && cfg.Store.HasSeenEventHash(evHash, verifyNow) {
		if !cfg.Guard.AllowReplay(remotePeer) {
			strike(verifyNow, true)
			_ = s.Reset()
			return
		}
		_ = s.Close()
		return
	}
	var legacy []ed25519.PublicKey
	var tier0 map[uint32]stdcrypto.PublicKey
	if cfg.TrustedKeys != nil {
		legacy, tier0 = cfg.TrustedKeys()
	}
	if err := api.VerifyMeshEvent(&event, legacy, tier0, verifyNow, cfg.Freshness); err != nil {
		if errors.Is(err, api.ErrStaleMeshEvent) {
			if !cfg.Guard.AllowReplay(remotePeer) {
				strike(verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		if errors.Is(err, api.ErrUnknownMeshEventKey) && (cfg.AllowUnknownKeySync == nil || cfg.AllowUnknownKeySync(remotePeer)) {
			if cfg.OnUnknownKeySync != nil {
				cfg.OnUnknownKeySync(verifyNow)
			}
			if !cfg.Guard.AllowReplay(remotePeer) {
				strike(verifyNow, true)
			}
			_ = s.Reset()
			return
		}
		strike(verifyNow, true)
		_ = s.Reset()
		return
	}
	if cfg.OnVerifiedEvent != nil {
		cfg.OnVerifiedEvent(remotePeer, &event)
	}
	_ = s.Close()
}
