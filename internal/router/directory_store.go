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
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/protobuf/proto"
)

const (
	maxDirectoryRecords   = 100000
	maxRecordsPerProvider = 1024
	maxDocWatermarks      = 100000
)

var (
	errDocRollback         = errors.New("stale ingress document sign_time")
	errRecordStoreFull     = errors.New("directory record store at capacity")
	errProviderRecordLimit = errors.New("provider directory record limit reached")
)

var directoryRecordsExpiredTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "agentmesh_router_directory_records_expired_total",
	Help: "Directory records dropped because their provider stopped announcing them for the mesh's record TTL",
})

var directoryRecordsRejectedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "agentmesh_router_directory_records_rejected_total",
	Help: "Directory records refused by the local record store, by reason",
}, []string{"reason"})

func init() {
	for _, reason := range []string{"doc_rollback", "store_full", "provider_quota"} {
		directoryRecordsRejectedTotal.WithLabelValues(reason)
	}
}

// docWatermark persists monotonic anti-rollback state for a peer's signed
// ingress documents across null-overwrites, withdrawals, bans, and shorter
// directory record TTLs until the newest accepted bundle itself expires.
type docWatermark struct {
	signTime   time.Time
	expireTime time.Time
	payloadSHA [32]byte
	cleared    bool
}

// recordStore is the directory records this router holds: its own members'
// and the copies other routers placed on it, by key and provider. A record
// carries the addresses of its provider's last announcement, which the next
// announcement replaces, and lives for the mesh's record TTL after it;
// a withdrawal removes it at once.
type recordStore struct {
	ttl                   time.Duration
	maxRecordsPerProvider int

	mu             sync.Mutex
	keys           map[string]map[peer.ID]*directoryRecord
	providerCounts map[peer.ID]int
	count          int
	docWatermarks  map[peer.ID]docWatermark
}

type directoryRecord struct {
	addrs         []multiaddr.Multiaddr
	ingress       *api.ServiceIngress
	documents     *api.SignedIngressDocuments
	docSignTime   time.Time
	docExpireTime time.Time
	expires       time.Time
}

type providerEntry struct {
	info          peer.AddrInfo
	ingress       *api.ServiceIngress
	documents     *api.SignedIngressDocuments
	docSignTime   time.Time
	docExpireTime time.Time
}

func cloneServiceIngress(ing *api.ServiceIngress) *api.ServiceIngress {
	if ing == nil {
		return nil
	}
	return proto.Clone(ing).(*api.ServiceIngress)
}

func newRecordStore(ttl time.Duration) *recordStore {
	return &recordStore{
		ttl:                   ttl,
		maxRecordsPerProvider: maxRecordsPerProvider,
		keys:                  map[string]map[peer.ID]*directoryRecord{},
		providerCounts:        map[peer.ID]int{},
		docWatermarks:         map[peer.ID]docWatermark{},
	}
}

// put stores or replaces the provider's record under key.
func (s *recordStore) put(key []byte, p peer.ID, addrs []multiaddr.Multiaddr, now time.Time) {
	s.putWithIngress(key, p, addrs, nil, now)
}

// putWithIngress stores or replaces the provider's record and optional external
// ingress configuration under key.
func (s *recordStore) putWithIngress(key []byte, p peer.ID, addrs []multiaddr.Multiaddr, ingress *api.ServiceIngress, now time.Time) {
	_ = s.putRecord(key, p, addrs, ingress, nil, time.Time{}, time.Time{}, now)
}

// putRecord stores or replaces the provider's record under key. When docs is
// non-nil, putRecord enforces monotonic anti-rollback against docWatermarks[p]
// (which survives null-overwrites, withdrawals, bans, and directory record TTL
// expiry until the accepted bundle itself expires).
func (s *recordStore) putRecord(key []byte, p peer.ID, addrs []multiaddr.Multiaddr, ingress *api.ServiceIngress, docs *api.SignedIngressDocuments, docSignTime, docExpireTime, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var payloadSHA [32]byte
	if docs != nil {
		payloadSHA = sha256.Sum256(docs.GetPayload())
		if wm, ok := s.docWatermarks[p]; ok && now.Before(wm.expireTime) {
			if docSignTime.Before(wm.signTime) || (docSignTime.Equal(wm.signTime) && (wm.cleared || payloadSHA != wm.payloadSHA)) {
				directoryRecordsRejectedTotal.WithLabelValues("doc_rollback").Inc()
				return errDocRollback
			}
		}
	}

	providers := s.keys[string(key)]
	_, exists := providers[p]
	if !exists {
		limit := s.maxRecordsPerProvider
		if limit <= 0 {
			limit = maxRecordsPerProvider
		}
		if s.providerCounts[p] >= limit {
			directoryRecordsRejectedTotal.WithLabelValues("provider_quota").Inc()
			return errProviderRecordLimit
		}
		if s.count >= maxDirectoryRecords {
			directoryRecordsRejectedTotal.WithLabelValues("store_full").Inc()
			return errRecordStoreFull
		}
	}
	if providers == nil {
		providers = map[peer.ID]*directoryRecord{}
		s.keys[string(key)] = providers
	}
	if !exists {
		s.count++
		if s.providerCounts == nil {
			s.providerCounts = map[peer.ID]int{}
		}
		s.providerCounts[p]++
	}
	providers[p] = &directoryRecord{
		addrs:         slices.Clone(addrs),
		ingress:       cloneServiceIngress(ingress),
		documents:     api.CloneSignedIngressDocuments(docs),
		docSignTime:   docSignTime,
		docExpireTime: docExpireTime,
		expires:       now.Add(s.ttl),
	}
	if docs != nil {
		s.recordWatermarkLocked(p, docWatermark{
			signTime:   docSignTime,
			expireTime: docExpireTime.Add(api.MaxIngressDocumentClockSkew),
			payloadSHA: payloadSHA,
		}, now)
	}
	return nil
}

func (s *recordStore) recordWatermarkLocked(p peer.ID, wm docWatermark, now time.Time) {
	if existing, exists := s.docWatermarks[p]; exists {
		// Never let a shorter-lifetime rotation shorten an unexpired watermark,
		// otherwise an earlier longer-lived bundle could be replayed once the
		// shorter bundle expires.
		if now.Before(existing.expireTime) && existing.expireTime.After(wm.expireTime) {
			wm.expireTime = existing.expireTime
		}
	} else if len(s.docWatermarks) >= maxDocWatermarks {
		// Sweep expired watermarks first.
		for k, existing := range s.docWatermarks {
			if !now.Before(existing.expireTime) {
				delete(s.docWatermarks, k)
			}
		}
		// If still full, evict the watermark nearest to expiry.
		if len(s.docWatermarks) >= maxDocWatermarks {
			var oldestKey peer.ID
			var oldestExp time.Time
			for k, existing := range s.docWatermarks {
				if oldestKey == "" || existing.expireTime.Before(oldestExp) {
					oldestKey = k
					oldestExp = existing.expireTime
				}
			}
			if oldestKey != "" {
				delete(s.docWatermarks, oldestKey)
			}
		}
	}
	s.docWatermarks[p] = wm
}

// docsCurrent reports whether a candidate signed document bundle for p is at
// least as new as any unexpired anti-rollback watermark held locally.
func (s *recordStore) docsCurrent(p peer.ID, docs *api.SignedIngressDocuments, docSignTime, now time.Time) bool {
	if s == nil || docs == nil {
		return true
	}
	payloadSHA := sha256.Sum256(docs.GetPayload())
	s.mu.Lock()
	defer s.mu.Unlock()
	if wm, ok := s.docWatermarks[p]; ok && now.Before(wm.expireTime) {
		if docSignTime.Before(wm.signTime) || (docSignTime.Equal(wm.signTime) && (wm.cleared || payloadSHA != wm.payloadSHA)) {
			return false
		}
	}
	return true
}

// keysOf returns a copy of every directory key under which p currently has a
// stored record.
func (s *recordStore) keysOf(p peer.ID) [][]byte {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys [][]byte
	for k, providers := range s.keys {
		if _, ok := providers[p]; ok {
			keys = append(keys, []byte(k))
		}
	}
	return keys
}

// peerDocuments returns the unexpired signed ingress documents stored under
// api.PeerKey(p), or nil if none exist or the bundle has expired.
func (s *recordStore) peerDocuments(p peer.ID, now time.Time) *api.SignedIngressDocuments {
	docs, _ := s.peerDocumentsWithMeta(p, now)
	return docs
}

// peerDocumentsWithMeta returns the unexpired signed ingress documents and
// sign_time stored under api.PeerKey(p), or (nil, zero) if absent or expired.
func (s *recordStore) peerDocumentsWithMeta(p peer.ID, now time.Time) (*api.SignedIngressDocuments, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.keys[string(api.PeerKey(p))][p]
	if rec == nil || !now.Before(rec.expires) || rec.documents == nil {
		return nil, time.Time{}
	}
	if !rec.docExpireTime.IsZero() && !now.Before(rec.docExpireTime) {
		return nil, time.Time{}
	}
	return api.CloneSignedIngressDocuments(rec.documents), rec.docSignTime
}

// clearPeerDocuments clears published documents for p without deleting its
// anti-rollback watermark (used when mesh policy revokes document publication).
// It returns a copy of the peer's stored addresses and whether documents were
// cleared.
func (s *recordStore) clearPeerDocuments(p peer.ID) ([]multiaddr.Multiaddr, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.keys[string(api.PeerKey(p))][p]
	if rec == nil || rec.documents == nil {
		return nil, false
	}
	rec.documents = nil
	rec.docSignTime = time.Time{}
	rec.docExpireTime = time.Time{}
	if wm, ok := s.docWatermarks[p]; ok {
		wm.cleared = true
		s.docWatermarks[p] = wm
	}
	return slices.Clone(rec.addrs), true
}

// remove drops the provider's record under key and reports whether there
// was one. Anti-rollback watermarks are intentionally preserved.
func (s *recordStore) remove(key []byte, p peer.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	providers := s.keys[string(key)]
	if _, ok := providers[p]; !ok {
		return false
	}
	delete(providers, p)
	s.count--
	s.decProviderCountLocked(p)
	if len(providers) == 0 {
		delete(s.keys, string(key))
	}
	return true
}

// removePeer drops all records held for p across every key (e.g. when p is banned).
// Anti-rollback watermarks are intentionally preserved so old bundles cannot be
// replayed if the peer is later unbanned or placed by a lagging router.
func (s *recordStore) removePeer(p peer.ID) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, providers := range s.keys {
		if _, ok := providers[p]; ok {
			delete(providers, p)
			s.count--
		}
		if len(providers) == 0 {
			delete(s.keys, k)
		}
	}
	delete(s.providerCounts, p)
}

func (s *recordStore) decProviderCountLocked(p peer.ID) {
	if s.providerCounts[p] <= 1 {
		delete(s.providerCounts, p)
		return
	}
	s.providerCounts[p]--
}

// providerEntries is the unexpired records under key, in peer ID order so that
// two routers holding the same records answer in the same order.
func (s *recordStore) providerEntries(key []byte, now time.Time) []providerEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []providerEntry
	for p, rec := range s.keys[string(key)] {
		if !now.Before(rec.expires) {
			continue
		}
		var docs *api.SignedIngressDocuments
		var docSignTime, docExpireTime time.Time
		if rec.documents != nil && (rec.docExpireTime.IsZero() || now.Before(rec.docExpireTime)) {
			docs = api.CloneSignedIngressDocuments(rec.documents)
			docSignTime = rec.docSignTime
			docExpireTime = rec.docExpireTime
		}
		out = append(out, providerEntry{
			info:          peer.AddrInfo{ID: p, Addrs: slices.Clone(rec.addrs)},
			ingress:       cloneServiceIngress(rec.ingress),
			documents:     docs,
			docSignTime:   docSignTime,
			docExpireTime: docExpireTime,
		})
	}
	slices.SortFunc(out, func(a, b providerEntry) int { return strings.Compare(string(a.info.ID), string(b.info.ID)) })
	return out
}

// providers is the unexpired records under key, in peer ID order so that
// two routers holding the same records answer in the same order.
func (s *recordStore) providers(key []byte, now time.Time) []peer.AddrInfo {
	entries := s.providerEntries(key, now)
	out := make([]peer.AddrInfo, len(entries))
	for i, e := range entries {
		out[i] = e.info
	}
	return out
}

// sweep drops the records that expired (and watermarks whose bundles expired)
// and returns how many records were dropped.
func (s *recordStore) sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired := 0
	for key, providers := range s.keys {
		for p, rec := range providers {
			if !now.Before(rec.expires) {
				delete(providers, p)
				s.count--
				s.decProviderCountLocked(p)
				expired++
			}
		}
		if len(providers) == 0 {
			delete(s.keys, key)
		}
	}
	for p, wm := range s.docWatermarks {
		if !now.Before(wm.expireTime) {
			delete(s.docWatermarks, p)
		}
	}
	return expired
}

// size is how many records are held, expired ones not yet swept included.
func (s *recordStore) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// recordSweepInterval is how often expired records are dropped: a third
// of their TTL, and at most every minute, so a record outlives its TTL by
// little.
func recordSweepInterval(ttl time.Duration) time.Duration {
	return max(time.Second, min(ttl/3, time.Minute))
}

// runSweep drops expired records every interval until ctx ends.
func (s *recordStore) runSweep(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if expired := s.sweep(now); expired > 0 {
				directoryRecordsExpiredTotal.Add(float64(expired))
				logger.Infow("[Directory] Records expired", "expired", expired, "held", s.size())
			}
		}
	}
}
