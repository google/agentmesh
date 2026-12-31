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
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	bbolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

const (
	maxDirectoryRecords   = 100000
	maxRecordsPerProvider = 1024
	maxDocWatermarks      = 100000
)

var (
	errDocRollback         = errors.New("stale ingress document sign_time")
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

var (
	walRecordsBucket      = []byte("records")
	walTombstonesBucket   = []byte("tombstones")
	walNoncesBucket       = []byte("nonces")
	walDefensesBucket     = []byte("defenses")
	walDefenseBlobsBucket = []byte("defense_blobs")
	walMetaBucket         = []byte("meta")

	walMetaInitialized    = []byte("initialized")
	walMetaRevocationHead = []byte("revocation_head")
	walMetaInfoWatermark  = []byte("info_watermark")

	errStaleSignedRecord         = errors.New("signed directory record or withdrawal is superseded by a newer epoch or seq_no")
	errConflictingSignedRecord   = errors.New("conflicting signed directory payload for the same epoch and seq_no")
	errRecordStoreClosed         = errors.New("directory record store is closed")
	errRecordStoreFull           = errors.New("directory record store capacity limit reached")
	errReusedCallerNonce         = errors.New("reused directory answer caller_nonce")
	errNonceCacheFull            = errors.New("directory answer nonce replay cache is full")
	errConflictingRevocationHead = errors.New("conflicting revocation head hash for same epoch and seq")
	errDefenseCapReached         = errors.New("suppression defense capacity limit reached")
)

const (
	walExpiryHeaderBytes = 8
	walRecordHeaderBytes = 16 // expiresNano (8) + acceptTimeNano (8)
	walRevHeadBytes      = 48 // epoch (8) + seq (8) + hash (32)
	walInfoWMBytes       = 16 // signTimeNano (8) + epoch (8)
	walDefenseRefBytes   = walExpiryHeaderBytes + sha256.Size

	walDefenseKindEvent           byte = 1
	walDefenseKindRevResp         byte = 2
	walDefenseKindPartitionNotice byte = 3
	walDefenseKindInfoResp        byte = 4

	maxRecordsPerPeer              = 1024
	maxTotalRecords                = 65536
	maxTombstonesPerPeer           = 128
	maxPreemptiveTombstonesPerPeer = 16
	maxTotalTombstones             = 16384
	maxNoncesPerPeer               = 512
	maxTotalNonces                 = 65536
	maxDefensesPerPeer             = maxRecordsPerPeer
	maxTotalDefenses               = maxTotalRecords
	maxDefenseBlobs                = 4096
	maxPartitionDefenseCerts       = 1024
	maxDefenseBlobBytes            = 4 << 20 // 4 MiB
)

// SuppressionDefenseRecord holds the signed artifact justifying why an honest
// router evicted a receipted SignedProviderRecord (used to refute
// RECORD_OMISSION false positives during the challenge window).
type SuppressionDefenseRecord struct {
	Event               *api.MeshEvent
	RevocationsResponse *api.RevocationsResponse
	PartitionQuarantine *api.PartitionQuarantineNotice
	PartitionCertChain  []*api.PartitionSubEpochCert
	PartitionBaseSalt   []byte
	PartitionAnchorTime time.Time
	ControlPlaneInfo    *api.ControlPlaneInfoResponse
}

// recordStore holds the directory records, signed withdrawal tombstones,
// durable caller_nonce replay entries, and content-addressed revocation defense
// records for this router.
type recordStore struct {
	mu                    sync.Mutex
	ttl                   time.Duration
	maxRecordsPerProvider int
	closed                bool
	db                    *bbolt.DB
	pendingBatches        sync.WaitGroup
	keys                  map[string]map[peer.ID]*directoryRecord
	recordsByPeer         map[peer.ID]int
	totalRecords          int
	docWatermarks         map[peer.ID]docWatermark
	tombstones            map[string]map[peer.ID]*directoryTombstone
	tombstonesByPeer      map[peer.ID]int
	totalTombstones       int
	nonces                map[[sha256.Size]byte]nonceEntry
	noncesByPeer          map[peer.ID]int
	defenses              map[string]map[peer.ID]*directoryDefense
	defensesByPeer        map[peer.ID]int
	totalDefenses         int
	defenseBlobs          map[[sha256.Size]byte]*defenseBlobEntry
}

type directoryRecord struct {
	addrs         []multiaddr.Multiaddr
	ingress       *api.ServiceIngress
	signed        *api.SignedProviderRecord
	documents     *api.SignedIngressDocuments
	docSignTime   time.Time
	docExpireTime time.Time
	acceptTime    time.Time
	expires       time.Time
}

type directoryTombstone struct {
	withdrawal *api.SignedWithdrawal
	epoch      uint64
	seqNo      uint64
	expires    time.Time
}

type nonceEntry struct {
	expires time.Time
	peer    peer.ID
}

type directoryDefense struct {
	digest  [sha256.Size]byte
	expires time.Time
}

type defenseBlobEntry struct {
	record    *SuppressionDefenseRecord // immutable shared instance; cloned only on defense() return
	maxExpiry time.Time
	refs      int
}

type preparedDefense struct {
	digest  [sha256.Size]byte
	payload []byte
	record  *SuppressionDefenseRecord
}

type defenseBlobWrite struct {
	prep      *preparedDefense
	maxExpiry time.Time
}

type providerEntry struct {
	info          peer.AddrInfo
	ingress       *api.ServiceIngress
	signed        *api.SignedProviderRecord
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

func cloneSignedProviderRecord(rec *api.SignedProviderRecord) *api.SignedProviderRecord {
	if rec == nil {
		return nil
	}
	return proto.Clone(rec).(*api.SignedProviderRecord)
}

func cloneSignedWithdrawal(w *api.SignedWithdrawal) *api.SignedWithdrawal {
	if w == nil {
		return nil
	}
	return proto.Clone(w).(*api.SignedWithdrawal)
}

func cloneDefenseRecord(d *SuppressionDefenseRecord) *SuppressionDefenseRecord {
	if d == nil {
		return nil
	}
	out := &SuppressionDefenseRecord{}
	switch {
	case d.Event != nil:
		out.Event = proto.Clone(d.Event).(*api.MeshEvent)
	case d.RevocationsResponse != nil:
		out.RevocationsResponse = proto.Clone(d.RevocationsResponse).(*api.RevocationsResponse)
	case d.PartitionQuarantine != nil:
		out.PartitionQuarantine = proto.Clone(d.PartitionQuarantine).(*api.PartitionQuarantineNotice)
		if len(d.PartitionCertChain) > 0 {
			out.PartitionCertChain = make([]*api.PartitionSubEpochCert, 0, len(d.PartitionCertChain))
			for _, c := range d.PartitionCertChain {
				if c != nil {
					out.PartitionCertChain = append(out.PartitionCertChain, proto.Clone(c).(*api.PartitionSubEpochCert))
				}
			}
		}
		out.PartitionBaseSalt = slices.Clone(d.PartitionBaseSalt)
		out.PartitionAnchorTime = d.PartitionAnchorTime
	case d.ControlPlaneInfo != nil:
		out.ControlPlaneInfo = proto.Clone(d.ControlPlaneInfo).(*api.ControlPlaneInfoResponse)
	default:
		return nil
	}
	return out
}

func encodeDefenseBlobPayload(d *SuppressionDefenseRecord) ([]byte, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if d == nil {
		return nil, zero, errors.New("nil defense record")
	}
	mo := proto.MarshalOptions{Deterministic: true}
	var payload []byte
	switch {
	case d.Event != nil:
		raw, err := mo.Marshal(d.Event)
		if err != nil {
			return nil, zero, err
		}
		payload = make([]byte, 1+len(raw))
		payload[0] = walDefenseKindEvent
		copy(payload[1:], raw)
	case d.RevocationsResponse != nil:
		raw, err := mo.Marshal(d.RevocationsResponse)
		if err != nil {
			return nil, zero, err
		}
		payload = make([]byte, 1+len(raw))
		payload[0] = walDefenseKindRevResp
		copy(payload[1:], raw)
	case d.PartitionQuarantine != nil:
		if len(d.PartitionBaseSalt) != 0 && len(d.PartitionBaseSalt) != api.KademliaEpochSaltBytes {
			return nil, zero, fmt.Errorf("invalid partition defense base salt length %d", len(d.PartitionBaseSalt))
		}
		if len(d.PartitionCertChain) > maxPartitionDefenseCerts {
			return nil, zero, fmt.Errorf("partition defense cert chain length %d exceeds cap %d", len(d.PartitionCertChain), maxPartitionDefenseCerts)
		}
		noticeRaw, err := mo.Marshal(d.PartitionQuarantine)
		if err != nil {
			return nil, zero, err
		}
		certRaws := make([][]byte, 0, len(d.PartitionCertChain))
		totalLen := 1 + 4 + len(d.PartitionBaseSalt) + 8 + 4 + len(noticeRaw) + 4
		for _, c := range d.PartitionCertChain {
			if c == nil {
				return nil, zero, errors.New("nil cert in partition defense chain")
			}
			cr, err := mo.Marshal(c)
			if err != nil {
				return nil, zero, err
			}
			certRaws = append(certRaws, cr)
			totalLen += 4 + len(cr)
		}
		payload = make([]byte, totalLen)
		off := 0
		payload[off] = walDefenseKindPartitionNotice
		off++
		binary.BigEndian.PutUint32(payload[off:off+4], uint32(len(d.PartitionBaseSalt)))
		off += 4
		copy(payload[off:off+len(d.PartitionBaseSalt)], d.PartitionBaseSalt)
		off += len(d.PartitionBaseSalt)
		var anchorNS int64
		if !d.PartitionAnchorTime.IsZero() {
			anchorNS = d.PartitionAnchorTime.UnixNano()
		}
		binary.BigEndian.PutUint64(payload[off:off+8], uint64(anchorNS))
		off += 8
		binary.BigEndian.PutUint32(payload[off:off+4], uint32(len(noticeRaw)))
		off += 4
		copy(payload[off:off+len(noticeRaw)], noticeRaw)
		off += len(noticeRaw)
		binary.BigEndian.PutUint32(payload[off:off+4], uint32(len(certRaws)))
		off += 4
		for _, cr := range certRaws {
			binary.BigEndian.PutUint32(payload[off:off+4], uint32(len(cr)))
			off += 4
			copy(payload[off:off+len(cr)], cr)
			off += len(cr)
		}
	case d.ControlPlaneInfo != nil:
		raw, err := mo.Marshal(d.ControlPlaneInfo)
		if err != nil {
			return nil, zero, err
		}
		payload = make([]byte, 1+len(raw))
		payload[0] = walDefenseKindInfoResp
		copy(payload[1:], raw)
	default:
		return nil, zero, errors.New("empty defense record")
	}
	if len(payload) > maxDefenseBlobBytes {
		return nil, zero, fmt.Errorf("defense blob payload size %d exceeds cap %d", len(payload), maxDefenseBlobBytes)
	}
	return payload, sha256.Sum256(payload), nil
}

func decodeDefenseBlobPayload(payload []byte) (*SuppressionDefenseRecord, error) {
	if len(payload) < 1 || len(payload) > maxDefenseBlobBytes {
		return nil, errors.New("invalid defense blob payload length")
	}
	kind := payload[0]
	body := payload[1:]
	rec := &SuppressionDefenseRecord{}
	switch kind {
	case walDefenseKindEvent:
		ev := &api.MeshEvent{}
		if err := proto.Unmarshal(body, ev); err != nil {
			return nil, err
		}
		rec.Event = ev
	case walDefenseKindRevResp:
		rr := &api.RevocationsResponse{}
		if err := proto.Unmarshal(body, rr); err != nil {
			return nil, err
		}
		rec.RevocationsResponse = rr
	case walDefenseKindPartitionNotice:
		off := 0
		readU32 := func() (uint32, error) {
			if len(body)-off < 4 {
				return 0, errors.New("truncated partition defense length")
			}
			v := binary.BigEndian.Uint32(body[off : off+4])
			off += 4
			return v, nil
		}
		readBytes := func(n uint32) ([]byte, error) {
			if uint64(n) > uint64(len(body)-off) {
				return nil, errors.New("truncated partition defense field")
			}
			b := body[off : off+int(n)]
			off += int(n)
			return b, nil
		}
		saltLen, err := readU32()
		if err != nil {
			return nil, err
		}
		if saltLen != 0 && saltLen != api.KademliaEpochSaltBytes {
			return nil, fmt.Errorf("invalid partition defense base salt length %d", saltLen)
		}
		salt, err := readBytes(saltLen)
		if err != nil {
			return nil, err
		}
		if len(salt) > 0 {
			rec.PartitionBaseSalt = slices.Clone(salt)
		}
		if len(body)-off < 8 {
			return nil, errors.New("truncated partition defense anchor time")
		}
		anchorNS := int64(binary.BigEndian.Uint64(body[off : off+8]))
		off += 8
		if anchorNS != 0 {
			rec.PartitionAnchorTime = time.Unix(0, anchorNS)
		}
		noticeLen, err := readU32()
		if err != nil {
			return nil, err
		}
		noticeRaw, err := readBytes(noticeLen)
		if err != nil {
			return nil, err
		}
		qn := &api.PartitionQuarantineNotice{}
		if err := proto.Unmarshal(noticeRaw, qn); err != nil {
			return nil, err
		}
		rec.PartitionQuarantine = qn
		certCount, err := readU32()
		if err != nil {
			return nil, err
		}
		if certCount > maxPartitionDefenseCerts {
			return nil, fmt.Errorf("partition defense cert count %d exceeds cap %d", certCount, maxPartitionDefenseCerts)
		}
		if certCount > 0 {
			rec.PartitionCertChain = make([]*api.PartitionSubEpochCert, 0, certCount)
			for range certCount {
				cLen, err := readU32()
				if err != nil {
					return nil, err
				}
				cRaw, err := readBytes(cLen)
				if err != nil {
					return nil, err
				}
				c := &api.PartitionSubEpochCert{}
				if err := proto.Unmarshal(cRaw, c); err != nil {
					return nil, err
				}
				rec.PartitionCertChain = append(rec.PartitionCertChain, c)
			}
		}
		if off != len(body) {
			return nil, errors.New("trailing bytes in partition defense blob")
		}
	case walDefenseKindInfoResp:
		info := &api.ControlPlaneInfoResponse{}
		if err := proto.Unmarshal(body, info); err != nil {
			return nil, err
		}
		rec.ControlPlaneInfo = info
	default:
		return nil, fmt.Errorf("unknown WAL defense kind %d", kind)
	}
	return rec, nil
}

func prepareDefenseBlob(d *SuppressionDefenseRecord) (*preparedDefense, error) {
	if d == nil {
		return nil, nil
	}
	if len(d.PartitionCertChain) > maxPartitionDefenseCerts {
		return nil, fmt.Errorf("partition defense cert chain length %d exceeds cap %d", len(d.PartitionCertChain), maxPartitionDefenseCerts)
	}
	cloned := cloneDefenseRecord(d)
	if cloned == nil {
		return nil, nil
	}
	payload, digest, err := encodeDefenseBlobPayload(cloned)
	if err != nil {
		return nil, err
	}
	return &preparedDefense{digest: digest, payload: payload, record: cloned}, nil
}

func encodeWALDefenseBlobValue(maxExpiry time.Time, payload []byte) []byte {
	out := make([]byte, walExpiryHeaderBytes+len(payload))
	binary.BigEndian.PutUint64(out[:walExpiryHeaderBytes], uint64(maxExpiry.UnixNano()))
	copy(out[walExpiryHeaderBytes:], payload)
	return out
}

func encodeWALDefenseRef(expires time.Time, digest [sha256.Size]byte) []byte {
	var out [walDefenseRefBytes]byte
	binary.BigEndian.PutUint64(out[:walExpiryHeaderBytes], uint64(expires.UnixNano()))
	copy(out[walExpiryHeaderBytes:], digest[:])
	return out[:]
}

func decodeWALDefenseRef(raw []byte) (time.Time, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(raw) != walDefenseRefBytes {
		return time.Time{}, zero, errors.New("invalid WAL defense reference length")
	}
	exp := time.Unix(0, int64(binary.BigEndian.Uint64(raw[:walExpiryHeaderBytes])))
	var d [sha256.Size]byte
	copy(d[:], raw[walExpiryHeaderBytes:])
	return exp, d, nil
}

func newRecordStore(ttl time.Duration) *recordStore {
	return &recordStore{
		ttl:                   ttl,
		maxRecordsPerProvider: maxRecordsPerProvider,
		keys:                  map[string]map[peer.ID]*directoryRecord{},
		recordsByPeer:         map[peer.ID]int{},
		docWatermarks:         map[peer.ID]docWatermark{},
		tombstones:            map[string]map[peer.ID]*directoryTombstone{},
		tombstonesByPeer:      map[peer.ID]int{},
		nonces:                map[[sha256.Size]byte]nonceEntry{},
		noncesByPeer:          map[peer.ID]int{},
		defenses:              map[string]map[peer.ID]*directoryDefense{},
		defensesByPeer:        map[peer.ID]int{},
		defenseBlobs:          map[[sha256.Size]byte]*defenseBlobEntry{},
	}
}

// putRecord stores or replaces an unsigned record under key. When docs is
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
		if s.recordsByPeer[p] >= limit {
			directoryRecordsRejectedTotal.WithLabelValues("provider_quota").Inc()
			return errProviderRecordLimit
		}
		if s.totalRecords >= maxDirectoryRecords {
			directoryRecordsRejectedTotal.WithLabelValues("store_full").Inc()
			return errRecordStoreFull
		}
	}
	s.setRecordLocked(key, p, &directoryRecord{
		addrs:         slices.Clone(addrs),
		ingress:       cloneServiceIngress(ingress),
		documents:     api.CloneSignedIngressDocuments(docs),
		docSignTime:   docSignTime,
		docExpireTime: docExpireTime,
		expires:       now.Add(s.ttl),
	})
	if docs != nil {
		if s.docWatermarks == nil {
			s.docWatermarks = map[peer.ID]docWatermark{}
		}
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

type signedRecordWithDocs struct {
	pid    peer.ID
	signed *api.SignedProviderRecord
}

// signedRecordsWithDocuments returns snapshots of all local peer records that
// currently carry both signed provider records and ingress documents so
// policy-revocation sweeps can re-check RequireIngressDocumentsWithKey even on
// routers that do not hold the peer's live admission credential.
func (s *recordStore) signedRecordsWithDocuments() []signedRecordWithDocs {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []signedRecordWithDocs
	for _, peers := range s.keys {
		for p, rec := range peers {
			if rec == nil || rec.documents == nil || rec.signed == nil {
				continue
			}
			out = append(out, signedRecordWithDocs{
				pid:    p,
				signed: cloneSignedProviderRecord(rec.signed),
			})
		}
	}
	return out
}

func walEntryKey(key []byte, p peer.ID) []byte {
	ps := p.String()
	out := make([]byte, 4+len(key)+len(ps))
	binary.BigEndian.PutUint32(out[:4], uint32(len(key)))
	copy(out[4:], key)
	copy(out[4+len(key):], ps)
	return out
}

func encodeWALRecordValue(expires, acceptTime time.Time, msg proto.Message) ([]byte, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, walRecordHeaderBytes+len(raw))
	binary.BigEndian.PutUint64(out[0:8], uint64(expires.UnixNano()))
	binary.BigEndian.PutUint64(out[8:16], uint64(acceptTime.UnixNano()))
	copy(out[walRecordHeaderBytes:], raw)
	return out, nil
}

func decodeWALRecordValue(raw []byte, dst proto.Message) (expires, acceptTime time.Time, err error) {
	if len(raw) < walRecordHeaderBytes {
		return time.Time{}, time.Time{}, errors.New("truncated WAL record entry")
	}
	expires = time.Unix(0, int64(binary.BigEndian.Uint64(raw[0:8])))
	acceptTime = time.Unix(0, int64(binary.BigEndian.Uint64(raw[8:16])))
	if err := proto.Unmarshal(raw[walRecordHeaderBytes:], dst); err != nil {
		return time.Time{}, time.Time{}, err
	}
	return expires, acceptTime, nil
}

func encodeWALValue(expires time.Time, msg proto.Message) ([]byte, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, walExpiryHeaderBytes+len(raw))
	binary.BigEndian.PutUint64(out[:walExpiryHeaderBytes], uint64(expires.UnixNano()))
	copy(out[walExpiryHeaderBytes:], raw)
	return out, nil
}

func decodeWALValue(raw []byte, dst proto.Message) (time.Time, error) {
	if len(raw) < walExpiryHeaderBytes {
		return time.Time{}, errors.New("truncated WAL entry")
	}
	exp := time.Unix(0, int64(binary.BigEndian.Uint64(raw[:walExpiryHeaderBytes])))
	if err := proto.Unmarshal(raw[walExpiryHeaderBytes:], dst); err != nil {
		return time.Time{}, err
	}
	return exp, nil
}

func computeAnswerNonceHash(epoch uint64, key, nonce []byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("agentmesh:dir-nonce-hash:v1\x00"))
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[0:8], epoch)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(key)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write(key)
	_, _ = h.Write(nonce)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// newRecordStoreWithWAL opens (or creates) a bbolt write-ahead log at walPath
// and reloads all unexpired, cryptographically valid signed records, withdrawal
// tombstones, answer nonces, and revocation defense events. hadDurableState is
// true only when the durable meta/initialized marker was already present (never
// relying on os.Stat of an empty file).
func newRecordStoreWithWAL(ttl time.Duration, walPath string, now time.Time) (*recordStore, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if err := os.MkdirAll(filepath.Dir(walPath), 0700); err != nil {
		return nil, false, fmt.Errorf("create directory WAL dir: %w", err)
	}
	db, err := bbolt.Open(walPath, 0600, &bbolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, false, fmt.Errorf("open directory WAL %q: %w", walPath, err)
	}
	s := newRecordStore(ttl)
	s.db = db
	var hadDurableState bool

	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, name := range [][]byte{walRecordsBucket, walTombstonesBucket, walNoncesBucket, walDefensesBucket, walDefenseBlobsBucket, walMetaBucket} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		mb := tx.Bucket(walMetaBucket)
		if bytes.Equal(mb.Get(walMetaInitialized), []byte{1}) {
			hadDurableState = true
		} else {
			if err := mb.Put(walMetaInitialized, []byte{1}); err != nil {
				return err
			}
		}

		nb := tx.Bucket(walNoncesBucket)
		var staleNonces [][]byte
		if err := nb.ForEach(func(k, v []byte) error {
			if len(k) != sha256.Size || len(v) < walExpiryHeaderBytes {
				staleNonces = append(staleNonces, slices.Clone(k))
				return nil
			}
			exp := time.Unix(0, int64(binary.BigEndian.Uint64(v[:walExpiryHeaderBytes])))
			if !now.Before(exp) {
				staleNonces = append(staleNonces, slices.Clone(k))
				return nil
			}
			var remote peer.ID
			if len(v) > walExpiryHeaderBytes {
				if pid, err := peer.Decode(string(v[walExpiryHeaderBytes:])); err == nil {
					remote = pid
					s.noncesByPeer[remote]++
				}
			}
			var hk [sha256.Size]byte
			copy(hk[:], k)
			s.nonces[hk] = nonceEntry{expires: exp, peer: remote}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range staleNonces {
			if err := nb.Delete(k); err != nil {
				return err
			}
		}

		tb := tx.Bucket(walTombstonesBucket)
		var staleTombKeys [][]byte
		if err := tb.ForEach(func(k, v []byte) error {
			var w api.SignedWithdrawal
			exp, decErr := decodeWALValue(v, &w)
			if decErr != nil || !now.Before(exp) || api.VerifySignedWithdrawal(&w, nil) != nil {
				staleTombKeys = append(staleTombKeys, slices.Clone(k))
				return nil
			}
			pid, decErr := peer.Decode(w.GetProviderPeerId())
			if decErr != nil {
				staleTombKeys = append(staleTombKeys, slices.Clone(k))
				return nil
			}
			s.setTombstoneLocked(&w, pid, exp)
			return nil
		}); err != nil {
			return err
		}
		for _, k := range staleTombKeys {
			if err := tb.Delete(k); err != nil {
				return err
			}
		}

		rb := tx.Bucket(walRecordsBucket)
		var staleRecKeys [][]byte
		if err := rb.ForEach(func(k, v []byte) error {
			var rec api.SignedProviderRecord
			exp, acc, decErr := decodeWALRecordValue(v, &rec)
			if decErr != nil || !now.Before(exp) || api.VerifySignedProviderRecord(&rec, nil, now) != nil {
				staleRecKeys = append(staleRecKeys, slices.Clone(k))
				return nil
			}
			pid, decErr := peer.Decode(rec.GetProviderPeerId())
			if decErr != nil {
				staleRecKeys = append(staleRecKeys, slices.Clone(k))
				return nil
			}
			addrs, addrErr := recordAddrs(pid, rec.GetAddrs())
			if addrErr != nil {
				staleRecKeys = append(staleRecKeys, slices.Clone(k))
				return nil
			}
			if s.isSupersededByTombstoneLocked(rec.GetKey(), pid, rec.GetEpoch(), rec.GetSeqNo(), now) {
				staleRecKeys = append(staleRecKeys, slices.Clone(k))
				return nil
			}
			if recExp := rec.GetExpireTime().AsTime(); recExp.Before(exp) {
				exp = recExp
			}
			if !now.Before(exp) {
				staleRecKeys = append(staleRecKeys, slices.Clone(k))
				return nil
			}
			s.setRecordLocked(rec.GetKey(), pid, &directoryRecord{
				addrs:      addrs,
				ingress:    cloneServiceIngress(rec.GetIngress()),
				signed:     &rec,
				acceptTime: acc,
				expires:    exp,
			})
			return nil
		}); err != nil {
			return err
		}
		for _, k := range staleRecKeys {
			if err := rb.Delete(k); err != nil {
				return err
			}
		}

		bbkt := tx.Bucket(walDefenseBlobsBucket)
		var staleBlobKeys [][]byte
		if err := bbkt.ForEach(func(k, v []byte) error {
			if len(k) != sha256.Size || len(v) < walExpiryHeaderBytes+1 || len(s.defenseBlobs) >= maxDefenseBlobs {
				staleBlobKeys = append(staleBlobKeys, slices.Clone(k))
				return nil
			}
			var digest [sha256.Size]byte
			copy(digest[:], k)
			maxExp := time.Unix(0, int64(binary.BigEndian.Uint64(v[:walExpiryHeaderBytes])))
			payload := v[walExpiryHeaderBytes:]
			if !now.Before(maxExp) || sha256.Sum256(payload) != digest {
				staleBlobKeys = append(staleBlobKeys, slices.Clone(k))
				return nil
			}
			rec, decErr := decodeDefenseBlobPayload(payload)
			if decErr != nil {
				staleBlobKeys = append(staleBlobKeys, slices.Clone(k))
				return nil
			}
			s.defenseBlobs[digest] = &defenseBlobEntry{record: rec, maxExpiry: maxExp}
			return nil
		}); err != nil {
			return err
		}

		dbkt := tx.Bucket(walDefensesBucket)
		var staleDefKeys [][]byte
		if err := dbkt.ForEach(func(k, v []byte) error {
			if len(k) < 4 {
				staleDefKeys = append(staleDefKeys, slices.Clone(k))
				return nil
			}
			rawLen := binary.BigEndian.Uint32(k[:4])
			if uint64(rawLen) >= uint64(len(k)-4) {
				staleDefKeys = append(staleDefKeys, slices.Clone(k))
				return nil
			}
			kLen := int(rawLen)
			dirKey := k[4 : 4+kLen]
			pid, decErr := peer.Decode(string(k[4+kLen:]))
			if decErr != nil {
				staleDefKeys = append(staleDefKeys, slices.Clone(k))
				return nil
			}
			exp, digest, decErr := decodeWALDefenseRef(v)
			if decErr != nil || !now.Before(exp) {
				staleDefKeys = append(staleDefKeys, slices.Clone(k))
				return nil
			}
			if _, ok := s.defenseBlobs[digest]; !ok || !s.setDefenseRefLocked(dirKey, pid, digest, exp) {
				staleDefKeys = append(staleDefKeys, slices.Clone(k))
				return nil
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range staleDefKeys {
			if err := dbkt.Delete(k); err != nil {
				return err
			}
		}
		for digest, ent := range s.defenseBlobs {
			if ent.refs <= 0 {
				delete(s.defenseBlobs, digest)
				staleBlobKeys = append(staleBlobKeys, slices.Clone(digest[:]))
			}
		}
		for _, k := range staleBlobKeys {
			if err := bbkt.Delete(k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, false, fmt.Errorf("replay directory WAL: %w", err)
	}
	return s, hadDurableState, nil
}

func (s *recordStore) setTTL(ttl time.Duration) {
	if s == nil || ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.ttl = ttl
	s.mu.Unlock()
}

func (s *recordStore) hasWAL() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db != nil && !s.closed
}

func (s *recordStore) close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	db := s.db
	s.db = nil
	s.mu.Unlock()
	s.pendingBatches.Wait()
	if db == nil {
		return nil
	}
	return db.Close()
}

func (s *recordStore) saveRevocationHead(epoch, seq uint64, hash [sha256.Size]byte) error {
	if s == nil || seq == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errRecordStoreClosed
	}
	if s.db == nil {
		return nil
	}
	var buf [walRevHeadBytes]byte
	binary.BigEndian.PutUint64(buf[0:8], epoch)
	binary.BigEndian.PutUint64(buf[8:16], seq)
	copy(buf[16:48], hash[:])
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(walMetaBucket)
		if prev := b.Get(walMetaRevocationHead); len(prev) == walRevHeadBytes {
			prevEpoch := binary.BigEndian.Uint64(prev[0:8])
			prevSeq := binary.BigEndian.Uint64(prev[8:16])
			if epoch < prevEpoch || (epoch == prevEpoch && seq < prevSeq) {
				return nil
			}
			if epoch == prevEpoch && seq == prevSeq {
				if !bytes.Equal(prev[16:48], hash[:]) {
					return errConflictingRevocationHead
				}
				return nil
			}
		}
		return b.Put(walMetaRevocationHead, buf[:])
	})
}

func (s *recordStore) loadRevocationHead() (epoch, seq uint64, hash [sha256.Size]byte, ok bool) {
	if s == nil {
		return 0, 0, hash, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.closed {
		return 0, 0, hash, false
	}
	_ = s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(walMetaBucket).Get(walMetaRevocationHead)
		if len(v) == walRevHeadBytes {
			epoch = binary.BigEndian.Uint64(v[0:8])
			seq = binary.BigEndian.Uint64(v[8:16])
			copy(hash[:], v[16:48])
			ok = seq > 0
		}
		return nil
	})
	return epoch, seq, hash, ok
}

func (s *recordStore) saveInfoWatermark(signTime time.Time, epoch uint64) error {
	if s == nil || signTime.IsZero() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errRecordStoreClosed
	}
	if s.db == nil {
		return nil
	}
	var buf [walInfoWMBytes]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(signTime.UnixNano()))
	binary.BigEndian.PutUint64(buf[8:16], epoch)
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(walMetaBucket)
		if prev := b.Get(walMetaInfoWatermark); len(prev) == walInfoWMBytes {
			prevNS := int64(binary.BigEndian.Uint64(prev[0:8]))
			prevEpoch := binary.BigEndian.Uint64(prev[8:16])
			if epoch < prevEpoch || signTime.UnixNano() < prevNS || (epoch == prevEpoch && signTime.UnixNano() == prevNS) {
				return nil
			}
		}
		return b.Put(walMetaInfoWatermark, buf[:])
	})
}

func (s *recordStore) loadInfoWatermark() (signTime time.Time, epoch uint64, ok bool) {
	if s == nil {
		return time.Time{}, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.closed {
		return time.Time{}, 0, false
	}
	_ = s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(walMetaBucket).Get(walMetaInfoWatermark)
		if len(v) == walInfoWMBytes {
			ns := int64(binary.BigEndian.Uint64(v[0:8]))
			epoch = binary.BigEndian.Uint64(v[8:16])
			if ns > 0 {
				signTime = time.Unix(0, ns)
				ok = true
			}
		}
		return nil
	})
	return signTime, epoch, ok
}

func (s *recordStore) setRecordLocked(key []byte, p peer.ID, rec *directoryRecord) {
	keyStr := string(key)
	providers := s.keys[keyStr]
	if providers == nil {
		providers = map[peer.ID]*directoryRecord{}
		s.keys[keyStr] = providers
	}
	if _, existed := providers[p]; !existed {
		s.recordsByPeer[p]++
		s.totalRecords++
	}
	providers[p] = rec
}

func (s *recordStore) deleteRecordLocked(keyStr string, p peer.ID) {
	providers := s.keys[keyStr]
	if _, existed := providers[p]; !existed {
		return
	}
	delete(providers, p)
	s.totalRecords--
	if s.recordsByPeer[p] <= 1 {
		delete(s.recordsByPeer, p)
	} else {
		s.recordsByPeer[p]--
	}
	if len(providers) == 0 {
		delete(s.keys, keyStr)
	}
}

func (s *recordStore) setTombstoneLocked(w *api.SignedWithdrawal, p peer.ID, expires time.Time) {
	keyStr := string(w.GetKey())
	ts := s.tombstones[keyStr]
	if ts == nil {
		ts = map[peer.ID]*directoryTombstone{}
		s.tombstones[keyStr] = ts
	}
	if _, existed := ts[p]; !existed {
		s.tombstonesByPeer[p]++
		s.totalTombstones++
	}
	ts[p] = &directoryTombstone{
		withdrawal: cloneSignedWithdrawal(w),
		epoch:      w.GetEpoch(),
		seqNo:      w.GetSeqNo(),
		expires:    expires,
	}
}

func (s *recordStore) deleteTombstoneLocked(keyStr string, p peer.ID) {
	ts := s.tombstones[keyStr]
	if _, existed := ts[p]; !existed {
		return
	}
	delete(ts, p)
	s.totalTombstones--
	if s.tombstonesByPeer[p] <= 1 {
		delete(s.tombstonesByPeer, p)
	} else {
		s.tombstonesByPeer[p]--
	}
	if len(ts) == 0 {
		delete(s.tombstones, keyStr)
	}
}

func (s *recordStore) installDefenseBlobLocked(prep *preparedDefense, maxExpiry time.Time) bool {
	if prep == nil {
		return false
	}
	if ent, ok := s.defenseBlobs[prep.digest]; ok {
		if maxExpiry.After(ent.maxExpiry) {
			ent.maxExpiry = maxExpiry
		}
		return true
	}
	if len(s.defenseBlobs) >= maxDefenseBlobs {
		return false
	}
	s.defenseBlobs[prep.digest] = &defenseBlobEntry{
		record:    prep.record,
		maxExpiry: maxExpiry,
	}
	return true
}

func (s *recordStore) releaseDefenseBlobRefLocked(digest [sha256.Size]byte) bool {
	ent := s.defenseBlobs[digest]
	if ent == nil {
		return false
	}
	ent.refs--
	if ent.refs <= 0 {
		delete(s.defenseBlobs, digest)
		return true
	}
	return false
}

func (s *recordStore) setDefenseRefLocked(key []byte, p peer.ID, digest [sha256.Size]byte, expires time.Time) bool {
	ent := s.defenseBlobs[digest]
	if ent == nil {
		return false
	}
	keyStr := string(key)
	dm := s.defenses[keyStr]
	if dm == nil {
		dm = map[peer.ID]*directoryDefense{}
		s.defenses[keyStr] = dm
	}
	if old, existed := dm[p]; existed {
		if old.digest == digest {
			old.expires = expires
			if expires.After(ent.maxExpiry) {
				ent.maxExpiry = expires
			}
			return true
		}
		ent.refs++
		s.releaseDefenseBlobRefLocked(old.digest)
		dm[p] = &directoryDefense{digest: digest, expires: expires}
		if expires.After(ent.maxExpiry) {
			ent.maxExpiry = expires
		}
		return true
	}
	if s.defensesByPeer[p] >= maxDefensesPerPeer || s.totalDefenses >= maxTotalDefenses {
		return false
	}
	s.defensesByPeer[p]++
	s.totalDefenses++
	ent.refs++
	if expires.After(ent.maxExpiry) {
		ent.maxExpiry = expires
	}
	dm[p] = &directoryDefense{digest: digest, expires: expires}
	return true
}

func (s *recordStore) deleteDefenseLocked(keyStr string, p peer.ID) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	dm := s.defenses[keyStr]
	if dm == nil {
		return zero, false
	}
	old, existed := dm[p]
	if !existed {
		return zero, false
	}
	delete(dm, p)
	s.defensesByPeer[p]--
	if s.defensesByPeer[p] <= 0 {
		delete(s.defensesByPeer, p)
	}
	s.totalDefenses--
	if len(dm) == 0 {
		delete(s.defenses, keyStr)
	}
	if s.releaseDefenseBlobRefLocked(old.digest) {
		return old.digest, true
	}
	return zero, false
}

func (s *recordStore) hasActiveTombstoneLocked(key []byte, p peer.ID, now time.Time) bool {
	tomb := s.tombstones[string(key)][p]
	return tomb != nil && now.Before(tomb.expires)
}

func (s *recordStore) isSupersededByTombstoneLocked(key []byte, p peer.ID, epoch, seqNo uint64, now time.Time) bool {
	tomb := s.tombstones[string(key)][p]
	if tomb == nil || !now.Before(tomb.expires) {
		return false
	}
	if epoch < tomb.epoch {
		return true
	}
	return epoch == tomb.epoch && seqNo <= tomb.seqNo
}

func (s *recordStore) isSupersededByTombstone(key []byte, p peer.ID, epoch, seqNo uint64, now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isSupersededByTombstoneLocked(key, p, epoch, seqNo, now)
}

func (s *recordStore) tombstone(key []byte, p peer.ID, now time.Time) *api.SignedWithdrawal {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tomb := s.tombstones[string(key)][p]
	if tomb == nil || !now.Before(tomb.expires) {
		return nil
	}
	return cloneSignedWithdrawal(tomb.withdrawal)
}

func (s *recordStore) defense(key []byte, p peer.ID, now time.Time) *SuppressionDefenseRecord {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	def := s.defenses[string(key)][p]
	if def == nil || !now.Before(def.expires) {
		return nil
	}
	ent := s.defenseBlobs[def.digest]
	if ent == nil {
		return nil
	}
	return cloneDefenseRecord(ent.record)
}

func (s *recordStore) pruneExpiredNoncesLocked(now time.Time) (expiredKeys [][]byte) {
	for h, ent := range s.nonces {
		if !now.Before(ent.expires) {
			delete(s.nonces, h)
			if ent.peer != "" {
				if s.noncesByPeer[ent.peer] <= 1 {
					delete(s.noncesByPeer, ent.peer)
				} else {
					s.noncesByPeer[ent.peer]--
				}
			}
			expiredKeys = append(expiredKeys, slices.Clone(h[:]))
		}
	}
	return expiredKeys
}

// recordAnswerNonce enforces durable, non-evicting caller_nonce uniqueness for
// (epoch, key, nonce) over ttl. Unexpired nonces are never evicted: if the per-
// peer or global cap is reached, the router refuses to sign rather than risking
// a false-positive EQUIVOCATION proof via cache eviction.
func (s *recordStore) recordAnswerNonce(remote peer.ID, epoch uint64, key, nonce []byte, ttl time.Duration, now time.Time) error {
	h := computeAnswerNonceHash(epoch, key, nonce)
	exp := now.Add(ttl)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errRecordStoreClosed
	}
	if ent, exists := s.nonces[h]; exists {
		if now.Before(ent.expires) {
			s.mu.Unlock()
			return errReusedCallerNonce
		}
		delete(s.nonces, h)
		if ent.peer != "" {
			if s.noncesByPeer[ent.peer] <= 1 {
				delete(s.noncesByPeer, ent.peer)
			} else {
				s.noncesByPeer[ent.peer]--
			}
		}
	}
	var expiredWAL [][]byte
	if len(s.nonces) >= maxTotalNonces || (remote != "" && s.noncesByPeer[remote] >= maxNoncesPerPeer) {
		expiredWAL = s.pruneExpiredNoncesLocked(now)
	}
	if len(s.nonces) >= maxTotalNonces || (remote != "" && s.noncesByPeer[remote] >= maxNoncesPerPeer) {
		s.mu.Unlock()
		return errNonceCacheFull
	}
	// Reserve the nonce in memory before releasing s.mu so concurrent identical
	// queries fail closed while distinct queries coalesce via bbolt.DB.Batch.
	s.nonces[h] = nonceEntry{expires: exp, peer: remote}
	if remote != "" {
		s.noncesByPeer[remote]++
	}
	db := s.db
	if db != nil {
		s.pendingBatches.Add(1)
	}
	s.mu.Unlock()

	if db == nil {
		return nil
	}
	defer s.pendingBatches.Done()

	remoteStr := remote.String()
	buf := make([]byte, walExpiryHeaderBytes+len(remoteStr))
	binary.BigEndian.PutUint64(buf[:walExpiryHeaderBytes], uint64(exp.UnixNano()))
	copy(buf[walExpiryHeaderBytes:], remoteStr)
	if err := db.Batch(func(tx *bbolt.Tx) error {
		nb := tx.Bucket(walNoncesBucket)
		for _, ek := range expiredWAL {
			if bytes.Equal(ek, h[:]) {
				continue
			}
			cur := nb.Get(ek)
			if cur == nil {
				continue
			}
			if len(cur) >= walExpiryHeaderBytes {
				storedExp := time.Unix(0, int64(binary.BigEndian.Uint64(cur[:walExpiryHeaderBytes])))
				if now.Before(storedExp) {
					continue
				}
			}
			if err := nb.Delete(ek); err != nil {
				return err
			}
		}
		if cur := nb.Get(h[:]); len(cur) >= walExpiryHeaderBytes {
			storedExp := time.Unix(0, int64(binary.BigEndian.Uint64(cur[:walExpiryHeaderBytes])))
			if storedExp.After(exp) {
				return nil
			}
		}
		return nb.Put(h[:], buf)
	}); err != nil {
		s.mu.Lock()
		if cur, ok := s.nonces[h]; ok && cur.expires.Equal(exp) && cur.peer == remote {
			delete(s.nonces, h)
			if remote != "" {
				if s.noncesByPeer[remote] <= 1 {
					delete(s.noncesByPeer, remote)
				} else {
					s.noncesByPeer[remote]--
				}
			}
		}
		s.mu.Unlock()
		return fmt.Errorf("persist caller nonce: %w", err)
	}
	return nil
}

func canonicalProtoEqual(a, b proto.Message) bool {
	ba, errA := proto.MarshalOptions{Deterministic: true}.Marshal(a)
	bb, errB := proto.MarshalOptions{Deterministic: true}.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ba, bb)
}

// putSigned stores or replaces a verified SignedProviderRecord after enforcing
// epoch/seq_no monotonicity, per-peer/global caps, and bbolt WAL durability.
// On an exact byte-identical replay, it returns the ORIGINAL acceptTime without
// extending expiry so replaying a record cannot mint a fresh AcceptTime that
// outlives the stored expiry (preventing RECORD_OMISSION false positives).
func (s *recordStore) putSigned(rec *api.SignedProviderRecord, p peer.ID, addrs []multiaddr.Multiaddr, maxExpiry, now time.Time) (time.Time, time.Time, error) {
	return s.putSignedWithDocuments(rec, p, addrs, maxExpiry, nil, time.Time{}, time.Time{}, now)
}

func (s *recordStore) putSignedWithDocuments(rec *api.SignedProviderRecord, p peer.ID, addrs []multiaddr.Multiaddr, maxExpiry time.Time, docs *api.SignedIngressDocuments, docSignTime, docExpireTime, now time.Time) (time.Time, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return time.Time{}, time.Time{}, errRecordStoreClosed
	}
	effectiveExpiry := now.Add(s.ttl)
	if recExp := rec.GetExpireTime().AsTime(); recExp.Before(effectiveExpiry) {
		effectiveExpiry = recExp
	}
	if !maxExpiry.IsZero() && maxExpiry.Before(effectiveExpiry) {
		effectiveExpiry = maxExpiry
	}
	if !now.Before(effectiveExpiry) {
		return time.Time{}, time.Time{}, errors.New("signed provider record has expired")
	}

	var payloadSHA [32]byte
	if docs != nil {
		payloadSHA = sha256.Sum256(docs.GetPayload())
		if wm, ok := s.docWatermarks[p]; ok && now.Before(wm.expireTime) {
			if docSignTime.Before(wm.signTime) || (docSignTime.Equal(wm.signTime) && (wm.cleared || payloadSHA != wm.payloadSHA)) {
				directoryRecordsRejectedTotal.WithLabelValues("doc_rollback").Inc()
				return time.Time{}, time.Time{}, errDocRollback
			}
		}
	}

	key := rec.GetKey()
	keyStr := string(key)
	if s.isSupersededByTombstoneLocked(key, p, rec.GetEpoch(), rec.GetSeqNo(), now) {
		return time.Time{}, time.Time{}, errStaleSignedRecord
	}
	cur := s.keys[keyStr][p]
	if cur != nil && now.Before(cur.expires) && cur.signed != nil {
		if rec.GetEpoch() < cur.signed.GetEpoch() {
			return time.Time{}, time.Time{}, errStaleSignedRecord
		}
		if rec.GetEpoch() == cur.signed.GetEpoch() {
			if rec.GetSeqNo() < cur.signed.GetSeqNo() {
				return time.Time{}, time.Time{}, errStaleSignedRecord
			}
			if rec.GetSeqNo() == cur.signed.GetSeqNo() {
				if canonicalProtoEqual(rec, cur.signed) {
					if docs != nil {
						cur.documents = api.CloneSignedIngressDocuments(docs)
						cur.docSignTime = docSignTime
						cur.docExpireTime = docExpireTime
						if s.docWatermarks == nil {
							s.docWatermarks = map[peer.ID]docWatermark{}
						}
						s.recordWatermarkLocked(p, docWatermark{
							signTime:   docSignTime,
							expireTime: docExpireTime.Add(api.MaxIngressDocumentClockSkew),
							payloadSHA: payloadSHA,
						}, now)
					}
					return cur.acceptTime, cur.expires, nil
				}
				return time.Time{}, time.Time{}, errConflictingSignedRecord
			}
		}
	}
	var expiredRecKeys [][]byte
	if cur == nil && (s.recordsByPeer[p] >= maxRecordsPerPeer || s.totalRecords >= maxTotalRecords) {
		_, expiredRecKeys = s.sweepRecordsLocked(now)
		if s.recordsByPeer[p] >= maxRecordsPerPeer || s.totalRecords >= maxTotalRecords {
			if s.db != nil && len(expiredRecKeys) > 0 {
				if err := s.db.Update(func(tx *bbolt.Tx) error {
					b := tx.Bucket(walRecordsBucket)
					for _, dk := range expiredRecKeys {
						if err := b.Delete(dk); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					logger.Warnf("[Directory] Failed to delete expired WAL records on cap sweep: %v", err)
				}
			}
			return time.Time{}, time.Time{}, errRecordStoreFull
		}
	}

	cloned := cloneSignedProviderRecord(rec)
	if s.db != nil {
		wk := walEntryKey(key, p)
		wv, err := encodeWALRecordValue(effectiveExpiry, now, cloned)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		var orphanBlobKey []byte
		if oldDef := s.defenses[keyStr][p]; oldDef != nil {
			if ent := s.defenseBlobs[oldDef.digest]; ent != nil && ent.refs <= 1 {
				orphanBlobKey = slices.Clone(oldDef.digest[:])
			}
		}
		if err := s.db.Update(func(tx *bbolt.Tx) error {
			rb := tx.Bucket(walRecordsBucket)
			for _, dk := range expiredRecKeys {
				if err := rb.Delete(dk); err != nil {
					return err
				}
			}
			if err := rb.Put(wk, wv); err != nil {
				return err
			}
			if err := tx.Bucket(walTombstonesBucket).Delete(wk); err != nil {
				return err
			}
			if err := tx.Bucket(walDefensesBucket).Delete(wk); err != nil {
				return err
			}
			if len(orphanBlobKey) > 0 {
				return tx.Bucket(walDefenseBlobsBucket).Delete(orphanBlobKey)
			}
			return nil
		}); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("persist signed directory record: %w", err)
		}
	}

	s.setRecordLocked(key, p, &directoryRecord{
		addrs:         slices.Clone(addrs),
		ingress:       cloneServiceIngress(cloned.GetIngress()),
		signed:        cloned,
		documents:     api.CloneSignedIngressDocuments(docs),
		docSignTime:   docSignTime,
		docExpireTime: docExpireTime,
		acceptTime:    now,
		expires:       effectiveExpiry,
	})
	if docs != nil {
		if s.docWatermarks == nil {
			s.docWatermarks = map[peer.ID]docWatermark{}
		}
		s.recordWatermarkLocked(p, docWatermark{
			signTime:   docSignTime,
			expireTime: docExpireTime.Add(api.MaxIngressDocumentClockSkew),
			payloadSHA: payloadSHA,
		}, now)
	}
	s.deleteTombstoneLocked(keyStr, p)
	s.deleteDefenseLocked(keyStr, p)
	return now, effectiveExpiry, nil
}

// withdrawSigned atomically deletes the provider's record (when w.SeqNo is
// strictly greater than any active signed record in the same epoch) and
// installs a persistent SignedWithdrawal tombstone blocking stale re-insertion
// for at least max(ttl+1m, supersededRecord.expire_time + maxSkew).
func (s *recordStore) withdrawSigned(w *api.SignedWithdrawal, p peer.ID, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, errRecordStoreClosed
	}

	key := w.GetKey()
	keyStr := string(key)
	existingTomb := s.tombstones[keyStr][p]
	if existingTomb != nil && now.Before(existingTomb.expires) {
		if w.GetEpoch() < existingTomb.epoch {
			return false, errStaleSignedRecord
		}
		if w.GetEpoch() == existingTomb.epoch {
			if w.GetSeqNo() < existingTomb.seqNo {
				return false, errStaleSignedRecord
			}
			if w.GetSeqNo() == existingTomb.seqNo {
				if canonicalProtoEqual(w, existingTomb.withdrawal) {
					return false, nil
				}
				return false, errConflictingSignedRecord
			}
		}
	}
	cur := s.keys[keyStr][p]
	tombExpiry := now.Add(s.ttl + time.Minute)
	if cur != nil && now.Before(cur.expires) && cur.signed != nil {
		if w.GetEpoch() < cur.signed.GetEpoch() {
			return false, errStaleSignedRecord
		}
		if w.GetEpoch() == cur.signed.GetEpoch() && w.GetSeqNo() <= cur.signed.GetSeqNo() {
			return false, errStaleSignedRecord
		}
		if recExp := cur.signed.GetExpireTime().AsTime().Add(api.DirectoryTimestampMaxSkew); recExp.After(tombExpiry) {
			tombExpiry = recExp
		}
	}
	var expiredTombKeys [][]byte
	// Preemptive tombstones (cur == nil) are tightly capped so colluding peers
	// withdrawing phantom keys cannot exhaust the budget reserved for held records.
	if cur == nil && existingTomb == nil {
		if s.tombstonesByPeer[p] >= maxPreemptiveTombstonesPerPeer || s.totalTombstones >= maxTotalTombstones/2 {
			expiredTombKeys = s.sweepTombstonesLocked(now)
			if s.tombstonesByPeer[p] >= maxPreemptiveTombstonesPerPeer || s.totalTombstones >= maxTotalTombstones/2 {
				if s.db != nil && len(expiredTombKeys) > 0 {
					_ = s.db.Update(func(tx *bbolt.Tx) error {
						b := tx.Bucket(walTombstonesBucket)
						for _, dk := range expiredTombKeys {
							if err := b.Delete(dk); err != nil {
								return err
							}
						}
						return nil
					})
				}
				return false, nil
			}
		}
	}
	if existingTomb == nil && (s.tombstonesByPeer[p] >= maxTombstonesPerPeer || s.totalTombstones >= maxTotalTombstones) {
		expiredTombKeys = append(expiredTombKeys, s.sweepTombstonesLocked(now)...)
		if s.tombstonesByPeer[p] >= maxTombstonesPerPeer || s.totalTombstones >= maxTotalTombstones {
			if s.db != nil && len(expiredTombKeys) > 0 {
				if err := s.db.Update(func(tx *bbolt.Tx) error {
					b := tx.Bucket(walTombstonesBucket)
					for _, dk := range expiredTombKeys {
						if err := b.Delete(dk); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					logger.Warnf("[Directory] Failed to delete expired WAL tombstones on cap sweep: %v", err)
				}
			}
			return false, errRecordStoreFull
		}
	}

	cloned := cloneSignedWithdrawal(w)
	if s.db != nil {
		wk := walEntryKey(key, p)
		wv, err := encodeWALValue(tombExpiry, cloned)
		if err != nil {
			return false, err
		}
		if err := s.db.Update(func(tx *bbolt.Tx) error {
			tb := tx.Bucket(walTombstonesBucket)
			for _, dk := range expiredTombKeys {
				if err := tb.Delete(dk); err != nil {
					return err
				}
			}
			if err := tb.Put(wk, wv); err != nil {
				return err
			}
			return tx.Bucket(walRecordsBucket).Delete(wk)
		}); err != nil {
			return false, fmt.Errorf("persist signed directory withdrawal: %w", err)
		}
	}

	removed := cur != nil
	if removed {
		s.deleteRecordLocked(keyStr, p)
	}
	s.setTombstoneLocked(cloned, p, tombExpiry)
	return removed, nil
}

// put stores or replaces the provider's legacy unsigned record under key.
func (s *recordStore) put(key []byte, p peer.ID, addrs []multiaddr.Multiaddr, now time.Time) {
	s.putWithIngress(key, p, addrs, nil, now)
}

// putWithIngress stores or replaces the provider's legacy unsigned record and
// optional external ingress configuration under key. It never overwrites an
// unexpired SignedProviderRecord or bypasses an active signed tombstone.
func (s *recordStore) putWithIngress(key []byte, p peer.ID, addrs []multiaddr.Multiaddr, ingress *api.ServiceIngress, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.hasActiveTombstoneLocked(key, p, now) {
		return
	}
	cur := s.keys[string(key)][p]
	if cur != nil && cur.signed != nil && now.Before(cur.expires) {
		return
	}
	if cur == nil && (s.recordsByPeer[p] >= maxRecordsPerPeer || s.totalRecords >= maxTotalRecords) {
		return
	}
	s.setRecordLocked(key, p, &directoryRecord{
		addrs:   slices.Clone(addrs),
		ingress: cloneServiceIngress(ingress),
		expires: now.Add(s.ttl),
	})
}

// remove drops the provider's legacy unsigned record under key and reports
// whether there was one. Unexpired signed records cannot be dropped via an
// unsigned withdrawal.
func (s *recordStore) remove(key []byte, p peer.ID, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.keys[string(key)][p]
	if !ok {
		return false
	}
	if cur.signed != nil && now.Before(cur.expires) {
		return false
	}
	if s.db != nil && !s.closed {
		wk := walEntryKey(key, p)
		if err := s.db.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket(walRecordsBucket).Delete(wk)
		}); err != nil {
			logger.Warnf("[Directory] Failed to delete record for %s from WAL: %v", p, err)
			return false
		}
	}
	s.deleteRecordLocked(string(key), p)
	return true
}

// removePeer drops all records held for p across every key.
// Anti-rollback watermarks are intentionally preserved so old bundles cannot be
// replayed if the peer is later unbanned or placed by a lagging router.
func (s *recordStore) removePeer(p peer.ID) {
	_ = s.removePeerWithDefense(p, nil, time.Now())
}

// removePeerUnsigned drops only legacy unsigned (rec.signed == nil) records
// held for p across every key, leaving verified SignedProviderRecords intact
// (they are pruned independently via pruneSignedRecords against their own
// provider_biscuit).
func (s *recordStore) removePeerUnsigned(p peer.ID) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, providers := range s.keys {
		if rec, ok := providers[p]; ok && rec.signed == nil {
			s.deleteRecordLocked(k, p)
		}
	}
}

func (s *recordStore) persistAndApplyDefenseBatchLocked(
	walRecDeletes [][]byte,
	refs []struct {
		keyStr string
		dirKey []byte
		p      peer.ID
		prep   *preparedDefense
		exp    time.Time
	},
	expiredDefWAL [][]byte,
	orphanBlobs [][]byte,
	blobWrites map[[sha256.Size]byte]*defenseBlobWrite,
	replacedOrphans [][]byte,
) error {
	var walErr error
	if s.db != nil && !s.closed {
		walErr = s.db.Update(func(tx *bbolt.Tx) error {
			rb := tx.Bucket(walRecordsBucket)
			dbkt := tx.Bucket(walDefensesBucket)
			bbkt := tx.Bucket(walDefenseBlobsBucket)
			for _, dk := range expiredDefWAL {
				if err := dbkt.Delete(dk); err != nil {
					return err
				}
			}
			for _, bk := range orphanBlobs {
				if err := bbkt.Delete(bk); err != nil {
					return err
				}
			}
			for _, bk := range replacedOrphans {
				if err := bbkt.Delete(bk); err != nil {
					return err
				}
			}
			for digest, bw := range blobWrites {
				if err := bbkt.Put(digest[:], encodeWALDefenseBlobValue(bw.maxExpiry, bw.prep.payload)); err != nil {
					return err
				}
			}
			for _, wk := range walRecDeletes {
				if err := rb.Delete(wk); err != nil {
					return err
				}
			}
			for _, ref := range refs {
				wk := walEntryKey(ref.dirKey, ref.p)
				if err := dbkt.Put(wk, encodeWALDefenseRef(ref.exp, ref.prep.digest)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if walErr == nil {
		for _, bw := range blobWrites {
			s.installDefenseBlobLocked(bw.prep, bw.maxExpiry)
		}
		for _, ref := range refs {
			s.setDefenseRefLocked(ref.dirKey, ref.p, ref.prep.digest, ref.exp)
		}
	}
	return walErr
}

// removePeerWithDefense drops all records held for p across every key and
// optionally records a content-addressed signed artifact justifying eviction of
// each signed record (stored once in WAL and shared in memory across all
// evicted keys). Even if the WAL write fails, in-memory records are dropped so
// revoked/banned peers are never served, and the WAL error is returned so the
// caller can enter CATCHING_UP.
func (s *recordStore) removePeerWithDefense(p peer.ID, defense *SuppressionDefenseRecord, now time.Time) error {
	if s == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	prep, prepErr := prepareDefenseBlob(defense)
	if prepErr != nil {
		logger.Warnf("[Directory] Failed to encode suppression defense for %s: %v", p, prepErr)
		prep = nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type dropItem struct {
		keyStr string
		dirKey []byte
		signed bool
		exp    time.Time
	}
	var drops []dropItem
	hasLiveSigned := false
	for k, providers := range s.keys {
		if rec, ok := providers[p]; ok {
			if rec.signed != nil && now.Before(rec.expires) {
				hasLiveSigned = true
			}
			drops = append(drops, dropItem{keyStr: k, dirKey: []byte(k), signed: rec.signed != nil, exp: rec.expires})
		}
	}
	if len(drops) == 0 {
		return nil
	}
	var defErr error
	if defense != nil && prepErr != nil && hasLiveSigned {
		defErr = fmt.Errorf("encode suppression defense: %w", prepErr)
	}
	var expiredDefWAL, orphanBlobs, replacedOrphans [][]byte
	blobWrites := make(map[[sha256.Size]byte]*defenseBlobWrite)
	var refs []struct {
		keyStr string
		dirKey []byte
		p      peer.ID
		prep   *preparedDefense
		exp    time.Time
	}
	if prep != nil {
		expiredDefWAL, orphanBlobs = s.sweepDefensesLocked(now)
		peerCount := s.defensesByPeer[p]
		totalCount := s.totalDefenses
		newDistinct := 0
		refDelta := make(map[[sha256.Size]byte]int)
		capDropped := false
		for _, d := range drops {
			if !d.signed || !now.Before(d.exp) {
				continue
			}
			oldDef, existed := s.defenses[d.keyStr][p]
			if !existed && (peerCount >= maxDefensesPerPeer || totalCount >= maxTotalDefenses) {
				capDropped = true
				continue
			}
			_, blobExists := s.defenseBlobs[prep.digest]
			_, blobPending := blobWrites[prep.digest]
			if !blobExists && !blobPending && len(s.defenseBlobs)+newDistinct >= maxDefenseBlobs {
				capDropped = true
				continue
			}
			defExp := d.exp.Add(time.Minute)
			if !existed {
				peerCount++
				totalCount++
			}
			if !blobExists && !blobPending {
				newDistinct++
				blobWrites[prep.digest] = &defenseBlobWrite{prep: prep, maxExpiry: defExp}
			} else if bw, ok := blobWrites[prep.digest]; ok {
				if defExp.After(bw.maxExpiry) {
					bw.maxExpiry = defExp
				}
			} else if ent := s.defenseBlobs[prep.digest]; ent != nil && defExp.After(ent.maxExpiry) {
				blobWrites[prep.digest] = &defenseBlobWrite{prep: prep, maxExpiry: defExp}
			}
			if oldDef != nil {
				refDelta[oldDef.digest]--
			}
			refDelta[prep.digest]++
			refs = append(refs, struct {
				keyStr string
				dirKey []byte
				p      peer.ID
				prep   *preparedDefense
				exp    time.Time
			}{keyStr: d.keyStr, dirKey: d.dirKey, p: p, prep: prep, exp: defExp})
		}
		for digest, delta := range refDelta {
			if ent := s.defenseBlobs[digest]; ent != nil && ent.refs+delta <= 0 {
				replacedOrphans = append(replacedOrphans, slices.Clone(digest[:]))
			}
		}
		if capDropped {
			defErr = errors.Join(defErr, errDefenseCapReached)
		}
	}
	walRecDeletes := make([][]byte, 0, len(drops))
	for _, d := range drops {
		walRecDeletes = append(walRecDeletes, walEntryKey(d.dirKey, p))
	}
	walErr := s.persistAndApplyDefenseBatchLocked(walRecDeletes, refs, expiredDefWAL, orphanBlobs, blobWrites, replacedOrphans)
	for _, d := range drops {
		s.deleteRecordLocked(d.keyStr, p)
	}
	if walErr != nil {
		logger.Warnf("[Directory] Failed to delete records for %s from WAL: %v", p, walErr)
	}
	return errors.Join(walErr, defErr)
}

// pruneSignedRecords removes every unexpired signed record for which shouldDrop
// returns true, without holding s.mu during shouldDrop evaluation. Identical
// defense pointers are encoded once and stored content-addressed. Even on WAL
// write failure, matched records are evicted from memory and the error is
// returned so the caller can enter CATCHING_UP.
func (s *recordStore) pruneSignedRecords(shouldDrop func(rec *api.SignedProviderRecord) (bool, *SuppressionDefenseRecord), now time.Time) (int, error) {
	if s == nil {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	type snap struct {
		keyStr string
		p      peer.ID
		rec    *api.SignedProviderRecord
		exp    time.Time
	}
	s.mu.Lock()
	var snaps []snap
	for k, providers := range s.keys {
		for p, r := range providers {
			if r.signed != nil && now.Before(r.expires) {
				snaps = append(snaps, snap{keyStr: k, p: p, rec: cloneSignedProviderRecord(r.signed), exp: r.expires})
			}
		}
	}
	s.mu.Unlock()

	type verdict struct {
		snap
		prep    *preparedDefense
		prepErr error
	}
	type prepResult struct {
		prep *preparedDefense
		err  error
	}
	prepByPtr := make(map[*SuppressionDefenseRecord]prepResult)
	var toDrop []verdict
	for _, sn := range snaps {
		drop, def := shouldDrop(sn.rec)
		if !drop {
			continue
		}
		var res prepResult
		if def != nil {
			cached, seen := prepByPtr[def]
			if !seen {
				p, err := prepareDefenseBlob(def)
				if err != nil {
					logger.Warnf("[Directory] Failed to encode suppression defense during prune: %v", err)
					p = nil
				}
				cached = prepResult{prep: p, err: err}
				prepByPtr[def] = cached
			}
			res = cached
		}
		toDrop = append(toDrop, verdict{snap: sn, prep: res.prep, prepErr: res.err})
	}
	if len(toDrop) == 0 {
		return 0, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var confirmed []verdict
	for _, v := range toDrop {
		cur := s.keys[v.keyStr][v.p]
		if cur != nil && cur.signed != nil && canonicalProtoEqual(cur.signed, v.rec) {
			confirmed = append(confirmed, v)
		}
	}
	if len(confirmed) == 0 {
		return 0, nil
	}
	expiredDefWAL, orphanBlobs := s.sweepDefensesLocked(now)
	peerCounts := make(map[peer.ID]int)
	totalCount := s.totalDefenses
	newDistinct := 0
	blobWrites := make(map[[sha256.Size]byte]*defenseBlobWrite)
	refDelta := make(map[[sha256.Size]byte]int)
	var refs []struct {
		keyStr string
		dirKey []byte
		p      peer.ID
		prep   *preparedDefense
		exp    time.Time
	}
	var defErr error
	capDropped := false
	for _, v := range confirmed {
		if !now.Before(v.exp) {
			continue
		}
		if v.prep == nil {
			if v.prepErr != nil && defErr == nil {
				defErr = fmt.Errorf("encode suppression defense: %w", v.prepErr)
			}
			continue
		}
		oldDef, existed := s.defenses[v.keyStr][v.p]
		pc, ok := peerCounts[v.p]
		if !ok {
			pc = s.defensesByPeer[v.p]
		}
		if !existed && (pc >= maxDefensesPerPeer || totalCount >= maxTotalDefenses) {
			capDropped = true
			continue
		}
		_, blobExists := s.defenseBlobs[v.prep.digest]
		_, blobPending := blobWrites[v.prep.digest]
		if !blobExists && !blobPending && len(s.defenseBlobs)+newDistinct >= maxDefenseBlobs {
			capDropped = true
			continue
		}
		defExp := v.exp.Add(time.Minute)
		if !existed {
			peerCounts[v.p] = pc + 1
			totalCount++
		}
		if !blobExists && !blobPending {
			newDistinct++
			blobWrites[v.prep.digest] = &defenseBlobWrite{prep: v.prep, maxExpiry: defExp}
		} else if bw, ok := blobWrites[v.prep.digest]; ok {
			if defExp.After(bw.maxExpiry) {
				bw.maxExpiry = defExp
			}
		} else if ent := s.defenseBlobs[v.prep.digest]; ent != nil && defExp.After(ent.maxExpiry) {
			blobWrites[v.prep.digest] = &defenseBlobWrite{prep: v.prep, maxExpiry: defExp}
		}
		if oldDef != nil {
			refDelta[oldDef.digest]--
		}
		refDelta[v.prep.digest]++
		refs = append(refs, struct {
			keyStr string
			dirKey []byte
			p      peer.ID
			prep   *preparedDefense
			exp    time.Time
		}{keyStr: v.keyStr, dirKey: []byte(v.keyStr), p: v.p, prep: v.prep, exp: defExp})
	}
	var replacedOrphans [][]byte
	for digest, delta := range refDelta {
		if ent := s.defenseBlobs[digest]; ent != nil && ent.refs+delta <= 0 {
			replacedOrphans = append(replacedOrphans, slices.Clone(digest[:]))
		}
	}
	walRecDeletes := make([][]byte, 0, len(confirmed))
	for _, v := range confirmed {
		walRecDeletes = append(walRecDeletes, walEntryKey([]byte(v.keyStr), v.p))
	}
	walErr := s.persistAndApplyDefenseBatchLocked(walRecDeletes, refs, expiredDefWAL, orphanBlobs, blobWrites, replacedOrphans)
	for _, v := range confirmed {
		s.deleteRecordLocked(v.keyStr, v.p)
	}
	if capDropped {
		defErr = errors.Join(defErr, errDefenseCapReached)
	}
	if walErr != nil {
		logger.Warnf("[Directory] Failed to prune revoked records from WAL: %v", walErr)
	}
	return len(confirmed), errors.Join(walErr, defErr)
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
			signed:        cloneSignedProviderRecord(rec.signed),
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

func (s *recordStore) sweepRecordsLocked(now time.Time) (int, [][]byte) {
	expired := 0
	var walDeletes [][]byte
	for key, providers := range s.keys {
		for p, rec := range providers {
			if !now.Before(rec.expires) {
				s.deleteRecordLocked(key, p)
				expired++
				if s.db != nil && !s.closed {
					walDeletes = append(walDeletes, walEntryKey([]byte(key), p))
				}
			}
		}
	}
	return expired, walDeletes
}

func (s *recordStore) sweepTombstonesLocked(now time.Time) [][]byte {
	var walDeletes [][]byte
	for key, ts := range s.tombstones {
		for p, tomb := range ts {
			if !now.Before(tomb.expires) {
				s.deleteTombstoneLocked(key, p)
				if s.db != nil && !s.closed {
					walDeletes = append(walDeletes, walEntryKey([]byte(key), p))
				}
			}
		}
	}
	return walDeletes
}

func (s *recordStore) sweepDefensesLocked(now time.Time) ([][]byte, [][]byte) {
	var walDefDeletes, walBlobDeletes [][]byte
	for key, dm := range s.defenses {
		for p, def := range dm {
			if !now.Before(def.expires) {
				digest := def.digest
				delete(dm, p)
				s.totalDefenses--
				if s.defensesByPeer[p] <= 1 {
					delete(s.defensesByPeer, p)
				} else {
					s.defensesByPeer[p]--
				}
				orphaned := s.releaseDefenseBlobRefLocked(digest)
				if s.db != nil && !s.closed {
					walDefDeletes = append(walDefDeletes, walEntryKey([]byte(key), p))
					if orphaned {
						walBlobDeletes = append(walBlobDeletes, slices.Clone(digest[:]))
					}
				}
			}
		}
		if len(dm) == 0 {
			delete(s.defenses, key)
		}
	}
	return walDefDeletes, walBlobDeletes
}

// sweep drops expired records, tombstones, nonces, and defense entries, and
// returns how many records expired.
func (s *recordStore) sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired, walRecDeletes := s.sweepRecordsLocked(now)
	walTombDeletes := s.sweepTombstonesLocked(now)
	walDefDeletes, walBlobDeletes := s.sweepDefensesLocked(now)
	walNonceDeletes := s.pruneExpiredNoncesLocked(now)
	if s.db != nil && !s.closed && (len(walRecDeletes)+len(walTombDeletes)+len(walDefDeletes)+len(walBlobDeletes)+len(walNonceDeletes) > 0) {
		if err := s.db.Update(func(tx *bbolt.Tx) error {
			rb := tx.Bucket(walRecordsBucket)
			for _, wk := range walRecDeletes {
				if err := rb.Delete(wk); err != nil {
					return err
				}
			}
			tb := tx.Bucket(walTombstonesBucket)
			for _, wk := range walTombDeletes {
				if err := tb.Delete(wk); err != nil {
					return err
				}
			}
			dbkt := tx.Bucket(walDefensesBucket)
			for _, wk := range walDefDeletes {
				if err := dbkt.Delete(wk); err != nil {
					return err
				}
			}
			bbkt := tx.Bucket(walDefenseBlobsBucket)
			for _, bk := range walBlobDeletes {
				if err := bbkt.Delete(bk); err != nil {
					return err
				}
			}
			nb := tx.Bucket(walNoncesBucket)
			for _, wk := range walNonceDeletes {
				cur := nb.Get(wk)
				if cur == nil {
					continue
				}
				if len(cur) >= walExpiryHeaderBytes {
					storedExp := time.Unix(0, int64(binary.BigEndian.Uint64(cur[:walExpiryHeaderBytes])))
					if now.Before(storedExp) {
						continue
					}
				}
				if err := nb.Delete(wk); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			logger.Warnf("[Directory] Failed to sweep expired entries from WAL: %v", err)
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
	return s.totalRecords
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
