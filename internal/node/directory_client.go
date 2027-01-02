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
	stdcrypto "crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
)

// Directory is the mesh's directory as a member sees it: where it
// announces what it serves and where it is reached, and where it looks
// peers and services up. The routers the member is attached to answer for
// it over api.DirectoryProtocolID; the member keeps no DHT of its own.
type Directory interface {
	// Provide announces this member as a provider of key, at the
	// addresses it announces, to a router it is attached to; the router
	// keeps the record and places it on the routers closest to the key.
	// service is what the record is about, "<type>://<name>", and "" for
	// the member's own record under its peer key.
	Provide(ctx context.Context, key []byte, service string) error
	// Withdraw removes this member's record under key from the router it is
	// attached to and from the routers the record was placed on.
	Withdraw(ctx context.Context, key []byte) error
	// FindProviders is who provides key, up to limit, with their addresses.
	FindProviders(ctx context.Context, key []byte, limit int) ([]peer.AddrInfo, error)
	// FindPeer is where p is reached; routing.ErrNotFound when nobody knows.
	FindPeer(ctx context.Context, p peer.ID) (peer.AddrInfo, error)
}

const (
	// directoryRequestTimeout bounds one request to one router: the router's
	// lookup on the routers closest to the key included, which is one round
	// between routers that all know each other.
	directoryRequestTimeout = 10 * time.Second
	directoryMaxMessage     = 512 * 1024
	directoryDefaultLimit   = 20
	directoryCallerNonceLen = 32
)

var errNoDirectoryRouter = errors.New("no attached router to ask")

var directoryRequestsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_node_directory_requests_total",
		Help: "Directory requests this node made to its routers, by operation and result; failed is a request no attached router answered",
	},
	[]string{"op", "result"},
)

var directoryRequestSeconds = promauto.NewHistogramVec(
	prometheus.HistogramOpts{
		Name:    "agentmesh_node_directory_request_seconds",
		Help:    "Time a directory request took, the router's lookup included",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	},
	[]string{"op"},
)

const (
	directoryOpProvide       = "provide"
	directoryOpWithdraw      = "withdraw"
	directoryOpFindProviders = "find_providers"
	directoryOpFindPeer      = "find_peer"

	directoryResultOK     = "ok"
	directoryResultEmpty  = "empty"
	directoryResultFailed = "failed"
)

func init() {
	for _, op := range []string{directoryOpProvide, directoryOpWithdraw, directoryOpFindProviders, directoryOpFindPeer} {
		for _, result := range []string{directoryResultOK, directoryResultEmpty, directoryResultFailed} {
			directoryRequestsTotal.WithLabelValues(op, result)
		}
	}
}

type receiptKey struct {
	key    string
	router peer.ID
}

type lastReceiptEntry struct {
	receipt       *api.DirectoryPlacementReceipt
	record        *api.SignedProviderRecord
	biscuitExpiry time.Time
}

type quorumReadAnswer struct {
	router     peer.ID
	signed     *api.SignedDirectoryAnswer
	rawRecords []*api.SignedProviderRecord
	live       []*api.SignedProviderRecord
	err        error
}

// routerDirectory asks the routers the node is attached to. When QuorumW and
// QuorumR are zero (legacy mode), a request goes to one router at a time until
// one answers. When QuorumW/QuorumR > 0 (stratified mode), writes collect at
// least QuorumW verified DirectoryPlacementReceipts and reads verify at least
// QuorumR caller-nonce-bound SignedDirectoryAnswers end-to-end.
type routerDirectory struct {
	host    host.Host // the gated host: a stream to a router follows its handshake
	routers func() []peer.ID
	addrs   func() []multiaddr.Multiaddr

	// Optional v2 quorum hooks (nil leaves legacy single-router behavior).
	settings     func() api.DirectorySettings
	epoch        func() (uint64, []byte)
	signer       func() (peer.ID, stdcrypto.Signer, []byte, time.Time, error)
	nextSeq      func(now time.Time) (uint64, error)
	committee    func(key []byte) ([]peer.ID, bool, error)
	verifyRecord func(rec *api.SignedProviderRecord, now time.Time) error
	onEvidence   func(ev *api.SuppressionEvidence, records []*api.SignedProviderRecord)

	seqNo atomic.Uint64

	mu           sync.Mutex
	announced    []multiaddr.Multiaddr // the addresses of the record last announced
	lastReceipts map[receiptKey]lastReceiptEntry
}

func (d *routerDirectory) allocateSeq(now time.Time) (uint64, error) {
	if d.nextSeq != nil {
		return d.nextSeq(now)
	}
	return d.seqNo.Add(1), nil
}

func (d *routerDirectory) currentSettings() api.DirectorySettings {
	if d.settings == nil {
		return api.DirectorySettings{}
	}
	return d.settings()
}

func (d *routerDirectory) currentEpoch() uint64 {
	if d.epoch == nil {
		return 0
	}
	ep, _ := d.epoch()
	return ep
}

func (d *routerDirectory) targetRouters(key []byte) ([]peer.ID, error) {
	if d.committee != nil {
		c, stratified, err := d.committee(key)
		if stratified {
			if err != nil {
				return nil, err
			}
			if len(c) == 0 {
				return nil, errors.New("stratified directory committee is empty")
			}
			return c, nil
		}
		if len(c) > 0 {
			return c, nil
		}
	}
	if d.routers == nil {
		return nil, nil
	}
	return d.routers(), nil
}

func (d *routerDirectory) buildSignedProvide(key []byte, service string, rawAddrs []string, ingress *api.ServiceIngress, ttl time.Duration, now time.Time) (*api.SignedProviderRecord, uint64, time.Time, error) {
	if d.signer == nil {
		return nil, 0, time.Time{}, errors.New("quorum directory write requires a provider signer")
	}
	pid, signer, rawBiscuit, biscuitExpiry, err := d.signer()
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	if len(rawBiscuit) == 0 {
		return nil, 0, time.Time{}, errors.New("quorum directory write requires a provider biscuit")
	}
	sealedBiscuit, err := identity.SealBiscuitForWire(rawBiscuit)
	if err != nil {
		return nil, 0, time.Time{}, fmt.Errorf("seal provider biscuit for directory record: %w", err)
	}
	if ttl <= 0 {
		ttl = api.DefaultDirectorySettings().RecordTTL
	}
	seq, err := d.allocateSeq(now)
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	epoch := d.currentEpoch()
	sr := &api.SignedProviderRecord{
		Key:             slices.Clone(key),
		ProviderPeerId:  pid.String(),
		Service:         service,
		Addrs:           slices.Clone(rawAddrs),
		ProviderBiscuit: sealedBiscuit,
		SeqNo:           seq,
		Epoch:           epoch,
		ExpireTime:      timestamppb.New(now.Add(ttl)),
	}
	if ingress != nil {
		sr.Ingress = proto.Clone(ingress).(*api.ServiceIngress)
	}
	if err := api.SignProviderRecord(sr, signer); err != nil {
		return nil, 0, time.Time{}, err
	}
	return sr, seq, biscuitExpiry, nil
}

func (d *routerDirectory) Provide(ctx context.Context, key []byte, service string) error {
	return d.ProvideWithIngress(ctx, key, service, nil)
}

func (d *routerDirectory) ProvideWithIngress(ctx context.Context, key []byte, service string, ingress *api.ServiceIngress) error {
	return d.provideRecord(ctx, key, service, ingress, nil)
}

func (d *routerDirectory) provideRecord(ctx context.Context, key []byte, service string, ingress *api.ServiceIngress, docs *api.SignedIngressDocuments) error {
	addrs := d.addrs()
	if len(addrs) > api.DirectoryMaxAddrs {
		addrs = addrs[:api.DirectoryMaxAddrs]
	}
	rawAddrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		rawAddrs = append(rawAddrs, a.String())
	}
	settings := d.currentSettings()
	if settings.QuorumW == 0 && settings.QuorumR == 0 {
		rec := &api.DirectoryProvide{
			Key:       key,
			Service:   service,
			Addrs:     rawAddrs,
			Ingress:   ingress,
			Documents: api.CloneSignedIngressDocuments(docs),
		}
		if _, err := d.request(ctx, directoryOpProvide, &api.DirectoryRequest{Request: &api.DirectoryRequest_Provide{Provide: rec}}); err != nil {
			return err
		}
		d.mu.Lock()
		d.announced = addrs
		d.mu.Unlock()
		return nil
	}

	start := time.Now()
	defer func() {
		directoryRequestSeconds.WithLabelValues(directoryOpProvide).Observe(time.Since(start).Seconds())
	}()
	if settings.QuorumW == 0 {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return errors.New("provide: invalid stratified directory settings (quorum_w == 0)")
	}
	now := time.Now()
	sr, seq, biscuitExpiry, err := d.buildSignedProvide(key, service, rawAddrs, ingress, settings.RecordTTL, now)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return err
	}
	wantDigest, err := api.SignedProviderRecordDigest(sr)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return err
	}
	req := &api.DirectoryRequest{Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
		Key:          key,
		Service:      service,
		Addrs:        rawAddrs,
		Ingress:      ingress,
		Documents:    api.CloneSignedIngressDocuments(docs),
		SignedRecord: sr,
	}}}
	data, err := proto.Marshal(req)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return err
	}
	rawTargets, err := d.targetRouters(key)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return fmt.Errorf("provide: select committee: %w", err)
	}
	targets := dedupPeers(rawTargets)
	if len(targets) < int(settings.QuorumW) {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return fmt.Errorf("provide: only %d router(s) available, need quorum_w=%d", len(targets), settings.QuorumW)
	}

	type result struct {
		router  peer.ID
		receipt *api.DirectoryPlacementReceipt
		err     error
	}
	ch := make(chan result, len(targets))
	var wg sync.WaitGroup
	for _, rpid := range targets {
		wg.Add(1)
		go func(rpid peer.ID) {
			defer wg.Done()
			resp, err := d.ask(ctx, rpid, data)
			if err != nil {
				ch <- result{router: rpid, err: err}
				return
			}
			rcpt := resp.GetPlacementReceipt()
			if rcpt == nil {
				ch <- result{router: rpid, err: errors.New("missing placement_receipt")}
				return
			}
			if err := api.VerifyDirectoryPlacementReceipt(rcpt, rpid, nil, time.Now()); err != nil {
				ch <- result{router: rpid, err: err}
				return
			}
			if !bytes.Equal(rcpt.GetKey(), key) ||
				rcpt.GetProviderPeerId() != sr.GetProviderPeerId() ||
				rcpt.GetRecordSeqNo() != seq ||
				rcpt.GetEpoch() != sr.GetEpoch() ||
				!bytes.Equal(rcpt.GetRecordDigest(), wantDigest[:]) {
				ch <- result{router: rpid, err: errors.New("placement_receipt fields or record_digest do not match signed record")}
				return
			}
			rcptExp := rcpt.GetEffectiveExpireTime().AsTime()
			acceptAt := rcpt.GetAcceptTime().AsTime()
			ttl := settings.RecordTTL
			if ttl <= 0 {
				ttl = api.DefaultDirectorySettings().RecordTTL
			}
			wantExp := acceptAt.Add(ttl)
			if recExp := sr.GetExpireTime().AsTime(); recExp.Before(wantExp) {
				wantExp = recExp
			}
			if rcptExp.After(wantExp.Add(time.Second)) {
				ch <- result{router: rpid, err: errors.New("placement_receipt effective_expire_time exceeds record TTL/expiry")}
				return
			}
			if !biscuitExpiry.IsZero() && biscuitExpiry.Before(wantExp) {
				wantExp = biscuitExpiry
			}
			if rcptExp.Before(wantExp.Add(-time.Second)) {
				ch <- result{router: rpid, err: errors.New("placement_receipt effective_expire_time prematurely shortened")}
				return
			}
			ch <- result{router: rpid, receipt: rcpt}
		}(rpid)
	}
	wg.Wait()
	close(ch)

	valid := make([]result, 0, len(targets))
	var lastErr error
	for res := range ch {
		if res.err != nil {
			lastErr = res.err
			logger.Warnf("[Directory] Quorum provide through router %s rejected: %v", res.router, res.err)
			continue
		}
		valid = append(valid, res)
	}
	if len(valid) < int(settings.QuorumW) {
		directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultFailed).Inc()
		return fmt.Errorf("provide: got %d/%d valid placement receipts (last err: %v)", len(valid), settings.QuorumW, lastErr)
	}

	d.mu.Lock()
	d.announced = addrs
	if d.lastReceipts == nil {
		d.lastReceipts = make(map[receiptKey]lastReceiptEntry)
	}
	pruneAt := time.Now()
	for rk, entry := range d.lastReceipts {
		if entry.record == nil || !pruneAt.Before(entry.record.GetExpireTime().AsTime()) {
			delete(d.lastReceipts, rk)
		}
	}
	srClone := proto.Clone(sr).(*api.SignedProviderRecord)
	for _, res := range valid {
		rk := receiptKey{key: string(key), router: res.router}
		if prev, ok := d.lastReceipts[rk]; ok && prev.receipt != nil {
			if sr.GetEpoch() < prev.receipt.GetEpoch() || (sr.GetEpoch() == prev.receipt.GetEpoch() && seq <= prev.receipt.GetRecordSeqNo()) {
				continue
			}
		}
		d.lastReceipts[rk] = lastReceiptEntry{
			receipt:       proto.Clone(res.receipt).(*api.DirectoryPlacementReceipt),
			record:        proto.Clone(srClone).(*api.SignedProviderRecord),
			biscuitExpiry: biscuitExpiry,
		}
	}
	d.mu.Unlock()
	directoryRequestsTotal.WithLabelValues(directoryOpProvide, directoryResultOK).Inc()
	return nil
}

// documentDirectoryProvider is an optional Directory extension supported by
// routerDirectory for attaching signed read-only ingress documents to a PeerKey
// announcement.
type documentDirectoryProvider interface {
	ProvideWithDocuments(ctx context.Context, key []byte, docs *api.SignedIngressDocuments) error
}

// documentDirectoryLookup is an optional Directory extension for fetching and
// offline-verifying another peer's signed ingress documents via FindPeer.
type documentDirectoryLookup interface {
	FindPeerDocuments(ctx context.Context, p peer.ID) (*api.IngressDocumentBundle, error)
}

func (d *routerDirectory) ProvideWithDocuments(ctx context.Context, key []byte, docs *api.SignedIngressDocuments) error {
	return d.provideRecord(ctx, key, "", nil, docs)
}

func (d *routerDirectory) FindPeerDocuments(ctx context.Context, p peer.ID) (*api.IngressDocumentBundle, error) {
	start := time.Now()
	defer func() {
		directoryRequestSeconds.WithLabelValues(directoryOpFindPeer).Observe(time.Since(start).Seconds())
	}()

	req := &api.DirectoryRequest{Request: &api.DirectoryRequest_FindPeer{
		FindPeer: &api.DirectoryFindPeer{PeerId: p.String()},
	}}
	data, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}
	var routers []peer.ID
	if settings := d.currentSettings(); settings.QuorumW > 0 || settings.QuorumR > 0 {
		if targets, tErr := d.targetRouters(api.PeerKey(p)); tErr == nil && len(targets) > 0 {
			routers = dedupPeers(targets)
		}
	}
	if len(routers) == 0 {
		routers = d.routers()
	}
	if len(routers) == 0 {
		directoryRequestsTotal.WithLabelValues(directoryOpFindPeer, directoryResultFailed).Inc()
		logger.Warnw("[Directory] Ingress document lookup not sent", "operation", directoryOpFindPeer, "peer_id", p.String(), "error", errNoDirectoryRouter)
		return nil, errNoDirectoryRouter
	}

	var (
		bestBundle *api.IngressDocumentBundle
		sawAnswer  bool
		lastErr    error
	)
	now := time.Now()
	for _, router := range routers {
		resp, askErr := d.ask(ctx, router, data)
		if askErr != nil {
			lastErr = askErr
			logger.Warnw("[Directory] Ingress document lookup through router failed", "operation", directoryOpFindPeer, "peer_id", p.String(), "router_peer_id", router.String(), "error", askErr)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		sawAnswer = true
		if resp.GetPeer() == nil || resp.GetPeer().GetDocuments() == nil {
			// Continue asking remaining attached routers: a router holding p locally
			// may not hold its documents if another router is closer to PeerKey(p).
			continue
		}
		bundle, verifyErr := api.VerifySignedIngressDocuments(p, resp.GetPeer().GetDocuments(), now)
		if verifyErr != nil {
			logger.Warnw("[Directory] Dropping unverified ingress documents", "peer_id", p.String(), "router_peer_id", router.String(), "error", verifyErr)
			lastErr = verifyErr
			continue
		}
		if bestBundle == nil || bundle.GetSignTime().AsTime().After(bestBundle.GetSignTime().AsTime()) {
			bestBundle = bundle
		}
	}
	if bestBundle != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpFindPeer, directoryResultOK).Inc()
		return bestBundle, nil
	}
	if sawAnswer {
		directoryRequestsTotal.WithLabelValues(directoryOpFindPeer, directoryResultEmpty).Inc()
		return nil, routing.ErrNotFound
	}
	directoryRequestsTotal.WithLabelValues(directoryOpFindPeer, directoryResultFailed).Inc()
	return nil, fmt.Errorf("%s (documents): no attached router answered: %w", directoryOpFindPeer, lastErr)
}

func (d *routerDirectory) Withdraw(ctx context.Context, key []byte) error {
	settings := d.currentSettings()
	if settings.QuorumW == 0 && settings.QuorumR == 0 {
		_, err := d.request(ctx, directoryOpWithdraw, &api.DirectoryRequest{Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{Key: key}}})
		return err
	}
	start := time.Now()
	defer func() {
		directoryRequestSeconds.WithLabelValues(directoryOpWithdraw).Observe(time.Since(start).Seconds())
	}()
	if settings.QuorumW == 0 {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return errors.New("withdraw: invalid stratified directory settings (quorum_w == 0)")
	}
	if d.signer == nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return errors.New("quorum directory withdraw requires a provider signer")
	}
	pid, signer, _, _, err := d.signer()
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return err
	}
	now := time.Now()
	seq, err := d.allocateSeq(now)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return err
	}
	sw := &api.SignedWithdrawal{
		Key:            slices.Clone(key),
		ProviderPeerId: pid.String(),
		SeqNo:          seq,
		Epoch:          d.currentEpoch(),
		WithdrawTime:   timestamppb.New(now),
	}
	if err := api.SignWithdrawal(sw, signer); err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return err
	}
	data, err := proto.Marshal(&api.DirectoryRequest{Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{
		Key:              key,
		SignedWithdrawal: sw,
	}}})
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return err
	}
	rawTargets, err := d.targetRouters(key)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return fmt.Errorf("withdraw: select committee: %w", err)
	}
	targets := dedupPeers(rawTargets)
	if len(targets) < int(settings.QuorumW) {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return fmt.Errorf("withdraw: only %d router(s) available, need quorum_w=%d", len(targets), settings.QuorumW)
	}
	type withdrawRes struct {
		router peer.ID
		err    error
	}
	results := make(chan withdrawRes, len(targets))
	var wg sync.WaitGroup
	for _, rpid := range targets {
		wg.Add(1)
		go func(rpid peer.ID) {
			defer wg.Done()
			_, err := d.ask(ctx, rpid, data)
			results <- withdrawRes{router: rpid, err: err}
		}(rpid)
	}
	wg.Wait()
	close(results)
	acks := 0
	clearRouters := make([]peer.ID, 0, len(targets))
	var lastErr error
	for res := range results {
		if res.err == nil {
			acks++
			clearRouters = append(clearRouters, res.router)
		} else {
			lastErr = res.err
			var srvErr *directoryServerError
			if !errors.As(res.err, &srvErr) {
				// Any transport, timeout, cancellation, EOF, or framing failure
				// may have committed server-side; drop the cached receipt to
				// prevent false-positive omission reports.
				clearRouters = append(clearRouters, res.router)
			}
		}
	}
	// Clear cached receipts for every router that acknowledged (or timed out
	// on) the withdrawal, even if total acks fell short of quorum_w.
	if len(clearRouters) > 0 {
		d.mu.Lock()
		for _, rpid := range clearRouters {
			delete(d.lastReceipts, receiptKey{key: string(key), router: rpid})
		}
		d.mu.Unlock()
	}
	if acks < int(settings.QuorumW) {
		directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultFailed).Inc()
		return fmt.Errorf("withdraw: got %d/%d router acknowledgments (last err: %v)", acks, settings.QuorumW, lastErr)
	}
	directoryRequestsTotal.WithLabelValues(directoryOpWithdraw, directoryResultOK).Inc()
	return nil
}

// Announced is the addresses of the record this member last announced:
// what the directory holds for it, as against what it would announce now.
func (d *routerDirectory) Announced() []multiaddr.Multiaddr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.announced)
}

func (d *routerDirectory) FindProviders(ctx context.Context, key []byte, limit int) ([]peer.AddrInfo, error) {
	if limit <= 0 {
		limit = directoryDefaultLimit
	}
	settings := d.currentSettings()
	if settings.QuorumW == 0 && settings.QuorumR == 0 {
		resp, err := d.request(ctx, directoryOpFindProviders, &api.DirectoryRequest{Request: &api.DirectoryRequest_FindProviders{
			FindProviders: &api.DirectoryFindProviders{Key: key, Limit: uint32(limit)},
		}})
		if err != nil {
			return nil, err
		}
		out := make([]peer.AddrInfo, 0, len(resp.GetProviders()))
		for _, rec := range resp.GetProviders() {
			info, err := addrInfoOf(rec)
			if err != nil {
				logger.Warnf("[Directory] Skipping a provider record the router sent: %v", err)
				continue
			}
			out = append(out, info)
		}
		return out, nil
	}
	records, err := d.quorumFindProviders(ctx, directoryOpFindProviders, key, limit, settings)
	if err != nil {
		return nil, err
	}
	out := make([]peer.AddrInfo, 0, len(records))
	for _, sr := range records {
		info, err := addrInfoOf(&api.PeerRecord{PeerId: sr.GetProviderPeerId(), Addrs: sr.GetAddrs()})
		if err != nil {
			logger.Warnw("[Directory] Skipping a provider record the router sent", "peer_id", sr.GetProviderPeerId(), "error", err)
			continue
		}
		out = append(out, info)
	}
	return out, nil
}

func (d *routerDirectory) FindPeer(ctx context.Context, p peer.ID) (peer.AddrInfo, error) {
	settings := d.currentSettings()
	if settings.QuorumW == 0 && settings.QuorumR == 0 {
		resp, err := d.request(ctx, directoryOpFindPeer, &api.DirectoryRequest{Request: &api.DirectoryRequest_FindPeer{
			FindPeer: &api.DirectoryFindPeer{PeerId: p.String()},
		}})
		if err != nil {
			return peer.AddrInfo{}, err
		}
		if resp.GetPeer() == nil {
			return peer.AddrInfo{ID: p}, routing.ErrNotFound
		}
		info, err := addrInfoOf(resp.GetPeer())
		if err != nil {
			return peer.AddrInfo{ID: p}, err
		}
		if info.ID != p {
			return peer.AddrInfo{ID: p}, fmt.Errorf("the router answered for %s", info.ID)
		}
		return info, nil
	}
	records, err := d.quorumFindProviders(ctx, directoryOpFindPeer, api.PeerKey(p), 1, settings)
	if err != nil {
		return peer.AddrInfo{}, err
	}
	for _, sr := range records {
		if sr.GetProviderPeerId() == p.String() {
			info, err := addrInfoOf(&api.PeerRecord{PeerId: sr.GetProviderPeerId(), Addrs: sr.GetAddrs()})
			if err != nil {
				return peer.AddrInfo{ID: p}, err
			}
			return info, nil
		}
	}
	return peer.AddrInfo{ID: p}, routing.ErrNotFound
}

func (d *routerDirectory) quorumFindProviders(ctx context.Context, op string, key []byte, limit int, settings api.DirectorySettings) ([]*api.SignedProviderRecord, error) {
	start := time.Now()
	defer func() { directoryRequestSeconds.WithLabelValues(op).Observe(time.Since(start).Seconds()) }()
	if settings.QuorumR == 0 {
		directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
		return nil, fmt.Errorf("%s: invalid stratified directory settings (quorum_r == 0)", op)
	}

	nonce := make([]byte, directoryCallerNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	epoch := d.currentEpoch()
	data, err := proto.Marshal(&api.DirectoryRequest{Request: &api.DirectoryRequest_FindProviders{
		FindProviders: &api.DirectoryFindProviders{
			Key:         key,
			Limit:       uint32(limit),
			CallerNonce: nonce,
			Epoch:       epoch,
		},
	}})
	if err != nil {
		return nil, err
	}
	rawTargets, err := d.targetRouters(key)
	if err != nil {
		directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
		return nil, fmt.Errorf("%s: select committee: %w", op, err)
	}
	targets := dedupPeers(rawTargets)
	if len(targets) < int(settings.QuorumR) {
		directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
		return nil, fmt.Errorf("%s: only %d router(s) available, need quorum_r=%d", op, len(targets), settings.QuorumR)
	}

	ch := make(chan quorumReadAnswer, len(targets))
	now := time.Now()
	var wg sync.WaitGroup
	for _, rpid := range targets {
		wg.Add(1)
		go func(rpid peer.ID) {
			defer wg.Done()
			resp, err := d.ask(ctx, rpid, data)
			if err != nil {
				ch <- quorumReadAnswer{router: rpid, err: err}
				return
			}
			ans := resp.GetSignedAnswer()
			if ans == nil {
				ch <- quorumReadAnswer{router: rpid, err: errors.New("missing signed_answer")}
				return
			}
			if err := api.VerifySignedDirectoryAnswer(ans, rpid, nil, time.Now()); err != nil {
				ch <- quorumReadAnswer{router: rpid, err: err}
				return
			}
			if !bytes.Equal(ans.GetKey(), key) || !bytes.Equal(ans.GetCallerNonce(), nonce) || ans.GetEpoch() != epoch {
				ch <- quorumReadAnswer{router: rpid, err: errors.New("signed_answer key/nonce/epoch mismatch")}
				return
			}
			rawRecs := make([]*api.SignedProviderRecord, 0, len(resp.GetProviders()))
			liveRecs := make([]*api.SignedProviderRecord, 0, len(resp.GetProviders()))
			for _, pr := range resp.GetProviders() {
				sr := pr.GetSignedRecord()
				if sr == nil {
					ch <- quorumReadAnswer{router: rpid, err: errors.New("provider record missing signed_record")}
					return
				}
				if !bytes.Equal(sr.GetKey(), key) || pr.GetPeerId() != sr.GetProviderPeerId() || !slices.Equal(pr.GetAddrs(), sr.GetAddrs()) || !proto.Equal(pr.GetIngress(), sr.GetIngress()) {
					ch <- quorumReadAnswer{router: rpid, err: errors.New("provider record envelope does not match signed_record")}
					return
				}
				// Verify signature without expiry first so an honest router that
				// is slightly behind on expiry/revocation still counts toward the
				// digest & quorum, while tampered signatures disqualify the router.
				if err := api.VerifySignedProviderRecord(sr, nil, time.Time{}); err != nil {
					ch <- quorumReadAnswer{router: rpid, err: fmt.Errorf("invalid signed_record signature: %w", err)}
					return
				}
				rawRecs = append(rawRecs, sr)
				if !now.Before(sr.GetExpireTime().AsTime()) {
					continue
				}
				if sr.GetEpoch() != epoch {
					continue
				}
				if d.verifyRecord != nil {
					if err := d.verifyRecord(sr, now); err != nil {
						continue
					}
				}
				liveRecs = append(liveRecs, sr)
			}
			digest, err := api.ComputeRecordSetDigest(rawRecs)
			if err != nil || !bytes.Equal(digest[:], ans.GetRecordSetDigest()) {
				ch <- quorumReadAnswer{router: rpid, err: errors.New("signed_answer record_set_digest mismatch")}
				return
			}
			ch <- quorumReadAnswer{router: rpid, signed: ans, rawRecords: rawRecs, live: liveRecs}
		}(rpid)
	}
	wg.Wait()
	close(ch)

	validCount := 0
	var lastErr error
	best := make(map[string]*api.SignedProviderRecord)
	validAnswers := make([]quorumReadAnswer, 0, len(targets))
	for a := range ch {
		if a.err != nil {
			lastErr = a.err
			logger.Warnf("[Directory] Quorum %s answer from router %s rejected: %v", op, a.router, a.err)
			continue
		}
		validCount++
		validAnswers = append(validAnswers, a)
		for _, sr := range a.live {
			prev, ok := best[sr.GetProviderPeerId()]
			if !ok || sr.GetEpoch() > prev.GetEpoch() || (sr.GetEpoch() == prev.GetEpoch() && sr.GetSeqNo() > prev.GetSeqNo()) {
				best[sr.GetProviderPeerId()] = sr
			}
		}
	}
	if validCount < int(settings.QuorumR) {
		directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
		return nil, fmt.Errorf("%s: got %d/%d valid signed directory answers (last err: %v)", op, validCount, settings.QuorumR, lastErr)
	}

	if d.onEvidence != nil && settings.RecordTTL > 0 {
		d.checkOmissionEvidence(key, validAnswers, settings.RecordTTL)
	}

	out := make([]*api.SignedProviderRecord, 0, len(best))
	for _, sr := range best {
		out = append(out, sr)
	}
	slices.SortFunc(out, func(a, b *api.SignedProviderRecord) int {
		if a.GetProviderPeerId() < b.GetProviderPeerId() {
			return -1
		}
		if a.GetProviderPeerId() > b.GetProviderPeerId() {
			return 1
		}
		return 0
	})
	if len(out) > limit {
		out = out[:limit]
	}
	if len(out) == 0 {
		directoryRequestsTotal.WithLabelValues(op, directoryResultEmpty).Inc()
	} else {
		directoryRequestsTotal.WithLabelValues(op, directoryResultOK).Inc()
	}
	return out, nil
}

func (d *routerDirectory) checkOmissionEvidence(key []byte, answers []quorumReadAnswer, recordTTL time.Duration) {
	d.mu.Lock()
	receipts := make(map[peer.ID]lastReceiptEntry, len(answers))
	for _, a := range answers {
		if entry, ok := d.lastReceipts[receiptKey{key: string(key), router: a.router}]; ok && entry.receipt != nil && entry.record != nil && !entry.biscuitExpiry.IsZero() {
			receipts[a.router] = lastReceiptEntry{
				receipt:       proto.Clone(entry.receipt).(*api.DirectoryPlacementReceipt),
				record:        proto.Clone(entry.record).(*api.SignedProviderRecord),
				biscuitExpiry: entry.biscuitExpiry,
			}
		}
	}
	d.mu.Unlock()
	for _, a := range answers {
		entry, ok := receipts[a.router]
		if !ok {
			continue
		}
		ev := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_RECORD_OMISSION,
			AccusedRouterPeerId: a.router.String(),
			PlacementReceipt:    entry.receipt,
			AnswerA:             proto.Clone(a.signed).(*api.SignedDirectoryAnswer),
		}
		if api.VerifySuppressionEvidence(ev, api.SuppressionVerifyOptions{
			RecordTTL:             recordTTL,
			ReceiptedRecord:       entry.record,
			ProviderBiscuitExpiry: entry.biscuitExpiry,
			AnswerARecords:        a.rawRecords,
		}) == nil {
			d.onEvidence(ev, a.rawRecords)
		}
	}
}

func dedupPeers(in []peer.ID) []peer.ID {
	seen := make(map[peer.ID]bool, len(in))
	out := make([]peer.ID, 0, len(in))
	for _, p := range in {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// request sends req to the attached routers in turn until one answers. A
// lookup one router answers with nothing is put to the next as well: a
// router cut off from the routers closest to the key answers from what it
// can reach, and the member holds another that may not be.
func (d *routerDirectory) request(ctx context.Context, op string, req *api.DirectoryRequest) (*api.DirectoryResponse, error) {
	start := time.Now()
	defer func() { directoryRequestSeconds.WithLabelValues(op).Observe(time.Since(start).Seconds()) }()
	data, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}
	routers := d.routers()
	if len(routers) == 0 {
		directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
		logger.Warnw("[Directory] Request not sent", "operation", op, "error", errNoDirectoryRouter)
		return nil, errNoDirectoryRouter
	}
	lookup := op == directoryOpFindProviders || op == directoryOpFindPeer
	var lastErr error
	var empty *api.DirectoryResponse
	for _, router := range routers {
		resp, err := d.ask(ctx, router, data)
		if err == nil {
			if lookup && len(resp.GetProviders()) == 0 && resp.GetPeer() == nil {
				empty = resp
				continue
			}
			directoryRequestsTotal.WithLabelValues(op, directoryResultOK).Inc()
			return resp, nil
		}
		lastErr = err
		logger.Warnw("[Directory] Request through router failed", "operation", op, "router_peer_id", router.String(), "error", err)
		if ctx.Err() != nil {
			break
		}
	}
	if empty != nil {
		directoryRequestsTotal.WithLabelValues(op, directoryResultEmpty).Inc()
		return empty, nil
	}
	directoryRequestsTotal.WithLabelValues(op, directoryResultFailed).Inc()
	return nil, fmt.Errorf("%s: no attached router answered: %w", op, lastErr)
}

type directoryServerError struct {
	msg string
}

func (e *directoryServerError) Error() string { return e.msg }

// ask sends one encoded request to one router and reads its answer.
func (d *routerDirectory) ask(ctx context.Context, router peer.ID, data []byte) (*api.DirectoryResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, directoryRequestTimeout)
	defer cancel()
	s, err := d.host.NewStream(ctx, router, api.DirectoryProtocolID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = s.SetDeadline(deadline)
	}
	if err := msgio.NewVarintWriter(s).WriteMsg(data); err != nil {
		_ = s.Reset()
		return nil, err
	}
	reader := msgio.NewVarintReaderSize(s, directoryMaxMessage)
	frame, err := reader.ReadMsg()
	if err != nil {
		_ = s.Reset()
		return nil, err
	}
	defer reader.ReleaseMsg(frame)
	var resp api.DirectoryResponse
	if err := proto.Unmarshal(frame, &resp); err != nil {
		return nil, err
	}
	if resp.GetError() != "" {
		return nil, &directoryServerError{msg: resp.GetError()}
	}
	return &resp, nil
}

// addrInfoOf parses a record into a peer and its transport addresses, the
// peer suffix off, as the peerstore keeps them; an address naming another
// peer is the router's mistake and is dropped.
func addrInfoOf(rec *api.PeerRecord) (peer.AddrInfo, error) {
	p, err := peer.Decode(rec.GetPeerId())
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("peer %q: %w", rec.GetPeerId(), err)
	}
	info := peer.AddrInfo{ID: p}
	for _, a := range rec.GetAddrs() {
		ma, err := multiaddr.NewMultiaddr(a)
		if err != nil {
			return peer.AddrInfo{}, fmt.Errorf("address %q of %s: %w", a, p, err)
		}
		transport, named := peer.SplitAddr(ma)
		if named != "" && named != p {
			continue
		}
		if transport != nil {
			info.Addrs = append(info.Addrs, transport)
		}
	}
	return info, nil
}

// rememberAddrs keeps what a lookup learned for a dial that follows. An
// answer from the directory lifts the unresolved mark a failed lookup left.
func rememberAddrs(ps peerstore.Peerstore, infos ...peer.AddrInfo) {
	for _, info := range infos {
		if len(info.Addrs) > 0 {
			ps.AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
			if err := ps.Put(info.ID, PeerstoreKeyUnresolved, false); err != nil {
				logger.Errorw("[Directory] Failed to clear peerstore unresolved key", "peer_id", info.ID.String(), "error", err)
			}
		}
	}
}
