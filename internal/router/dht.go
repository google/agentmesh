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
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	"github.com/google/agentmesh/api"
)

// dhtTableBucketSize is kademlia's k on a router: how many routers one
// bucket of its table holds. The routers are a full mesh, so a table that
// holds them all costs nothing, and it is what lets a router name the
// routers closest to a key from its own table (closestRouters). A mesh with
// more routers than this per bucket still works; the closest routers are
// then the closest the table knows.
const dhtTableBucketSize = 64

// dhtOptions configures the router's DHT: a server among the other
// routers, with every router in its table. The table is what the directory
// uses: the routers closest to a key are where a record is placed and
// where a lookup asks (closestRouters). The records themselves are kept
// in recordStore, not in the DHT's provider store.
//
// Its table holds, and its lookups ask, authenticated peer routers only: a
// peer in server mode that never authenticated would otherwise be handed
// queries and records. A router enters the table when it authenticates
// (admitPeerRouter), not when the DHT first hears of it.
func (r *Router) dhtOptions() []dht.Option {
	return []dht.Option{
		dht.Mode(dht.ModeServer),
		dht.ProtocolPrefix(api.DHTProtocolPrefix),
		dht.BucketSize(dhtTableBucketSize),
		dht.RoutingTableFilter(func(_ interface{}, p peer.ID) bool { return r.isStratum0PeerRouter(p) }),
		dht.QueryFilter(func(_ interface{}, ai peer.AddrInfo) bool { return r.isStratum0PeerRouter(ai.ID) }),
	}
}

// isAuthenticatedPeerRouter reports whether p is a peer router that holds a
// current authentication with this router.
func (r *Router) isAuthenticatedPeerRouter(p peer.ID) bool {
	if _, isRouter := r.peerRouters.Load(p); !isRouter {
		return false
	}
	return r.isPeerAuthenticated(p)
}

// isStratifiedMode reports whether this router is operating in stratified
// Stratum-0/Stratum-1 epoch-salted directory mode.
func (r *Router) isStratifiedMode() bool {
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	return r.stratifiedLocked()
}

func (r *Router) stratifiedLocked() bool {
	return r.directory.QuorumW > 0 ||
		r.directory.QuorumR > 0 ||
		len(r.stratum0Roster) > 0 ||
		r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_0_CORE ||
		r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_1_EDGE ||
		r.activePartitionCert != nil
}

// isStratum0PeerRouter reports whether p is an authenticated peer router
// eligible for global DHT routing table membership and placed=true directory
// authority. Stratum-1 edge routers are always excluded; in stratified mode,
// only routers explicitly listed as NETWORK_STRATUM_0_CORE without ingress_url
// are admitted.
func (r *Router) isStratum0PeerRouter(p peer.ID) bool {
	if !r.isAuthenticatedPeerRouter(p) {
		return false
	}
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	if r.edgeRouters[p] {
		return false
	}
	if r.stratifiedLocked() {
		ri, ok := r.routerRoster[p]
		return ok && ri.GetStratum() == api.NetworkStratum_NETWORK_STRATUM_0_CORE && strings.TrimSpace(ri.GetIngressUrl()) == ""
	}
	return true
}

func (r *Router) directorySettings() api.DirectorySettings {
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	return r.directory
}

func (r *Router) currentEpoch() uint64 {
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	return r.quorumEpoch
}

// QuorumMinEpoch returns the router's monotonic minimum quorum epoch floor
// enforced on AuthFrame and AuthResponse handshakes (0 disables the floor for
// legacy pre-epoch deployments).
func (r *Router) QuorumMinEpoch() uint64 {
	if r == nil {
		return 0
	}
	return r.quorumMinEpoch.Load()
}

// AdvanceQuorumMinEpoch monotonically raises the router's quorum_min_epoch floor.
func (r *Router) AdvanceQuorumMinEpoch(epoch uint64) {
	if r == nil || epoch == 0 {
		return
	}
	for {
		cur := r.quorumMinEpoch.Load()
		if epoch <= cur {
			return
		}
		if r.quorumMinEpoch.CompareAndSwap(cur, epoch) {
			return
		}
	}
}

func (r *Router) checkPeerQuorumMinEpoch(incoming uint64) error {
	if r == nil {
		return nil
	}
	local := r.quorumMinEpoch.Load()
	if local > 0 && incoming < local {
		return fmt.Errorf("peer quorum_min_epoch %d is below local floor %d", incoming, local)
	}
	return nil
}

func (r *Router) partitionExpiredLocked(now time.Time) bool {
	if r.activePartitionCert == nil {
		return false
	}
	if exp := r.activePartitionCert.GetExpireTime(); exp == nil || !now.Before(exp.AsTime()) {
		return true
	}
	if !r.lastInfoSignTime.IsZero() && r.directory.MaxPartitionHorizon > 0 && !now.Before(r.lastInfoSignTime.Add(r.directory.MaxPartitionHorizon)) {
		return true
	}
	return false
}

func (r *Router) isPartitionExpired(now time.Time) bool {
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	return r.partitionExpiredLocked(now)
}

func (r *Router) directoryRosterSnapshot() (epoch uint64, salt []byte, roster []*api.RouterInfo, stratified bool) {
	r.rosterMu.RLock()
	defer r.rosterMu.RUnlock()
	if !r.stratifiedLocked() {
		return r.quorumEpoch, nil, nil, false
	}
	if r.partitionExpiredLocked(time.Now()) {
		// Fail closed once an active partition sub-epoch cert exceeds its horizon.
		return r.quorumEpoch, nil, nil, true
	}
	salt = slices.Clone(r.kademliaEpochSalt)
	roster = make([]*api.RouterInfo, len(r.stratum0Roster))
	for i, ri := range r.stratum0Roster {
		roster[i] = proto.Clone(ri).(*api.RouterInfo)
	}
	return r.quorumEpoch, salt, roster, true
}

// SetDirectoryRoster installs an epoch, 32-byte Kademlia epoch salt, and
// router roster snapshot, enforcing stratum separation in the DHT routing table.
func (r *Router) SetDirectoryRoster(epoch uint64, salt []byte, routers []*api.RouterInfo) error {
	if len(salt) != api.KademliaEpochSaltBytes {
		return fmt.Errorf("kademlia epoch salt must be %d bytes, got %d", api.KademliaEpochSaltBytes, len(salt))
	}
	rosterMap, stratum0, edges := parseDirectoryRoster(routers)
	r.rosterMu.Lock()
	r.quorumEpoch = epoch
	r.kademliaEpochSalt = slices.Clone(salt)
	r.routerRoster = rosterMap
	r.stratum0Roster = stratum0
	r.edgeRouters = edges
	r.activePartitionCert = nil
	r.partitionCertChain = nil
	r.partitionBaseSalt = nil
	r.partitionAnchorTime = time.Time{}
	r.rosterMu.Unlock()
	r.syncDHTRoutingTable()
	return nil
}

func parseDirectoryRoster(routers []*api.RouterInfo) (map[peer.ID]*api.RouterInfo, []*api.RouterInfo, map[peer.ID]bool) {
	rosterMap := make(map[peer.ID]*api.RouterInfo, len(routers))
	stratum0Map := make(map[peer.ID]*api.RouterInfo, len(routers))
	edges := make(map[peer.ID]bool)
	disqualified := make(map[peer.ID]bool)
	hwOwner := make(map[[sha256.Size]byte]peer.ID, len(routers))
	for _, ri := range routers {
		if ri == nil {
			continue
		}
		pid, err := peer.Decode(ri.GetPeerId())
		if err != nil || pid.String() != ri.GetPeerId() {
			continue
		}
		cloned := proto.Clone(ri).(*api.RouterInfo)
		cloned.PeerId = pid.String()
		if _, dup := rosterMap[pid]; dup {
			// Duplicate peer_id in roster fails closed to non-Stratum-0.
			disqualified[pid] = true
			delete(stratum0Map, pid)
			edges[pid] = true
			continue
		}
		rosterMap[pid] = cloned
		switch cloned.GetStratum() {
		case api.NetworkStratum_NETWORK_STRATUM_0_CORE:
			if !disqualified[pid] && strings.TrimSpace(cloned.GetIngressUrl()) == "" &&
				api.HardwareTierRank(cloned.GetHwTier()) <= api.HardwareRankSplitEnclave &&
				len(cloned.GetHwKeyHash()) == sha256.Size {
				var hk [sha256.Size]byte
				copy(hk[:], cloned.GetHwKeyHash())
				if owner, dup := hwOwner[hk]; dup {
					// Duplicate hw_key_hash fails closed: disqualify both peers
					// from Stratum-0 so one silicon chip cannot hold two identities.
					disqualified[owner] = true
					disqualified[pid] = true
					delete(stratum0Map, owner)
					edges[owner] = true
					edges[pid] = true
					continue
				}
				hwOwner[hk] = pid
				stratum0Map[pid] = cloned
			} else {
				edges[pid] = true
			}
		case api.NetworkStratum_NETWORK_STRATUM_1_EDGE, api.NetworkStratum_NETWORK_STRATUM_2_ENDPOINT:
			edges[pid] = true
		}
	}
	stratum0 := make([]*api.RouterInfo, 0, len(stratum0Map))
	for _, ri := range stratum0Map {
		stratum0 = append(stratum0, ri)
	}
	slices.SortFunc(stratum0, func(a, b *api.RouterInfo) int { return strings.Compare(a.GetPeerId(), b.GetPeerId()) })
	return rosterMap, stratum0, edges
}

func (r *Router) syncDHTRoutingTable() {
	if r.DHT == nil {
		return
	}
	for _, p := range r.DHT.RoutingTable().ListPeers() {
		if !r.isStratum0PeerRouter(p) {
			r.DHT.RoutingTable().RemovePeer(p)
		}
	}
	r.rosterMu.RLock()
	stratum0 := make([]*api.RouterInfo, len(r.stratum0Roster))
	copy(stratum0, r.stratum0Roster)
	r.rosterMu.RUnlock()
	for _, ri := range stratum0 {
		if pid, err := peer.Decode(ri.GetPeerId()); err == nil && r.Host != nil && pid != r.Host.ID() && r.isAuthenticatedPeerRouter(pid) {
			_, _ = r.DHT.RoutingTable().TryAddPeer(pid, true, false)
			if !r.isStratum0PeerRouter(pid) {
				r.DHT.RoutingTable().RemovePeer(pid)
			}
		}
	}
}

// applyControlPlaneInfo strictly verifies the signature and monotonic
// (sign_time, quorum_epoch) watermark on info (rejecting unsigned responses or
// missing trusted keys — no TOFU downgrade), and atomically updates watermark,
// live directory settings, epoch, salt, and stratum roster under a single
// r.rosterMu critical section. Equal (sign_time, quorum_epoch) replays are
// ignored so replaying the last pre-partition /info cannot clear activePartitionCert.
func (r *Router) applyControlPlaneInfo(info *api.ControlPlaneInfoResponse, now time.Time) error {
	if info == nil {
		return nil
	}
	tier0 := r.getTrustedTier0Keys()
	var trusted []ed25519.PublicKey
	if len(tier0) == 0 {
		trusted = r.getTrustedPublicKeys()
	}
	if len(trusted) == 0 && len(tier0) == 0 {
		return errors.New("verify /info: no trusted control plane keys loaded")
	}
	if len(info.GetSignature()) == 0 {
		return errors.New("verify /info: unsigned response rejected")
	}
	if err := api.VerifyControlPlaneInfo(info, trusted, tier0, now); err != nil {
		return fmt.Errorf("verify /info: %w", err)
	}
	var updatedSettings *api.DirectorySettings
	if info.GetDirectory() != nil {
		s := api.DirectorySettingsFrom(info.GetDirectory())
		if err := api.ValidateDirectorySettings(s); err != nil {
			return fmt.Errorf("verify /info: invalid directory settings: %w", err)
		}
		updatedSettings = &s
	}
	shouldInstallRoster := false
	hasSalt := len(info.GetKademliaEpochSalt()) == api.KademliaEpochSaltBytes
	if len(info.GetRouters()) > 0 || hasSalt {
		hasStratum := false
		for _, ri := range info.GetRouters() {
			if ri.GetStratum() != api.NetworkStratum_NETWORK_STRATUM_UNSPECIFIED {
				hasStratum = true
				break
			}
		}
		shouldInstallRoster = hasStratum || hasSalt || r.config.Stratum != api.NetworkStratum_NETWORK_STRATUM_UNSPECIFIED
	}
	var (
		rosterMap map[peer.ID]*api.RouterInfo
		stratum0  []*api.RouterInfo
		edges     map[peer.ID]bool
	)
	if shouldInstallRoster {
		rosterMap, stratum0, edges = parseDirectoryRoster(info.GetRouters())
	}
	salt := info.GetKademliaEpochSalt()
	signTime := info.GetSignTime().AsTime()
	newEpoch := info.GetQuorumEpoch()

	r.rosterMu.Lock()
	effDir := r.directory
	if updatedSettings != nil {
		effDir = *updatedSettings
	}
	effStratum0 := r.stratum0Roster
	if shouldInstallRoster && len(info.GetRouters()) > 0 {
		effStratum0 = stratum0
	}
	willBeStratified := effDir.QuorumW > 0 ||
		effDir.QuorumR > 0 ||
		len(effStratum0) > 0 ||
		r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_0_CORE ||
		r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_1_EDGE ||
		r.activePartitionCert != nil
	if willBeStratified && r.privKey != nil && r.privKey.Type() != crypto.Ed25519 {
		r.rosterMu.Unlock()
		return fmt.Errorf("verify /info: stratified directory mode requires an Ed25519 router identity key (got %v)", r.privKey.Type())
	}
	prevEpoch := r.quorumEpoch
	prevSignTime := r.lastInfoSignTime
	if r.seenSignedInfo {
		if signTime.Before(prevSignTime) {
			r.rosterMu.Unlock()
			return fmt.Errorf("verify /info: sign_time %s regressed before %s", signTime.UTC().Format(time.RFC3339Nano), prevSignTime.UTC().Format(time.RFC3339Nano))
		}
		if newEpoch < prevEpoch {
			r.rosterMu.Unlock()
			return fmt.Errorf("verify /info: quorum_epoch %d regressed before %d", newEpoch, prevEpoch)
		}
		if signTime.Equal(prevSignTime) && newEpoch == prevEpoch && r.infoHydrated {
			r.rosterMu.Unlock()
			return nil
		}
	}
	advanced := !r.seenSignedInfo || signTime.After(prevSignTime) || newEpoch > prevEpoch
	if updatedSettings != nil {
		adopted := *updatedSettings
		if r.records != nil {
			// Preserve recordStore TTL chosen at construction while adopting
			// updated replication, quorum, diversity, and partition parameters live.
			adopted.RecordTTL = r.directory.RecordTTL
		}
		r.directory = adopted
	}
	r.seenSignedInfo = true
	r.infoHydrated = true
	r.lastInfoSignTime = signTime
	r.quorumEpoch = newEpoch
	if newEpoch > 0 {
		r.AdvanceQuorumMinEpoch(newEpoch)
	}
	clearedPartition := false
	prevPartitionBaseSalt := r.partitionBaseSalt
	if r.activePartitionCert != nil && advanced {
		r.activePartitionCert = nil
		r.partitionCertChain = nil
		r.partitionBaseSalt = nil
		r.partitionAnchorTime = time.Time{}
		clearedPartition = true
	}
	if shouldInstallRoster {
		if len(salt) == api.KademliaEpochSaltBytes && (r.activePartitionCert == nil || advanced) {
			r.kademliaEpochSalt = slices.Clone(salt)
		} else if clearedPartition && len(salt) != api.KademliaEpochSaltBytes {
			if newEpoch == prevEpoch && len(prevPartitionBaseSalt) == api.KademliaEpochSaltBytes {
				r.kademliaEpochSalt = slices.Clone(prevPartitionBaseSalt)
			} else {
				r.kademliaEpochSalt = nil
			}
		} else if newEpoch != prevEpoch && len(salt) != api.KademliaEpochSaltBytes {
			r.kademliaEpochSalt = nil
		}
		if len(info.GetRouters()) > 0 {
			r.routerRoster = rosterMap
			r.stratum0Roster = stratum0
			r.edgeRouters = edges
		}
	} else if clearedPartition && len(salt) != api.KademliaEpochSaltBytes {
		if newEpoch == prevEpoch && len(prevPartitionBaseSalt) == api.KademliaEpochSaltBytes {
			r.kademliaEpochSalt = slices.Clone(prevPartitionBaseSalt)
		} else {
			r.kademliaEpochSalt = nil
		}
	} else if newEpoch != prevEpoch && len(salt) != api.KademliaEpochSaltBytes {
		r.kademliaEpochSalt = nil
	}
	r.rosterMu.Unlock()

	if r.records != nil {
		if err := r.records.saveInfoWatermark(signTime, newEpoch); err != nil {
			logger.Warnf("[Directory] Failed to persist /info watermark: %v", err)
		}
	}
	if shouldInstallRoster {
		r.syncDHTRoutingTable()
	}

	if seq := info.GetRevocationHeadSeq(); seq > 0 {
		localSeq, _, _ := r.revocations.RevocationHeadForEpoch(newEpoch)
		if seq > localSeq {
			r.triggerSync()
		}
	}
	return nil
}

// AdoptPartitionSubEpochCert verifies cert against the last signed Stratum-0 roster,
// chained salt, and lastSignedInfoTime anchor, rotating the active Kademlia
// overlay salt strictly within max_partition_horizon during a control-plane partition.
func (r *Router) AdoptPartitionSubEpochCert(cert *api.PartitionSubEpochCert, now time.Time) error {
	if r.fipsActive() {
		return api.ErrECVRFDisabledInFIPS
	}
	if now.IsZero() {
		now = time.Now()
	}
	r.rosterMu.RLock()
	baseEpoch := r.quorumEpoch
	prevSalt := slices.Clone(r.kademliaEpochSalt)
	anchor := r.lastInfoSignTime
	settings := r.directory
	roster := make([]*api.RouterInfo, len(r.stratum0Roster))
	for i, ri := range r.stratum0Roster {
		roster[i] = proto.Clone(ri).(*api.RouterInfo)
	}
	activeCert := r.activePartitionCert
	chainLen := len(r.partitionCertChain)
	r.rosterMu.RUnlock()

	if cert.GetBaseQuorumEpoch() != baseEpoch {
		return fmt.Errorf("partition cert base_quorum_epoch %d != active %d", cert.GetBaseQuorumEpoch(), baseEpoch)
	}
	if cert.GetSubEpoch() > maxPartitionDefenseCerts || chainLen >= maxPartitionDefenseCerts {
		return fmt.Errorf("partition cert sub_epoch %d exceeds max chain length %d", cert.GetSubEpoch(), maxPartitionDefenseCerts)
	}
	expectedSub := uint32(1)
	if activeCert != nil {
		expectedSub = activeCert.GetSubEpoch() + 1
		if !cert.GetPartitionStartTime().AsTime().Equal(activeCert.GetPartitionStartTime().AsTime()) {
			return errors.New("partition cert altered partition_start_time relative to prior sub-epoch cert")
		}
	}
	if cert.GetSubEpoch() != expectedSub {
		return fmt.Errorf("partition cert sub_epoch %d != expected %d", cert.GetSubEpoch(), expectedSub)
	}
	verifiedCert, err := api.VerifyAndPrunePartitionSubEpochCert(cert, roster, prevSalt, settings, anchor, now)
	if err != nil {
		return err
	}
	r.rosterMu.Lock()
	defer r.rosterMu.Unlock()
	if r.quorumEpoch != baseEpoch || !r.lastInfoSignTime.Equal(anchor) || !bytes.Equal(r.kademliaEpochSalt, prevSalt) || r.activePartitionCert != activeCert {
		return errors.New("partition cert rejected: directory epoch state changed concurrently")
	}
	if len(r.partitionCertChain) >= maxPartitionDefenseCerts {
		return fmt.Errorf("partition cert chain reached max length %d", maxPartitionDefenseCerts)
	}
	if activeCert == nil {
		r.partitionBaseSalt = slices.Clone(prevSalt)
		r.partitionAnchorTime = anchor
		r.partitionCertChain = []*api.PartitionSubEpochCert{verifiedCert}
	} else {
		r.partitionCertChain = append(r.partitionCertChain, verifiedCert)
	}
	r.kademliaEpochSalt = slices.Clone(verifiedCert.GetSubEpochSalt())
	r.activePartitionCert = verifiedCert
	return nil
}

// ApplyPartitionQuarantineNotice verifies a cross-domain Stratum-0 partition quarantine
// notice against the active PartitionSubEpochCert and applies its ban/HW-key revocation.
func (r *Router) ApplyPartitionQuarantineNotice(notice *api.PartitionQuarantineNotice, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	r.rosterMu.RLock()
	activeCert := r.activePartitionCert
	if activeCert != nil {
		activeCert = proto.Clone(activeCert).(*api.PartitionSubEpochCert)
	}
	var certChain []*api.PartitionSubEpochCert
	if len(r.partitionCertChain) > 0 {
		certChain = make([]*api.PartitionSubEpochCert, len(r.partitionCertChain))
		for i, c := range r.partitionCertChain {
			certChain[i] = proto.Clone(c).(*api.PartitionSubEpochCert)
		}
	} else if activeCert != nil {
		certChain = []*api.PartitionSubEpochCert{proto.Clone(activeCert).(*api.PartitionSubEpochCert)}
	}
	baseSalt := slices.Clone(r.partitionBaseSalt)
	anchorTime := r.partitionAnchorTime
	settings := r.directory
	roster := make([]*api.RouterInfo, len(r.stratum0Roster))
	for i, ri := range r.stratum0Roster {
		roster[i] = proto.Clone(ri).(*api.RouterInfo)
	}
	r.rosterMu.RUnlock()

	verifiedNotice, err := api.VerifyAndPrunePartitionQuarantineNotice(notice, activeCert, roster, settings, now)
	if err != nil {
		return err
	}
	def := &SuppressionDefenseRecord{
		PartitionQuarantine: verifiedNotice,
		PartitionCertChain:  certChain,
		PartitionBaseSalt:   baseSalt,
		PartitionAnchorTime: anchorTime,
	}
	if notice.GetTargetPeerId() != "" {
		if pid, err := peer.Decode(notice.GetTargetPeerId()); err == nil {
			r.banPeerWithDefense(pid, now, def)
		}
	}
	if len(notice.GetTargetHwKeyHash()) == sha256.Size {
		var h [sha256.Size]byte
		copy(h[:], notice.GetTargetHwKeyHash())
		r.revocations.RevokeHWKeyHash(h, activeCert.GetExpireTime().AsTime(), now)
		if err := r.evictRevokedCredentialsWithDefense(def); err != nil {
			r.handleDirectoryWALErr("evict credentials after partition quarantine notice", err)
		}
	}
	return nil
}

// admitPeerRouter records p as a peer router that authenticated and puts it
// in the DHT's table when eligible (Stratum-0 in stratified mode, never
// Stratum-1 edge).
func (r *Router) admitPeerRouter(p peer.ID) {
	if _, known := r.peerRouters.LoadOrStore(p, true); !known {
		logger.Infow("[Federation] Peer router authenticated with us", "router_peer_id", p.String())
		if r.Host != nil {
			r.Host.ConnManager().Protect(p, federationTag)
		}
	}
	if r.DHT == nil {
		return
	}
	if !r.isStratum0PeerRouter(p) {
		r.DHT.RoutingTable().RemovePeer(p)
		return
	}
	if added, err := r.DHT.RoutingTable().TryAddPeer(p, true, false); err != nil {
		logger.Warnw("[DHT] Peer router not added to the routing table", "router_peer_id", p.String(), "error", err)
	} else if added {
		logger.Infow("[DHT] Peer router added to the routing table", "router_peer_id", p.String(), "routers", r.DHT.RoutingTable().Size())
	}
	// Re-check post-insert so a concurrent ban or Stratum-1 demotion cannot
	// leave an ineligible peer in kbucket.RoutingTable.
	if !r.isStratum0PeerRouter(p) {
		r.DHT.RoutingTable().RemovePeer(p)
	}
}

// syncDirectory reads the mesh's directory parameters from /info before the
// DHT is built, since its record TTL is fixed at construction. The control
// plane answered the keys sync a moment ago, so a failure here is one to
// stop on rather than to run a TTL of the router's own.
func (r *Router) syncDirectory() error {
	info, err := r.controlPlane(10 * time.Second).FetchInfo(r.ctx)
	if err != nil {
		return fmt.Errorf("directory parameters: %w", err)
	}
	if err := r.applyControlPlaneInfo(info, time.Now()); err != nil {
		return fmt.Errorf("directory parameters: %w", err)
	}
	if info.GetDirectory() == nil {
		r.rosterMu.Lock()
		r.directory = api.DefaultDirectorySettings()
		r.rosterMu.Unlock()
	}
	settings := r.directorySettings()
	logger.Infow("[DHT] Directory parameters from the control plane", "replication", settings.Replication, "reprovide", settings.Reprovide.String(), "record_ttl", settings.RecordTTL.String())
	return nil
}
