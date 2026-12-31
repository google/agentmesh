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
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	kb "github.com/libp2p/go-libp2p-kbucket"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
)

const (
	// directoryRequestTimeout bounds one request from a member, the lookup
	// on the routers closest to the key included.
	directoryRequestTimeout = 20 * time.Second
	// directoryLookupTimeout bounds what a lookup waits for one peer router:
	// the routers are a full mesh, so an answer is one round trip, and a
	// router that does not answer in this time is left out of the answer.
	directoryLookupTimeout = 5 * time.Second
	// directoryMaxMessage bounds a request or response frame (sized for up to
	// directoryMaxLimit signed provider records carrying embedded Biscuits).
	directoryMaxMessage = 512 * 1024
	// directoryDefaultLimit and directoryMaxLimit bound how many providers
	// a find_providers returns.
	directoryDefaultLimit = 20
	directoryMaxLimit     = 100
)

const (
	directoryOpProvide       = "provide"
	directoryOpWithdraw      = "withdraw"
	directoryOpFindProviders = "find_providers"
	directoryOpFindPeer      = "find_peer"
	directoryOpPlace         = "place"
	directoryOpLookup        = "lookup"

	directoryResultOK      = "ok"
	directoryResultEmpty   = "empty"
	directoryResultInvalid = "invalid"
	directoryResultDenied  = "denied"
	directoryResultError   = "error"
)

var directoryRequestsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_router_directory_requests_total",
		Help: "Directory requests served to members and routers, by operation and result; denied is a record for a service the member's credential does not grant; place is a record or withdrawal another router put here, lookup a find another router ran here",
	},
	[]string{"op", "result"},
)

var directoryRequestSeconds = promauto.NewHistogramVec(
	prometheus.HistogramOpts{
		Name:    "agentmesh_router_directory_request_seconds",
		Help:    "Time to answer a directory request, the lookup on the closest routers included",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	},
	[]string{"op"},
)

var directoryPlacementsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_router_directory_placements_total",
		Help: "Copies of a member's record, or of its withdrawal, this router placed on the routers closest to the key, by result",
	},
	[]string{"result"},
)

var directoryLookupsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_router_directory_lookups_total",
		Help: "Peer routers asked during a lookup, by result; error is a router that did not answer in time",
	},
	[]string{"result"},
)

var directoryRecordsOmittedTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "agentmesh_router_directory_records_omitted_total",
	Help: "Provider records left out of a directory answer because the answer did not fit the frame; the largest records are left out first",
})

func init() {
	for _, op := range []string{directoryOpProvide, directoryOpWithdraw, directoryOpFindProviders, directoryOpFindPeer, directoryOpPlace, directoryOpLookup} {
		for _, result := range []string{directoryResultOK, directoryResultEmpty, directoryResultInvalid, directoryResultDenied, directoryResultError} {
			directoryRequestsTotal.WithLabelValues(op, result)
		}
	}
	for _, result := range []string{directoryResultOK, directoryResultError} {
		directoryPlacementsTotal.WithLabelValues(result)
		directoryLookupsTotal.WithLabelValues(result)
	}
}

var errDirectoryNotUp = errors.New("the directory is not up")

// handleDirectory serves one DirectoryRequest on a stream from a member
// or a router. It is registered through the auth gate, so the peer has
// authenticated by the time it runs. A member keeps no DHT: it announces
// and withdraws its records here, and the router keeps them and places
// them on the routers closest to the key; it looks keys up here, and the
// router asks those routers.
func (r *Router) handleDirectory(s network.Stream) {
	defer func() { _ = s.Close() }()
	remote := s.Conn().RemotePeer()
	_ = s.SetDeadline(time.Now().Add(directoryRequestTimeout))
	ctx, cancel := context.WithTimeout(r.lifetime(), directoryRequestTimeout)
	defer cancel()

	var req api.DirectoryRequest
	reader := msgio.NewVarintReaderSize(s, directoryMaxMessage)
	frame, err := reader.ReadMsg()
	if err != nil {
		logger.Debugw("[Directory] Request not read", "peer_id", remote.String(), "error", err)
		_ = s.Reset()
		return
	}
	err = proto.Unmarshal(frame, &req)
	reader.ReleaseMsg(frame)
	if err != nil {
		logger.Warnw("[Directory] Request not decoded", "peer_id", remote.String(), "error", err)
		directoryRequestsTotal.WithLabelValues("unknown", directoryResultInvalid).Inc()
		_ = s.Reset()
		return
	}

	op, resp := r.serveDirectory(ctx, remote, &req)
	data, err := proto.Marshal(resp)
	if err != nil {
		logger.Errorw("[Directory] Response not encoded", "peer_id", remote.String(), "error", err)
		_ = s.Reset()
		return
	}
	if err := msgio.NewVarintWriter(s).WriteMsg(data); err != nil {
		logger.Debugw("[Directory] Response not written", "peer_id", remote.String(), "operation", op, "error", err)
		_ = s.Reset()
	}
}

// serveDirectory answers one request and accounts for it.
func (r *Router) serveDirectory(ctx context.Context, remote peer.ID, req *api.DirectoryRequest) (string, *api.DirectoryResponse) {
	start := time.Now()
	var op string
	var resp *api.DirectoryResponse
	var err error
	switch q := req.GetRequest().(type) {
	case *api.DirectoryRequest_Provide:
		op = directoryOpProvide
		if q.Provide.GetProvider() != "" {
			op = directoryOpPlace
		}
		resp, err = r.directoryProvide(ctx, remote, q.Provide)
	case *api.DirectoryRequest_Withdraw:
		op = directoryOpWithdraw
		if q.Withdraw.GetProvider() != "" {
			op = directoryOpPlace
		}
		resp, err = r.directoryWithdraw(ctx, remote, q.Withdraw)
	case *api.DirectoryRequest_FindProviders:
		op = directoryOpFindProviders
		if r.isAuthenticatedPeerRouter(remote) {
			op = directoryOpLookup
		}
		resp, err = r.directoryFindProviders(ctx, remote, q.FindProviders)
	case *api.DirectoryRequest_FindPeer:
		op = directoryOpFindPeer
		if r.isAuthenticatedPeerRouter(remote) {
			op = directoryOpLookup
		}
		resp, err = r.directoryFindPeer(ctx, remote, q.FindPeer)
	default:
		return "unknown", r.directoryRefused("unknown", remote, errInvalidDirectoryRequest)
	}
	directoryRequestSeconds.WithLabelValues(op).Observe(time.Since(start).Seconds())
	if err != nil {
		return op, r.directoryRefused(op, remote, err)
	}
	result := directoryResultOK
	if len(resp.GetProviders()) == 0 && resp.GetPeer() == nil && (op == directoryOpFindProviders || op == directoryOpFindPeer || op == directoryOpLookup) {
		result = directoryResultEmpty
	}
	directoryRequestsTotal.WithLabelValues(op, result).Inc()
	return op, resp
}

var errInvalidDirectoryRequest = errors.New("request is not provide, withdraw, find_providers or find_peer")

// directoryRefused answers a request the router did not run, and says why
// at the level the cause deserves: a malformed request is the peer's
// doing, a record its credential does not grant is a policy decision, a
// failed lookup is the mesh's.
func (r *Router) directoryRefused(op string, remote peer.ID, err error) *api.DirectoryResponse {
	var invalid *directoryInvalidError
	var denied *directoryDeniedError
	if errors.As(err, &invalid) {
		directoryRequestsTotal.WithLabelValues(op, directoryResultInvalid).Inc()
		logger.Warnw("[Directory] Refusing request", "operation", op, "peer_id", remote.String(), "error", err)
	} else if errors.As(err, &denied) {
		directoryRequestsTotal.WithLabelValues(op, directoryResultDenied).Inc()
		logger.Warnw("[Directory] Record denied", "op", op, "peer_id", remote.String(), "service", denied.service, "reason", denied.err.Error())
	} else {
		directoryRequestsTotal.WithLabelValues(op, directoryResultError).Inc()
		logger.Warnw("[Directory] Request failed", "operation", op, "peer_id", remote.String(), "error", err)
	}
	return &api.DirectoryResponse{Error: err.Error()}
}

// directoryInvalidError is a request the peer got wrong.
type directoryInvalidError struct{ err error }

func (e *directoryInvalidError) Error() string { return e.err.Error() }
func (e *directoryInvalidError) Unwrap() error { return e.err }

func invalidDirectoryRequest(format string, args ...any) error {
	return &directoryInvalidError{err: fmt.Errorf(format, args...)}
}

// directoryDeniedError is a record for a service the member's credential
// does not grant serving.
type directoryDeniedError struct {
	service string
	err     error
}

func (e *directoryDeniedError) Error() string { return e.err.Error() }
func (e *directoryDeniedError) Unwrap() error { return e.err }

// requirePublish checks the admitted member's credential grants serving
// the service a record names: its own granted_publish_* facts, or those
// the mesh policy rules derive from its role() and label() facts, so that
// a policy change reaches the directory at the next sync and not at the
// member's next credential. A record under the member's own peer key
// names no service and needs no grant: a member may always say where it
// is reached.
func (r *Router) requirePublish(provider peer.ID, svcType api.ServiceType, svcName string) error {
	if svcName == "" {
		return nil
	}
	typeStr, err := api.ServiceTypeToString(svcType)
	if err != nil {
		return invalidDirectoryRequest("%w", err)
	}
	v, ok := r.credentials.Load(provider)
	if !ok {
		return &directoryDeniedError{service: typeStr + "://" + svcName, err: errors.New("no credential held for the member")}
	}
	cred := v.(memberCredential)
	auditorFloorRank := r.auditorTierFloorForPeers(cred.peerIDs, time.Now())
	if err := identity.RequirePublishWithKey(cred.biscuit, cred.key, typeStr, svcName, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, cred.tier1Scope); err != nil {
		return &directoryDeniedError{service: typeStr + "://" + svcName, err: err}
	}
	return nil
}

// requireIngress checks that the admitted member's credential grants exposing
// svcType://svcName on router HTTP ingress with the requested auth mode.
func (r *Router) requireIngress(provider peer.ID, svcType api.ServiceType, svcName string, mode api.IngressAuthMode) error {
	typeStr, err := api.ServiceTypeToString(svcType)
	if err != nil {
		return invalidDirectoryRequest("%w", err)
	}
	modeStr, err := api.IngressAuthModeToString(mode)
	if err != nil {
		return invalidDirectoryRequest("%w", err)
	}
	v, ok := r.credentials.Load(provider)
	if !ok {
		return &directoryDeniedError{service: typeStr + "://" + svcName, err: errors.New("no credential held for the member")}
	}
	cred := v.(memberCredential)
	auditorFloorRank := r.auditorTierFloorForPeers(cred.peerIDs, time.Now())
	if err := identity.RequireIngressWithKey(cred.biscuit, cred.key, typeStr, svcName, modeStr, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, cred.tier1Scope); err != nil {
		return &directoryDeniedError{service: typeStr + "://" + svcName, err: err}
	}
	return nil
}

// requireIngressDocuments checks that the admitted member's credential grants
// publishing signed read-only ingress documents in the mesh directory.
func (r *Router) requireIngressDocuments(provider peer.ID) error {
	v, ok := r.credentials.Load(provider)
	if !ok {
		return &directoryDeniedError{service: "ingress-documents", err: errors.New("no credential held for the member")}
	}
	cred := v.(memberCredential)
	auditorFloorRank := r.auditorTierFloorForPeers(cred.peerIDs, time.Now())
	if err := identity.RequireIngressDocumentsWithKey(cred.biscuit, cred.key, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, cred.tier1Scope); err != nil {
		return &directoryDeniedError{service: "ingress-documents", err: err}
	}
	return nil
}

// requireSignedRecordIngressDocuments verifies that sr's embedded
// ProviderBiscuit satisfies current mesh policy for publishing ingress
// documents, even on routers that do not hold provider's live admission
// credential (such as Stratum-1 edge routers serving remote members).
func (r *Router) requireSignedRecordIngressDocuments(sr *api.SignedProviderRecord, provider peer.ID, now time.Time) error {
	if sr == nil || len(sr.GetProviderBiscuit()) == 0 {
		return errors.New("signed provider record missing provider_biscuit")
	}
	opts := r.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return errors.New("no trusted control plane keys loaded")
	}
	claims, err := identity.InspectVerifiedBiscuitWithScope(sr.GetProviderBiscuit(), r.config.BiscuitTimeout, opts)
	if err != nil {
		return err
	}
	if err := identity.RequireAuthorityBinding(claims.Biscuit, provider); err != nil {
		return err
	}
	if r.isBiscuitRevoked(claims.Biscuit) {
		return errors.New("provider_biscuit is revoked")
	}
	if err := r.checkClaimsNotRevoked(claims, now); err != nil {
		return err
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	peerIDs := claims.PeerIDs()
	if !slices.Contains(peerIDs, provider.String()) {
		peerIDs = append(peerIDs, provider.String())
	}
	auditorFloorRank := r.auditorTierFloorForPeers(peerIDs, now)
	return identity.RequireIngressDocumentsWithKey(claims.Biscuit, verifyingKey, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, claims.Tier1Scope)
}

// recordProvider is whose record a provide or withdraw is about: the
// sender's own, or the member a Stratum-0 peer router names. Stratum-1 edge
// routers are denied placed=true authority.
func (r *Router) recordProvider(remote peer.ID, named string) (provider peer.ID, placed bool, err error) {
	if named == "" {
		return remote, false, nil
	}
	if !r.isStratum0PeerRouter(remote) {
		return "", false, invalidDirectoryRequest("only a Stratum-0 router may name a provider; %s is not eligible", remote)
	}
	p, err := peer.Decode(named)
	if err != nil {
		return "", false, invalidDirectoryRequest("provider: %w", err)
	}
	return p, true, nil
}

// verifySignedProviderRecord validates sr end-to-end on EVERY replica (including
// placed=true copies): provider signature, envelope parity (closing address
// stripping), epoch match, revocation status, embedded provider_biscuit
// admission, and publish/ingress grants.
func (r *Router) verifySignedProviderRecord(sr *api.SignedProviderRecord, key []byte, provider peer.ID, service string, rawAddrs []string, ingress *api.ServiceIngress, now time.Time) ([]multiaddr.Multiaddr, time.Time, error) {
	addrs, exp, _, _, _, err := r.verifySignedProviderRecordWithPolicy(sr, key, provider, service, rawAddrs, ingress, now, true)
	return addrs, exp, err
}

func (r *Router) verifySignedProviderRecordWithPolicy(sr *api.SignedProviderRecord, key []byte, provider peer.ID, service string, rawAddrs []string, ingress *api.ServiceIngress, now time.Time, checkPolicy bool) ([]multiaddr.Multiaddr, time.Time, *identity.VerifiedBiscuitClaims, [][]byte, uint32, error) {
	if sr == nil {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record is required")
	}
	if err := api.VerifySignedProviderRecord(sr, nil, now); err != nil {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record: %w", err)
	}
	if !bytes.Equal(sr.GetKey(), key) {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record key does not match request key")
	}
	if sr.GetProviderPeerId() != provider.String() {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record provider %s does not match %s", sr.GetProviderPeerId(), provider)
	}
	if sr.GetService() != service {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record service %q does not match request service %q", sr.GetService(), service)
	}
	if !slices.Equal(sr.GetAddrs(), rawAddrs) {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record addrs do not match request addrs")
	}
	if !proto.Equal(sr.GetIngress(), ingress) {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record ingress does not match request ingress")
	}
	if r.isStratifiedMode() {
		if sr.GetEpoch() != r.currentEpoch() {
			return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record epoch %d does not match active epoch %d", sr.GetEpoch(), r.currentEpoch())
		}
	} else if curEpoch := r.currentEpoch(); curEpoch > 0 && sr.GetEpoch() != curEpoch {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record epoch %d does not match active epoch %d", sr.GetEpoch(), curEpoch)
	}
	dirTTL := r.directorySettings().RecordTTL
	maxAllowedExp := now.Add(dirTTL + api.DirectoryTimestampMaxSkew)
	if dirTTL > 0 && sr.GetExpireTime().AsTime().After(maxAllowedExp) {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("signed_record expire_time exceeds record TTL + clock skew")
	}
	addrs, err := recordAddrs(provider, sr.GetAddrs())
	if err != nil {
		return nil, time.Time{}, nil, nil, 0, invalidDirectoryRequest("%w", err)
	}
	if r.IsPeerBanned(provider) {
		return nil, time.Time{}, nil, nil, 0, &directoryDeniedError{service: service, err: errors.New("provider is banned")}
	}
	sealed, sErr := identity.IsBiscuitSealed(sr.GetProviderBiscuit())
	if checkPolicy && (sErr != nil || !sealed) {
		return nil, time.Time{}, nil, nil, 0, &directoryDeniedError{service: service, err: errors.New("provider_biscuit must be wire-sealed")}
	}
	scopedOpts := r.scopedVerifyOptions(now)
	if len(scopedOpts.TrustedTier0) == 0 && len(scopedOpts.TrustedLegacy) == 0 {
		return nil, time.Time{}, nil, nil, 0, &directoryDeniedError{service: service, err: errors.New("no trusted control plane keys to verify provider_biscuit")}
	}
	claims, err := identity.InspectVerifiedBiscuitWithScope(sr.GetProviderBiscuit(), r.config.BiscuitTimeout, scopedOpts)
	if err != nil {
		// InspectVerifiedBiscuitWithScope can fail on revoked 3P HW key pins
		// or revoked intermediate keys before returning claims; during
		// revocation pruning (!checkPolicy), re-inspect once without
		// revocation filters solely to recover verified claims/revIDs/rootKeyID
		// for suppression-defense matching.
		var recovered *identity.VerifiedBiscuitClaims
		var revIDs [][]byte
		var rootKeyID uint32
		if !checkPolicy && (scopedOpts.Inbound.RevokedHWKeys != nil || scopedOpts.IsIntermediateRevoked != nil) {
			noRevOpts := scopedOpts
			noRevOpts.Inbound.RevokedHWKeys = nil
			noRevOpts.IsIntermediateRevoked = nil
			if rc, rErr := identity.InspectVerifiedBiscuitWithScope(sr.GetProviderBiscuit(), r.config.BiscuitTimeout, noRevOpts); rErr == nil && identity.RequireAuthorityBinding(rc.Biscuit, provider) == nil {
				recovered = rc
				revIDs = rc.Biscuit.RevocationIds()
				if rkid := rc.Biscuit.RootKeyID(); rkid != nil {
					rootKeyID = *rkid
				}
			}
		}
		return nil, time.Time{}, recovered, revIDs, rootKeyID, &directoryDeniedError{service: service, err: fmt.Errorf("provider_biscuit verification failed: %w", err)}
	}
	b := claims.Biscuit
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	biscuitExpiry := claims.Expiration
	if err := identity.RequireAuthorityBinding(b, provider); err != nil {
		return nil, time.Time{}, nil, nil, 0, &directoryDeniedError{service: service, err: fmt.Errorf("provider_biscuit binding failed: %w", err)}
	}
	revIDs := b.RevocationIds()
	var rootKeyID uint32
	if rkid := b.RootKeyID(); rkid != nil {
		rootKeyID = *rkid
		if r.revocations.IsIntermediateKeyRevoked(rootKeyID, now) {
			return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: service, err: errors.New("provider_biscuit intermediate issuer key is revoked")}
		}
	}
	if r.isBiscuitRevoked(b) {
		return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: service, err: errors.New("provider_biscuit is revoked")}
	}
	if err := r.checkClaimsNotRevoked(claims, now); err != nil {
		return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: service, err: err}
	}
	if sErr != nil || !sealed {
		return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: service, err: errors.New("provider_biscuit must be wire-sealed")}
	}
	if !checkPolicy {
		return addrs, biscuitExpiry, claims, revIDs, rootKeyID, nil
	}
	svcType, svcName, err := api.ServiceOfRecord(provider, sr.GetKey(), sr.GetService())
	if err != nil {
		return nil, time.Time{}, claims, revIDs, rootKeyID, invalidDirectoryRequest("%w", err)
	}
	if svcName != "" {
		typeStr, err := api.ServiceTypeToString(svcType)
		if err != nil {
			return nil, time.Time{}, claims, revIDs, rootKeyID, invalidDirectoryRequest("%w", err)
		}
		peerIDs := claims.PeerIDs()
		if !slices.Contains(peerIDs, provider.String()) {
			peerIDs = append(peerIDs, provider.String())
		}
		auditorFloorRank := r.auditorTierFloorForPeers(peerIDs, now)
		if err := identity.RequirePublishWithKey(b, verifyingKey, typeStr, svcName, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, claims.Tier1Scope); err != nil {
			return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: typeStr + "://" + svcName, err: err}
		}
		if sr.GetIngress() != nil {
			modeStr, err := api.IngressAuthModeToString(api.EffectiveIngressAuthMode(sr.GetIngress()))
			if err != nil {
				return nil, time.Time{}, claims, revIDs, rootKeyID, invalidDirectoryRequest("%w", err)
			}
			if err := identity.RequireIngressWithKey(b, verifyingKey, typeStr, svcName, modeStr, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, claims.Tier1Scope); err != nil {
				return nil, time.Time{}, claims, revIDs, rootKeyID, &directoryDeniedError{service: typeStr + "://" + svcName, err: err}
			}
		}
	}
	return addrs, biscuitExpiry, claims, revIDs, rootKeyID, nil
}

func (r *Router) canSignDirectoryArtifacts() bool {
	if r.Host == nil || r.privKey == nil || r.shutdown.Load() || r.IsCatchingUp() {
		return false
	}
	if r.isPartitionExpired(time.Now()) {
		return false
	}
	// In stratified mode, only sign receipts/answers when backed by a live WAL
	// so restarts never erase receipted records or caller_nonce replay entries.
	if r.isStratifiedMode() && !r.records.hasWAL() {
		return false
	}
	return true
}

// signPlacementReceipt signs a DirectoryPlacementReceipt using this router's
// libp2p identity key and the durable (acceptTime, effectiveExpiry) returned
// by putSigned, committing to the exact canonical digest of sr.
func (r *Router) signPlacementReceipt(sr *api.SignedProviderRecord, acceptTime, effectiveExpiry time.Time) *api.DirectoryPlacementReceipt {
	if !r.canSignDirectoryArtifacts() {
		return nil
	}
	signer, err := api.SignerFromLibp2pPrivKey(r.privKey)
	if err != nil {
		logger.Warnf("[Directory] Unable to extract signer for placement receipt: %v", err)
		return nil
	}
	recDigest, err := api.SignedProviderRecordDigest(sr)
	if err != nil {
		logger.Warnf("[Directory] Unable to hash signed provider record for receipt: %v", err)
		return nil
	}
	receipt := &api.DirectoryPlacementReceipt{
		RouterPeerId:        r.Host.ID().String(),
		Key:                 slices.Clone(sr.GetKey()),
		ProviderPeerId:      sr.GetProviderPeerId(),
		RecordSeqNo:         sr.GetSeqNo(),
		Epoch:               sr.GetEpoch(),
		AcceptTime:          timestamppb.New(acceptTime),
		RecordDigest:        recDigest[:],
		EffectiveExpireTime: timestamppb.New(effectiveExpiry),
	}
	if err := api.SignDirectoryPlacementReceipt(receipt, signer); err != nil {
		logger.Warnf("[Directory] Failed to sign placement receipt: %v", err)
		return nil
	}
	return receipt
}

// SuppressionDefense returns the persisted SignedWithdrawal tombstone and/or
// signed revocation/quarantine artifact justifying why this router no longer
// serves (key, provider) during a RECORD_OMISSION challenge window.
func (r *Router) SuppressionDefense(key []byte, provider peer.ID) (*api.SignedWithdrawal, *SuppressionDefenseRecord) {
	if r == nil || r.records == nil {
		return nil, nil
	}
	now := time.Now()
	return r.records.tombstone(key, provider, now), r.records.defense(key, provider, now)
}

// SignEventWatermarkReceipt signs a router acknowledgment of a verified
// sequenced revocation event (used to prove REVOCATION_SUPPRESSION offline).
func (r *Router) SignEventWatermarkReceipt(epoch, seq uint64, eventHash []byte, now time.Time) (*api.EventWatermarkReceipt, error) {
	if !r.canSignDirectoryArtifacts() {
		return nil, errors.New("router cannot sign directory artifacts")
	}
	if now.IsZero() {
		now = time.Now()
	}
	signer, err := api.SignerFromLibp2pPrivKey(r.privKey)
	if err != nil {
		return nil, err
	}
	wm := &api.EventWatermarkReceipt{
		RouterPeerId: r.Host.ID().String(),
		QuorumEpoch:  epoch,
		SeqNo:        seq,
		EventHash:    slices.Clone(eventHash),
		AckTime:      timestamppb.New(now),
	}
	if err := api.SignEventWatermarkReceipt(wm, signer); err != nil {
		return nil, err
	}
	return wm, nil
}

// directoryProvide stores a record. From a member it is the member's own,
// kept here and placed on the routers closest to the key; from a router it
// is a member's record that router placed here. When signed_record is supplied
// (or stratified mode is active), every replica verifies the provider signature
// and embedded Biscuit independently even when placed == true.
func (r *Router) directoryProvide(ctx context.Context, remote peer.ID, q *api.DirectoryProvide) (*api.DirectoryResponse, error) {
	if err := api.ValidateDirectoryKey(q.GetKey()); err != nil {
		return nil, invalidDirectoryRequest("%w", err)
	}
	provider, placed, err := r.recordProvider(remote, q.GetProvider())
	if err != nil {
		return nil, err
	}
	if r.IsPeerBanned(provider) {
		return nil, &directoryDeniedError{service: "directory", err: errors.New("provider is banned")}
	}
	if r.records == nil {
		return nil, errDirectoryNotUp
	}

	if q.GetSignedRecord() != nil || r.isStratifiedMode() {
		now := time.Now()
		sr := q.GetSignedRecord()
		addrs, biscuitExpiry, claims, _, _, err := r.verifySignedProviderRecordWithPolicy(sr, q.GetKey(), provider, q.GetService(), q.GetAddrs(), q.GetIngress(), now, true)
		if err != nil {
			return nil, err
		}
		var docSignTime, docExpireTime time.Time
		if q.GetDocuments() != nil {
			if q.GetService() != "" || !bytes.Equal(q.GetKey(), api.PeerKey(provider)) {
				return nil, invalidDirectoryRequest("ingress documents may only be published under the provider's own peer key")
			}
			if q.GetIngress() != nil {
				return nil, invalidDirectoryRequest("ingress documents cannot be combined with service ingress metadata")
			}
			bundle, bErr := api.VerifySignedIngressDocuments(provider, q.GetDocuments(), now)
			if bErr != nil {
				return nil, invalidDirectoryRequest("invalid signed ingress documents: %w", bErr)
			}
			docSignTime = bundle.GetSignTime().AsTime()
			docExpireTime = bundle.GetExpireTime().AsTime()
			verifyingKey := claims.VerifyingPublicKey
			if api.IsNilInterfaceOrValue(verifyingKey) {
				verifyingKey = claims.VerifyingKey
			}
			peerIDs := claims.PeerIDs()
			if !slices.Contains(peerIDs, provider.String()) {
				peerIDs = append(peerIDs, provider.String())
			}
			auditorFloorRank := r.auditorTierFloorForPeers(peerIDs, now)
			if err := identity.RequireIngressDocumentsWithKey(claims.Biscuit, verifyingKey, r.meshPolicyRules(), auditorFloorRank, r.config.BiscuitTimeout, claims.Tier1Scope); err != nil {
				return nil, &directoryDeniedError{service: "ingress_documents", err: err}
			}
		}
		acceptTime, effectiveExpiry, err := r.records.putSignedWithDocuments(sr, provider, addrs, biscuitExpiry, q.GetDocuments(), docSignTime, docExpireTime, now)
		if err != nil {
			if errors.Is(err, errDocRollback) {
				return nil, invalidDirectoryRequest("stale ingress document sign_time for %s", provider)
			}
			if errors.Is(err, errStaleSignedRecord) || errors.Is(err, errConflictingSignedRecord) {
				return nil, invalidDirectoryRequest("%w", err)
			}
			return nil, err
		}
		if q.GetDocuments() != nil {
			r.clearDocMissCache(provider)
		}
		if q.GetIngress() != nil {
			r.clearServiceMissCache(provider, q.GetKey())
		}
		receipt := r.signPlacementReceipt(sr, acceptTime, effectiveExpiry)
		// When QuorumW > 0, the client writes directly to all K committee
		// routers to collect W receipts; avoid redundant O(K^2) fan-out.
		if !placed && r.directorySettings().QuorumW == 0 {
			r.placeRecord(ctx, provider, &api.DirectoryRequest{Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          q.GetKey(),
				Addrs:        q.GetAddrs(),
				Provider:     provider.String(),
				Service:      q.GetService(),
				Ingress:      cloneServiceIngress(q.GetIngress()),
				Documents:    api.CloneSignedIngressDocuments(q.GetDocuments()),
				SignedRecord: cloneSignedProviderRecord(sr),
			}}})
		}
		return &api.DirectoryResponse{PlacementReceipt: receipt}, nil
	}
	addrs, err := recordAddrs(provider, q.GetAddrs())
	if err != nil {
		return nil, invalidDirectoryRequest("%w", err)
	}
	// Always validate that the key matches the provider/service pair — for both
	// direct and placed records — so a compromised peer router cannot place a
	// record under another peer's PeerKey and eclipse it.
	svcType, svcName, err := api.ServiceOfRecord(provider, q.GetKey(), q.GetService())
	if err != nil {
		return nil, invalidDirectoryRequest("%w", err)
	}
	if !placed {
		// The member's own router checks that the member may serve the service;
		// a placed copy was checked by the router that holds the member.
		if err := r.requirePublish(provider, svcType, svcName); err != nil {
			return nil, err
		}
		if q.GetIngress() != nil {
			if svcName == "" {
				return nil, invalidDirectoryRequest("ingress may only be advertised on a named service record")
			}
			nameKey, err := api.ServiceKey(svcType, svcName)
			if err != nil || !bytes.Equal(q.GetKey(), nameKey) {
				return nil, invalidDirectoryRequest("ingress may only be advertised on a named service key")
			}
			if err := api.ValidateServiceIngress(svcType, q.GetIngress()); err != nil {
				return nil, invalidDirectoryRequest("%w", err)
			}
			if err := r.requireIngress(provider, svcType, svcName, api.EffectiveIngressAuthMode(q.GetIngress())); err != nil {
				return nil, err
			}
		}
	} else if q.GetIngress() != nil {
		if svcName == "" {
			return nil, invalidDirectoryRequest("placed ingress record must name a valid service")
		}
		nameKey, err := api.ServiceKey(svcType, svcName)
		if err != nil || !bytes.Equal(q.GetKey(), nameKey) {
			return nil, invalidDirectoryRequest("placed ingress record must use a named service key")
		}
		if err := api.ValidateServiceIngress(svcType, q.GetIngress()); err != nil {
			return nil, invalidDirectoryRequest("%w", err)
		}
	}
	now := time.Now()
	var docSignTime, docExpireTime time.Time
	if q.GetDocuments() != nil {
		if q.GetService() != "" || !bytes.Equal(q.GetKey(), api.PeerKey(provider)) {
			return nil, invalidDirectoryRequest("ingress documents may only be published under the provider's own peer key")
		}
		if q.GetIngress() != nil {
			return nil, invalidDirectoryRequest("ingress documents cannot be combined with service ingress metadata")
		}
		bundle, err := api.VerifySignedIngressDocuments(provider, q.GetDocuments(), now)
		if err != nil {
			return nil, invalidDirectoryRequest("invalid signed ingress documents: %w", err)
		}
		docSignTime = bundle.GetSignTime().AsTime()
		docExpireTime = bundle.GetExpireTime().AsTime()
		if !placed {
			if err := r.requireIngressDocuments(provider); err != nil {
				return nil, err
			}
		}
	}
	if r.records == nil {
		return nil, errDirectoryNotUp
	}
	if err := r.records.putRecord(q.GetKey(), provider, addrs, q.GetIngress(), q.GetDocuments(), docSignTime, docExpireTime, now); err != nil {
		if errors.Is(err, errDocRollback) {
			return nil, invalidDirectoryRequest("stale ingress document sign_time for %s", provider)
		}
		if errors.Is(err, errProviderRecordLimit) {
			return nil, &directoryDeniedError{service: q.GetService(), err: err}
		}
		return nil, fmt.Errorf("store directory record for %s: %w", provider, err)
	}
	if q.GetDocuments() != nil {
		r.clearDocMissCache(provider)
	}
	if q.GetIngress() != nil {
		r.clearServiceMissCache(provider, q.GetKey())
	}
	if !placed {
		r.placeRecord(ctx, provider, &api.DirectoryRequest{Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
			Key:       q.GetKey(),
			Addrs:     q.GetAddrs(),
			Provider:  provider.String(),
			Service:   q.GetService(),
			Ingress:   cloneServiceIngress(q.GetIngress()),
			Documents: api.CloneSignedIngressDocuments(q.GetDocuments()),
		}}})
	}
	return &api.DirectoryResponse{}, nil
}

// directoryWithdraw removes a record: a member's own, from here and from
// the routers closest to the key, or one a peer router withdraws for a
// member it holds. Withdrawing a record that is not here is not an error:
// it may have expired, or never have been placed here.
func (r *Router) directoryWithdraw(ctx context.Context, remote peer.ID, q *api.DirectoryWithdraw) (*api.DirectoryResponse, error) {
	if err := api.ValidateDirectoryKey(q.GetKey()); err != nil {
		return nil, invalidDirectoryRequest("%w", err)
	}
	provider, placed, err := r.recordProvider(remote, q.GetProvider())
	if err != nil {
		return nil, err
	}
	if r.records == nil {
		return nil, errDirectoryNotUp
	}
	if q.GetSignedWithdrawal() != nil || r.isStratifiedMode() {
		sw := q.GetSignedWithdrawal()
		if sw == nil {
			return nil, invalidDirectoryRequest("signed_withdrawal is required in stratified directory mode")
		}
		if err := api.VerifySignedWithdrawal(sw, nil); err != nil {
			return nil, invalidDirectoryRequest("signed_withdrawal: %w", err)
		}
		if !bytes.Equal(sw.GetKey(), q.GetKey()) {
			return nil, invalidDirectoryRequest("signed_withdrawal key does not match request key")
		}
		if sw.GetProviderPeerId() != provider.String() {
			return nil, invalidDirectoryRequest("signed_withdrawal provider %s does not match %s", sw.GetProviderPeerId(), provider)
		}
		if r.isStratifiedMode() {
			if sw.GetEpoch() != r.currentEpoch() {
				return nil, invalidDirectoryRequest("signed_withdrawal epoch %d does not match active epoch %d", sw.GetEpoch(), r.currentEpoch())
			}
		} else if curEpoch := r.currentEpoch(); curEpoch > 0 && sw.GetEpoch() != curEpoch {
			return nil, invalidDirectoryRequest("signed_withdrawal epoch %d does not match active epoch %d", sw.GetEpoch(), curEpoch)
		}
		if _, err := r.records.withdrawSigned(sw, provider, time.Now()); err != nil {
			if errors.Is(err, errStaleSignedRecord) || errors.Is(err, errConflictingSignedRecord) {
				return nil, invalidDirectoryRequest("%w", err)
			}
			return nil, err
		}
		if !placed && r.directorySettings().QuorumW == 0 {
			r.placeRecord(ctx, provider, &api.DirectoryRequest{Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{
				Key:              q.GetKey(),
				Provider:         provider.String(),
				SignedWithdrawal: cloneSignedWithdrawal(sw),
			}}})
		}
		return &api.DirectoryResponse{}, nil
	}
	if !r.records.remove(q.GetKey(), provider, time.Now()) {
		logger.Debugw("[Directory] Provider withdrew a record this router did not hold", "provider_peer_id", provider.String())
	}
	if !placed {
		r.placeRecord(ctx, provider, &api.DirectoryRequest{Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{
			Key: q.GetKey(), Provider: provider.String(),
		}}})
	}
	return &api.DirectoryResponse{}, nil
}

// recordAddrs parses a record's addresses: at most DirectoryMaxAddrs, each
// at most DirectoryMaxAddrBytes with the provider's peer suffix, each with
// no peer suffix or the provider's own, stored without it as the peerstore
// keeps them.
func recordAddrs(provider peer.ID, raw []string) ([]multiaddr.Multiaddr, error) {
	if len(raw) > api.DirectoryMaxAddrs {
		return nil, fmt.Errorf("%d addresses, at most %d", len(raw), api.DirectoryMaxAddrs)
	}
	suffixBytes := len("/p2p/") + len(provider.String())
	addrs := make([]multiaddr.Multiaddr, 0, len(raw))
	for _, a := range raw {
		ma, err := multiaddr.NewMultiaddr(a)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", a, err)
		}
		transport, p := peer.SplitAddr(ma)
		if p != "" && p != provider {
			return nil, fmt.Errorf("address %q names %s, the record is %s's", a, p, provider)
		}
		if transport == nil {
			return nil, fmt.Errorf("address %q has no transport", a)
		}
		// The error does not quote the address: it is long.
		if n := len(transport.String()) + suffixBytes; n > api.DirectoryMaxAddrBytes {
			return nil, fmt.Errorf("an address of %d bytes with its peer suffix, at most %d", n, api.DirectoryMaxAddrBytes)
		}
		addrs = append(addrs, transport)
	}
	return addrs, nil
}

// closestRouters is the peer routers closest to key, as many as the
// mesh's replication: where a record is placed and where a lookup asks.
// In stratified mode it uses the epoch-salted, anti-monoculture Stratum-0
// committee (failing closed to nil if the diversity floor cannot be met).
func (r *Router) closestRouters(key []byte) []peer.ID {
	settings := r.directorySettings()
	_, salt, roster, stratified := r.directoryRosterSnapshot()
	if stratified {
		if len(salt) != api.KademliaEpochSaltBytes || len(roster) == 0 {
			return nil
		}
		k := settings.Replication
		if k < 1 {
			k = api.DefaultDHTReplication
		}
		committee, err := api.SelectCommittee(
			roster,
			salt,
			key,
			k,
			int(settings.MaxPerHWFamily),
			int(settings.MaxPerOperator),
			int(settings.MinDomains),
		)
		if err != nil {
			logger.Warnf("[Directory] SelectCommittee failed closed: %v", err)
			return nil
		}
		out := make([]peer.ID, 0, len(committee))
		for _, ri := range committee {
			pid, err := peer.Decode(ri.GetPeerId())
			if err != nil || (r.Host != nil && pid == r.Host.ID()) {
				continue
			}
			out = append(out, pid)
		}
		return out
	}
	if r.DHT == nil {
		return nil
	}
	return r.DHT.RoutingTable().NearestPeers(kb.ConvertKey(string(key)), settings.Replication)
}

// placeRecord puts a member's record, or its withdrawal, on the routers
// closest to the key, over the directory protocol with the provider named.
// Every copy is attempted; a router that fails to take it is logged and
// counted, the member's own router keeps its copy regardless.
func (r *Router) placeRecord(ctx context.Context, provider peer.ID, req *api.DirectoryRequest) {
	var key []byte
	switch q := req.GetRequest().(type) {
	case *api.DirectoryRequest_Provide:
		key = q.Provide.GetKey()
	case *api.DirectoryRequest_Withdraw:
		key = q.Withdraw.GetKey()
	}
	r.ensureFederated(ctx)
	data, err := proto.Marshal(req)
	if err != nil {
		logger.Errorw("[Directory] Placement not encoded", "provider_peer_id", provider.String(), "error", err)
		return
	}
	var wg sync.WaitGroup
	for _, target := range r.closestRouters(key) {
		wg.Add(1)
		go func(target peer.ID) {
			defer wg.Done()
			if _, err := r.sendDirectory(ctx, target, data); err != nil {
				directoryPlacementsTotal.WithLabelValues(directoryResultError).Inc()
				logger.Warnw("[Directory] Record not placed on router", "provider_peer_id", provider.String(), "router_peer_id", target.String(), "error", err)
				return
			}
			directoryPlacementsTotal.WithLabelValues(directoryResultOK).Inc()
		}(target)
	}
	wg.Wait()
}

// sendDirectory sends one encoded request to a peer router and returns its
// answer, over the gated host so the router has authenticated first.
func (r *Router) sendDirectory(ctx context.Context, target peer.ID, data []byte) (*api.DirectoryResponse, error) {
	s, err := r.gated.NewStream(ctx, target, api.DirectoryProtocolID)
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
		return nil, errors.New(resp.GetError())
	}
	return &resp, nil
}

func (r *Router) validateQueryNonceAndEpoch(nonce []byte, reqEpoch uint64) error {
	if len(nonce) > 0 && (len(nonce) < api.MinDirectoryCallerNonceBytes || len(nonce) > api.MaxDirectoryCallerNonceBytes) {
		return invalidDirectoryRequest("caller_nonce length %d outside [%d, %d]", len(nonce), api.MinDirectoryCallerNonceBytes, api.MaxDirectoryCallerNonceBytes)
	}
	if r.isStratifiedMode() {
		if len(nonce) > 0 || reqEpoch > 0 {
			if cur := r.currentEpoch(); reqEpoch != cur {
				return invalidDirectoryRequest("request epoch %d does not match active epoch %d", reqEpoch, cur)
			}
		}
	} else if reqEpoch > 0 {
		if cur := r.currentEpoch(); cur > 0 && reqEpoch != cur {
			return invalidDirectoryRequest("request epoch %d does not match active epoch %d", reqEpoch, cur)
		}
	}
	return nil
}

func (r *Router) signDirectoryAnswer(remote peer.ID, key, nonce []byte, records []*api.PeerRecord, now time.Time) (*api.SignedDirectoryAnswer, error) {
	if len(nonce) == 0 || !r.canSignDirectoryArtifacts() {
		return nil, nil
	}
	signedRecs := make([]*api.SignedProviderRecord, 0, len(records))
	for _, rec := range records {
		if rec == nil || rec.GetSignedRecord() == nil {
			// Refuse to sign a digest over mixed signed/unsigned responses.
			return nil, nil
		}
		signedRecs = append(signedRecs, rec.GetSignedRecord())
	}
	epoch := r.currentEpoch()
	// Retain nonces for DirectoryAnswerNonceWindow + DirectoryTimestampMaxSkew
	// so backward NTP steps cannot allow a reused nonce inside the verifier window.
	if err := r.records.recordAnswerNonce(remote, epoch, key, nonce, api.DirectoryAnswerNonceWindow+api.DirectoryTimestampMaxSkew, now); err != nil {
		if errors.Is(err, errReusedCallerNonce) {
			return nil, invalidDirectoryRequest("%w", err)
		}
		return nil, err
	}
	signer, err := api.SignerFromLibp2pPrivKey(r.privKey)
	if err != nil {
		return nil, err
	}
	digest, err := api.ComputeRecordSetDigest(signedRecs)
	if err != nil {
		return nil, err
	}
	var revSeq uint64
	var revHash []byte
	if seq, h, ok := r.revocations.RevocationHeadForEpoch(epoch); ok && seq > 0 {
		revSeq = seq
		revHash = h[:]
	}
	ans := &api.SignedDirectoryAnswer{
		RouterPeerId:       r.Host.ID().String(),
		Key:                slices.Clone(key),
		CallerNonce:        slices.Clone(nonce),
		Epoch:              epoch,
		RecordSetDigest:    digest[:],
		RevocationHeadSeq:  revSeq,
		RevocationHeadHash: slices.Clone(revHash),
		AnswerTime:         timestamppb.New(now),
	}
	if err := api.SignDirectoryAnswer(ans, signer); err != nil {
		return nil, err
	}
	return ans, nil
}

func fitProvidersWithinFrame(records []*api.PeerRecord) ([]*api.PeerRecord, bool) {
	const headroom = 1024 // space for SignedDirectoryAnswer + framing
	limitBytes := directoryMaxMessage - headroom
	if proto.Size(&api.DirectoryResponse{Providers: records}) <= limitBytes {
		return records, false
	}
	out := make([]*api.PeerRecord, 0, len(records))
	for _, rec := range records {
		cand := append(out, rec)
		if proto.Size(&api.DirectoryResponse{Providers: cand}) > limitBytes {
			return out, true
		}
		out = cand
	}
	return out, false
}

// directoryFindProviders answers who provides a key. When caller_nonce is set,
// the router answers strictly from its own local store (preventing O(K^2) fan-
// out, remote truncation masking, and transient-timeout equivocation).
func (r *Router) directoryFindProviders(ctx context.Context, remote peer.ID, q *api.DirectoryFindProviders) (*api.DirectoryResponse, error) {
	if err := api.ValidateDirectoryKey(q.GetKey()); err != nil {
		return nil, invalidDirectoryRequest("%w", err)
	}
	if err := r.validateQueryNonceAndEpoch(q.GetCallerNonce(), q.GetEpoch()); err != nil {
		return nil, err
	}
	if r.records == nil {
		return nil, errDirectoryNotUp
	}
	limit := int(q.GetLimit())
	if limit <= 0 {
		limit = directoryDefaultLimit
	}
	if limit > directoryMaxLimit {
		limit = directoryMaxLimit
	}
	var (
		records   []*api.PeerRecord
		truncated bool
		err       error
	)
	now := time.Now()
	if len(q.GetCallerNonce()) > 0 {
		local := r.records.providerEntries(q.GetKey(), now)
		records = r.freshRecords(local, limit)
		truncated = len(local) > limit
	} else {
		records, truncated, err = r.lookupProviders(ctx, remote, q.GetKey(), limit)
		if err != nil {
			return nil, err
		}
	}
	records, frameTruncated := fitProvidersWithinFrame(records)
	truncated = truncated || frameTruncated

	resp := &api.DirectoryResponse{Providers: records}
	if len(q.GetCallerNonce()) > 0 && !truncated {
		ans, signErr := r.signDirectoryAnswer(remote, q.GetKey(), q.GetCallerNonce(), records, now)
		if signErr != nil {
			return nil, signErr
		}
		resp.SignedAnswer = ans
	}
	return resp, nil
}

// lookupProviders is the lookup both find_providers and find_peer run.
// For a member it is this router's records and the routers' closest to
// the key, asked at once; a peer router asking is itself running such a
// lookup, and gets this router's records alone. A lookup that finds
// nothing re-reads the control plane's router list once and asks again:
// a router that joined since the last pass may hold the record.
func (r *Router) lookupProviders(ctx context.Context, remote peer.ID, key []byte, limit int) ([]*api.PeerRecord, bool, error) {
	return r.lookupProvidersWithOpts(ctx, remote, key, limit, true)
}

func (r *Router) lookupProvidersWithOpts(ctx context.Context, remote peer.ID, key []byte, limit int, allowRefederate bool) ([]*api.PeerRecord, bool, error) {
	if r.records == nil {
		return nil, false, errDirectoryNotUp
	}
	if r.isAuthenticatedPeerRouter(remote) {
		local := r.records.providerEntries(key, time.Now())
		return r.freshRecords(local, limit), len(local) > limit, nil
	}
	r.ensureFederated(ctx)
	found, remoteTrunc := r.findProviders(ctx, key, limit)
	if len(found) == 0 && allowRefederate && r.refederateIfStale() {
		found, remoteTrunc = r.findProviders(ctx, key, limit)
	}
	if err := ctx.Err(); err != nil && len(found) == 0 {
		return nil, false, fmt.Errorf("lookup: %w", err)
	}
	return r.freshRecords(found, limit), remoteTrunc || len(found) > limit, nil
}

// findProviders merges this router's records under key with what the
// routers closest to it hold, each asked within directoryLookupTimeout.
// The second return value reports whether any remote peer returned at least
// limit records (indicating the result may be truncated).
func (r *Router) findProviders(ctx context.Context, key []byte, limit int) ([]providerEntry, bool) {
	req := &api.DirectoryRequest{Request: &api.DirectoryRequest_FindProviders{FindProviders: &api.DirectoryFindProviders{Key: key, Limit: uint32(limit)}}}
	data, err := proto.Marshal(req)
	if err != nil {
		logger.Errorw("[Directory] Lookup not encoded", "error", err)
		return r.records.providerEntries(key, time.Now()), false
	}
	targets := r.closestRouters(key)
	type peerAnswer struct {
		entries   []providerEntry
		truncated bool
	}
	answers := make(chan peerAnswer, len(targets))
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(target peer.ID) {
			defer wg.Done()
			askCtx, cancel := context.WithTimeout(ctx, directoryLookupTimeout)
			defer cancel()
			resp, err := r.sendDirectory(askCtx, target, data)
			if err != nil {
				directoryLookupsTotal.WithLabelValues(directoryResultError).Inc()
				logger.Warnw("[Directory] Router did not answer a lookup", "router_peer_id", target.String(), "error", err)
				return
			}
			directoryLookupsTotal.WithLabelValues(directoryResultOK).Inc()
			var entries []providerEntry
			for _, rec := range resp.GetProviders() {
				entry, err := providerEntryOfRecord(rec)
				if err != nil {
					logger.Warnw("[Directory] Dropping invalid provider record", "provider_peer_id", rec.GetPeerId(), "router_peer_id", target.String(), "error", err)
					continue
				}
				entries = append(entries, entry)
			}
			answers <- peerAnswer{entries: entries, truncated: limit > 0 && len(resp.GetProviders()) >= limit}
		}(target)
	}
	wg.Wait()
	close(answers)

	now := time.Now()
	stratified := r.isStratifiedMode()
	merged := r.records.providerEntries(key, now)
	index := map[peer.ID]int{}
	for i, entry := range merged {
		index[entry.info.ID] = i
	}
	anyTruncated := false
	for ans := range answers {
		anyTruncated = anyTruncated || ans.truncated
		for _, entry := range ans.entries {
			if r.IsPeerBanned(entry.info.ID) {
				continue
			}
			if stratified || entry.signed != nil {
				sr := entry.signed
				if sr == nil {
					continue
				}
				if _, _, err := r.verifySignedProviderRecord(sr, key, entry.info.ID, sr.GetService(), sr.GetAddrs(), sr.GetIngress(), now); err != nil {
					logger.Warnf("[Directory] Dropping unverified signed provider record %s: %v", entry.info.ID, err)
					continue
				}
				if r.records.isSupersededByTombstone(key, entry.info.ID, sr.GetEpoch(), sr.GetSeqNo(), now) {
					continue
				}
			}
			if entry.documents != nil {
				if !r.records.docsCurrent(entry.info.ID, entry.documents, entry.docSignTime, now) {
					logger.Debugf("[Directory] Dropping stale remote ingress documents for %s during lookup merge", entry.info.ID)
					entry.documents = nil
					entry.docSignTime = time.Time{}
					entry.docExpireTime = time.Time{}
				} else if entry.signed != nil {
					if err := r.requireSignedRecordIngressDocuments(entry.signed, entry.info.ID, now); err != nil {
						logger.Debugf("[Directory] Dropping remote ingress documents for %s: current policy denies signed record ingress documents (%v)", entry.info.ID, err)
						entry.documents = nil
						entry.docSignTime = time.Time{}
						entry.docExpireTime = time.Time{}
					}
				} else if _, hasCred := r.credentials.Load(entry.info.ID); hasCred {
					if err := r.requireIngressDocuments(entry.info.ID); err != nil {
						logger.Debugf("[Directory] Dropping remote ingress documents for %s: current policy denies ingress documents (%v)", entry.info.ID, err)
						entry.documents = nil
						entry.docSignTime = time.Time{}
						entry.docExpireTime = time.Time{}
					}
				}
			}
			i, seen := index[entry.info.ID]
			if !seen {
				index[entry.info.ID] = len(merged)
				merged = append(merged, entry)
				continue
			}
			if entry.signed != nil {
				if merged[i].signed == nil ||
					entry.signed.GetEpoch() > merged[i].signed.GetEpoch() ||
					(entry.signed.GetEpoch() == merged[i].signed.GetEpoch() && entry.signed.GetSeqNo() > merged[i].signed.GetSeqNo()) {
					merged[i] = entry
				}
				continue
			}
			if merged[i].signed != nil {
				// Never mix unsigned addresses into a verified signed record.
				continue
			}
			addrs, omitted := mergeAddrs(merged[i].info.Addrs, entry.info.Addrs)
			merged[i].info.Addrs = addrs
			if omitted > 0 {
				logger.Warnw("[Directory] Provider has more addresses on the routers asked than a lookup returns; extra addresses left out", "provider_peer_id", entry.info.ID.String(), "max", api.DirectoryMaxAddrs, "omitted", omitted)
			}
			if merged[i].ingress == nil && entry.ingress != nil {
				merged[i].ingress = entry.ingress
			}
			if entry.documents != nil && (merged[i].documents == nil || entry.docSignTime.After(merged[i].docSignTime)) {
				merged[i].documents = entry.documents
				merged[i].docSignTime = entry.docSignTime
				merged[i].docExpireTime = entry.docExpireTime
			}
		}
	}
	return merged, anyTruncated
}

// mergeAddrs adds to have the addresses of more that it lacks, up to
// DirectoryMaxAddrs in all, so a merged record is no larger than one that
// a provide accepts. It returns how many addresses it left out.
func mergeAddrs(have, more []multiaddr.Multiaddr) ([]multiaddr.Multiaddr, int) {
	omitted := 0
	for _, a := range more {
		if containsAddr(have, a) {
			continue
		}
		if len(have) >= api.DirectoryMaxAddrs {
			omitted++
			continue
		}
		have = append(have, a)
	}
	return have, omitted
}

// freshRecords renders up to limit providers. Signed records retain their exact
// provider-signed addresses (preventing address stripping or injection); legacy
// unsigned records prefer peerstore addresses when the provider is connected.
func (r *Router) freshRecords(entries []providerEntry, limit int) []*api.PeerRecord {
	records := make([]*api.PeerRecord, 0, min(limit, len(entries)))
	for _, entry := range entries {
		if len(records) >= limit {
			break
		}
		if r.IsPeerBanned(entry.info.ID) {
			continue
		}
		if entry.signed != nil {
			records = append(records, &api.PeerRecord{
				PeerId:       entry.signed.GetProviderPeerId(),
				Addrs:        slices.Clone(entry.signed.GetAddrs()),
				Ingress:      cloneServiceIngress(entry.signed.GetIngress()),
				Documents:    api.CloneSignedIngressDocuments(entry.documents),
				SignedRecord: cloneSignedProviderRecord(entry.signed),
			})
			continue
		}
		if r.isPeerAuthenticated(entry.info.ID) && r.Host.Network().Connectedness(entry.info.ID) == network.Connected {
			if addrs := r.Host.Peerstore().Addrs(entry.info.ID); len(addrs) > 0 {
				entry.info.Addrs = addrs
			}
		}
		rec := peerRecord(entry.info)
		rec.Ingress = cloneServiceIngress(entry.ingress)
		rec.Documents = api.CloneSignedIngressDocuments(entry.documents)
		records = append(records, rec)
	}
	return frameRecords(records)
}

// frameRecords returns the records that fit one frame of the directory
// protocol, in their order. It logs and counts the records it leaves out.
func frameRecords(records []*api.PeerRecord) []*api.PeerRecord {
	kept, omitted := fitRecords(records, directoryMaxMessage)
	if len(omitted) == 0 {
		return kept
	}
	directoryRecordsOmittedTotal.Add(float64(len(omitted)))
	providers := make([]string, len(omitted))
	for i, rec := range omitted {
		providers[i] = rec.GetPeerId()
	}
	logger.Warnw("[Directory] Records left out of an answer that did not fit the frame", "frame_bytes", directoryMaxMessage, "kept", len(kept), "omitted", len(omitted), "providers", providers)
	return kept
}

// fitRecords splits records into those whose encoded DirectoryResponse is
// at most budget bytes and those it leaves out. Both keep the order of
// records. A record that is at most an even share of the budget is always
// kept, so a large record cannot take the room of a small one. The room
// that is left goes to the larger records, the smallest first.
func fitRecords(records []*api.PeerRecord, budget int) (kept, omitted []*api.PeerRecord) {
	if len(records) == 0 {
		return nil, nil
	}
	share := budget / len(records)
	sizes := make([]int, len(records))
	fits := make([]bool, len(records))
	var larger []int
	used := 0
	for i, rec := range records {
		sizes[i] = answerBytes(rec)
		if sizes[i] > share {
			larger = append(larger, i)
			continue
		}
		fits[i] = true
		used += sizes[i]
	}
	slices.SortStableFunc(larger, func(a, b int) int { return cmp.Compare(sizes[a], sizes[b]) })
	for _, i := range larger {
		if used+sizes[i] > budget {
			break
		}
		fits[i] = true
		used += sizes[i]
	}
	for i, rec := range records {
		if fits[i] {
			kept = append(kept, rec)
		} else {
			omitted = append(omitted, rec)
		}
	}
	return kept, omitted
}

// answerBytes is what one record adds to an encoded DirectoryResponse. The
// sizes of the records add up to the size of the answer.
func answerBytes(rec *api.PeerRecord) int {
	return proto.Size(&api.DirectoryResponse{Providers: []*api.PeerRecord{rec}})
}

// providerEntryOfRecord parses a record another router answered with.
func providerEntryOfRecord(rec *api.PeerRecord) (providerEntry, error) {
	p, err := peer.Decode(rec.GetPeerId())
	if err != nil {
		return providerEntry{}, err
	}
	rawAddrs := rec.GetAddrs()
	if sr := rec.GetSignedRecord(); sr != nil {
		rawAddrs = sr.GetAddrs()
	}
	addrs, err := recordAddrs(p, rawAddrs)
	if err != nil {
		return providerEntry{}, err
	}
	if err := api.ValidatePeerRecordIngress(rec.GetIngress()); err != nil {
		return providerEntry{}, err
	}
	var docs *api.SignedIngressDocuments
	var docSignTime, docExpireTime time.Time
	if rec.GetDocuments() != nil {
		bundle, err := api.VerifySignedIngressDocuments(p, rec.GetDocuments(), time.Now())
		if err != nil {
			logger.Warnw("[Directory] Dropping invalid or expired ingress documents on peer record", "peer_id", p.String(), "error", err)
		} else {
			docs = api.CloneSignedIngressDocuments(rec.GetDocuments())
			docSignTime = bundle.GetSignTime().AsTime()
			docExpireTime = bundle.GetExpireTime().AsTime()
		}
	}
	return providerEntry{
		info:          peer.AddrInfo{ID: p, Addrs: addrs},
		ingress:       cloneServiceIngress(rec.GetIngress()),
		signed:        cloneSignedProviderRecord(rec.GetSignedRecord()),
		documents:     docs,
		docSignTime:   docSignTime,
		docExpireTime: docExpireTime,
	}, nil
}

func containsAddr(addrs []multiaddr.Multiaddr, a multiaddr.Multiaddr) bool {
	for _, b := range addrs {
		if b.Equal(a) {
			return true
		}
	}
	return false
}

// directoryFindPeer answers where a peer is reached: from this router's
// own peerstore for a member attached here (in legacy unsigned mode), or from
// the record the member announced under its peer key. A peer whose addresses do
// not fit one frame is not found.
func (r *Router) directoryFindPeer(ctx context.Context, remote peer.ID, q *api.DirectoryFindPeer) (*api.DirectoryResponse, error) {
	p, err := peer.Decode(q.GetPeerId())
	if err != nil {
		return nil, invalidDirectoryRequest("peer_id: %w", err)
	}
	if r.IsPeerBanned(p) {
		return &api.DirectoryResponse{}, nil
	}
	if err := r.validateQueryNonceAndEpoch(q.GetCallerNonce(), q.GetEpoch()); err != nil {
		return nil, err
	}
	if !r.isStratifiedMode() && len(q.GetCallerNonce()) == 0 && r.isPeerAuthenticated(p) && r.Host.Network().Connectedness(p) == network.Connected {
		if addrs := r.Host.Peerstore().Addrs(p); len(addrs) > 0 {
			rec := peerRecord(peer.AddrInfo{ID: p, Addrs: addrs})
			if r.records != nil {
				now := time.Now()
				bestDocs, bestSignTime := r.records.peerDocumentsWithMeta(p, now)
				// In multi-router meshes, the member may have announced or rotated
				// documents on another router that is closer to PeerKey(p). Merge
				// with K closest routers so we return the newest signed bundle.
				if !r.isAuthenticatedPeerRouter(remote) && len(r.closestRouters(api.PeerKey(p))) > 0 {
					foundEntries, _ := r.findProviders(ctx, api.PeerKey(p), directoryMaxLimit)
					for _, entry := range foundEntries {
						if entry.info.ID == p && entry.documents != nil &&
							r.records.docsCurrent(p, entry.documents, entry.docSignTime, now) &&
							(bestDocs == nil || entry.docSignTime.After(bestSignTime)) {
							bestDocs = api.CloneSignedIngressDocuments(entry.documents)
							bestSignTime = entry.docSignTime
						}
					}
				}
				rec.Documents = bestDocs
			}
			records := frameRecords([]*api.PeerRecord{rec})
			if len(records) == 0 {
				return &api.DirectoryResponse{}, nil
			}
			return &api.DirectoryResponse{Peer: records[0]}, nil
		}
	}
	peerKey := api.PeerKey(p)
	if r.records == nil {
		return nil, errDirectoryNotUp
	}
	var (
		records   []*api.PeerRecord
		truncated bool
	)
	now := time.Now()
	if len(q.GetCallerNonce()) > 0 {
		local := r.records.providerEntries(peerKey, now)
		records = r.freshRecords(local, 1)
		truncated = len(local) > 1
	} else {
		var lErr error
		records, _, lErr = r.lookupProviders(ctx, remote, peerKey, 1)
		if lErr != nil {
			return nil, lErr
		}
	}
	var matched *api.PeerRecord
	for _, rec := range records {
		if recPID, decErr := peer.Decode(rec.GetPeerId()); decErr == nil && recPID == p {
			matched = rec
			break
		}
	}
	resp := &api.DirectoryResponse{Peer: matched}
	if len(q.GetCallerNonce()) > 0 && !truncated {
		var ansRecs []*api.PeerRecord
		if matched != nil {
			ansRecs = []*api.PeerRecord{matched}
		}
		ans, signErr := r.signDirectoryAnswer(remote, peerKey, q.GetCallerNonce(), ansRecs, now)
		if signErr != nil {
			return nil, signErr
		}
		resp.SignedAnswer = ans
	}
	return resp, nil
}

// peerRecord renders a peer and its addresses, each with the peer suffix.
func peerRecord(info peer.AddrInfo) *api.PeerRecord {
	rec := &api.PeerRecord{PeerId: info.ID.String()}
	for _, a := range info.Addrs {
		if _, p := peer.SplitAddr(a); p == "" {
			a = a.Encapsulate(multiaddr.StringCast("/p2p/" + info.ID.String()))
		}
		rec.Addrs = append(rec.Addrs, a.String())
	}
	return rec
}
