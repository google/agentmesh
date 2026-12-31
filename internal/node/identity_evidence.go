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
	stdcrypto "crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func marshalPublicKeySPKI(key stdcrypto.PublicKey) ([]byte, error) {
	if api.IsNilInterfaceOrValue(key) {
		return nil, fmt.Errorf("public key is nil")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal public key SPKI: %w", err)
	}
	return der, nil
}

func trustedControlPlaneKeySPKIs(opts identity.ScopedVerifyOptions) ([][]byte, error) {
	raw := make([][]byte, 0, len(opts.TrustedLegacy)+len(opts.TrustedTier0)+len(opts.IntermediateCerts))
	if len(opts.TrustedTier0) > 0 {
		for _, k := range opts.TrustedTier0 {
			der, err := marshalPublicKeySPKI(k)
			if err != nil {
				return nil, err
			}
			raw = append(raw, der)
		}
		partitionActive := len(opts.PartitionCertChain) > 0 &&
			api.VerifyPartitionSubEpochCertChain(opts.PartitionCertChain, opts.PartitionRoster, opts.PartitionBaseEpoch, opts.PartitionBaseSalt, opts.PartitionSettings, opts.PartitionAnchorTime, opts.Now) == nil
		for id, cert := range opts.IntermediateCerts {
			if cert == nil || cert.GetKeyId() != id {
				continue
			}
			parts, dErr := api.DecodeRootKeyID(id)
			if dErr != nil {
				continue
			}
			if parts.Class != api.RootKeyClassTier1WorkloadCell &&
				(parts.Class != api.RootKeyClassTier1PartitionCell || !partitionActive) {
				continue
			}
			if opts.IsIntermediateRevoked != nil && opts.IsIntermediateRevoked(id) {
				continue
			}
			if err := api.VerifyIntermediateIssuerCert(cert, opts.TrustedTier0, opts.Now); err != nil {
				continue
			}
			pub, err := api.ParseSigningPublicKey(cert.GetAlgorithm(), cert.GetPublicKey())
			if err != nil {
				continue
			}
			der, err := marshalPublicKeySPKI(pub)
			if err != nil {
				return nil, err
			}
			raw = append(raw, der)
		}
	} else {
		for _, k := range opts.TrustedLegacy {
			der, err := marshalPublicKeySPKI(k)
			if err != nil {
				return nil, err
			}
			raw = append(raw, der)
		}
	}
	sort.Slice(raw, func(i, j int) bool {
		return bytes.Compare(raw[i], raw[j]) < 0
	})
	dedup := make([][]byte, 0, len(raw))
	for _, der := range raw {
		if len(dedup) > 0 && bytes.Equal(dedup[len(dedup)-1], der) {
			continue
		}
		dedup = append(dedup, der)
	}
	return dedup, nil
}

func spkiSetContains(spkis [][]byte, target []byte) bool {
	for _, s := range spkis {
		if bytes.Equal(s, target) {
			return true
		}
	}
	return false
}

func (n *AgentMeshNode) stillTrustsKeySPKI(selectedSPKI []byte, now time.Time) bool {
	spkis, err := trustedControlPlaneKeySPKIs(n.scopedVerifyOptions(now))
	if err != nil {
		return false
	}
	return spkiSetContains(spkis, selectedSPKI)
}

func requireIdentityEvidenceTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fromTrustedTransport(r) {
			writeEvidenceError(w, http.StatusForbidden, "Strong transport required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireOperatorCustodyTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fromOperatorSocket(r) && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) {
			writeEvidenceError(w, http.StatusForbidden, "Operator custody socket or verified mTLS required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeEvidenceProtoJSON(w http.ResponseWriter, status int, value proto.Message) {
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(value)
	if err != nil {
		logger.Errorw("[IdentityEvidence] Failed to encode response", "error", err)
		writeEvidenceError(w, http.StatusInternalServerError, "Failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		logger.Errorw("[IdentityEvidence] Failed to write response", "error", err)
	}
}

func writeEvidenceError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, message, status)
}

func handleIdentityEvidenceNotFound(w http.ResponseWriter, _ *http.Request) {
	writeEvidenceError(w, http.StatusNotFound, "Not found")
}

var errLocalIdentityRevoked = errors.New("local identity is revoked")

func handleIdentityEvidence(n *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeEvidenceError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if n == nil || n.Host == nil {
		writeEvidenceError(w, http.StatusServiceUnavailable, "Node is unavailable")
		return
	}
	if n.peerIsRevoked(n.Host.ID()) {
		writeEvidenceError(w, http.StatusForbidden, "Local identity is revoked")
		return
	}
	response, err := n.buildIdentityEvidence(time.Now().UTC())
	if err != nil {
		if errors.Is(err, errLocalIdentityRevoked) {
			writeEvidenceError(w, http.StatusForbidden, "Local identity is revoked")
			return
		}
		logger.Warnw("[IdentityEvidence] Local identity unavailable", "peer_id", n.Host.ID().String(), "error", err)
		writeEvidenceError(w, http.StatusServiceUnavailable, "Identity evidence unavailable")
		return
	}
	writeEvidenceProtoJSON(w, http.StatusOK, response)
}

func handlePeerEvidence(n *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeEvidenceError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if n == nil || n.Host == nil {
		writeEvidenceError(w, http.StatusServiceUnavailable, "Node is unavailable")
		return
	}
	const prefix = "/mesh/peer/"
	remainder := strings.TrimPrefix(r.URL.Path, prefix)
	parts := strings.Split(remainder, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "evidence" {
		writeEvidenceError(w, http.StatusNotFound, "Not found")
		return
	}
	requestedPeer, err := peer.Decode(parts[0])
	if err != nil || requestedPeer.String() != parts[0] {
		writeEvidenceError(w, http.StatusBadRequest, "Invalid peer ID")
		return
	}
	if n.peerIsRevoked(requestedPeer) {
		writeEvidenceError(w, http.StatusForbidden, "Peer is revoked")
		return
	}

	observation, err := n.fetchPeerBiscuitEvidence(r.Context(), requestedPeer)
	if err != nil {
		logger.Warnw("[IdentityEvidence] Peer evidence fetch failed", "peer_id", requestedPeer.String(), "error", err)
		writeEvidenceError(w, http.StatusBadGateway, "Failed to fetch peer evidence")
		return
	}
	response, err := n.buildPeerEvidence(requestedPeer, observation, time.Now().UTC())
	if err != nil {
		logger.Warnw("[IdentityEvidence] Peer evidence verification failed", "peer_id", requestedPeer.String(), "error", err)
		writeEvidenceError(w, http.StatusUnprocessableEntity, "Peer evidence is unverifiable")
		return
	}
	writeEvidenceProtoJSON(w, http.StatusOK, response)
}

func trustedControlPlaneKeysUnavailable(err error, spkis [][]byte) error {
	if err != nil {
		return fmt.Errorf("trusted control-plane keys unavailable: %w", err)
	}
	if len(spkis) == 0 {
		return fmt.Errorf("trusted control-plane keys unavailable")
	}
	return nil
}

func (n *AgentMeshNode) buildIdentityEvidence(checkedAt time.Time) (*api.IdentityEvidenceResponse, error) {
	if n == nil || n.Host == nil || n.Store == nil {
		return nil, fmt.Errorf("node identity store is unavailable")
	}
	biscuitBytes := n.GetSealedIdentity()
	if len(biscuitBytes) == 0 {
		return nil, fmt.Errorf("node is not enrolled")
	}
	opts := n.scopedVerifyOptions(checkedAt)
	keySPKIs, err := trustedControlPlaneKeySPKIs(opts)
	if unavailable := trustedControlPlaneKeysUnavailable(err, keySPKIs); unavailable != nil {
		return nil, unavailable
	}
	verified, err := identity.InspectVerifiedBiscuitWithScope(biscuitBytes, n.BiscuitTimeout, opts)
	if err != nil {
		return nil, err
	}
	b := verified.Biscuit
	if err := identity.RequireAuthorityBinding(b, n.Host.ID()); err != nil {
		return nil, err
	}
	selectedKey := verified.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(selectedKey) {
		selectedKey = verified.VerifyingKey
	}
	selectedSPKI, err := marshalPublicKeySPKI(selectedKey)
	if err != nil {
		return nil, err
	}
	if !spkiSetContains(keySPKIs, selectedSPKI) {
		return nil, fmt.Errorf("selected verification key is not in the trusted snapshot")
	}
	claims, err := extractBiscuitClaims(b, selectedKey, verified.Tier1Scope, n.BiscuitTimeout, checkedAt)
	if err != nil {
		return nil, err
	}
	effectiveExp := claims.Expiration
	if !verified.Expiration.IsZero() && verified.Expiration.Before(effectiveExp) {
		effectiveExp = verified.Expiration.UTC()
	}
	postNow := time.Now().UTC()
	if postNow.Before(checkedAt) {
		postNow = checkedAt
	}
	claimsPID, decErr := peer.Decode(claims.PeerID)
	if decErr != nil || claimsPID != n.Host.ID() || !n.stillTrustsKeySPKI(selectedSPKI, postNow) {
		return nil, fmt.Errorf("local peer binding or trust state changed during verification")
	}
	if n.peerIsRevoked(n.Host.ID()) || n.IsBiscuitRevoked(b) || n.checkClaimsNotRevoked(verified, postNow) != nil {
		return nil, errLocalIdentityRevoked
	}
	controlPlaneURL, err := n.Store.LoadControlPlaneURL()
	if err != nil {
		return nil, fmt.Errorf("control-plane URL unavailable: %w", err)
	}
	keyEvidence := make([][]byte, 0, len(keySPKIs))
	for _, der := range keySPKIs {
		keyEvidence = append(keyEvidence, slices.Clone(der))
	}
	return &api.IdentityEvidenceResponse{
		PeerId:                  n.Host.ID().String(),
		Biscuit:                 append([]byte(nil), biscuitBytes...),
		BiscuitExpireTime:       timestamppb.New(effectiveExp),
		ControlPlaneUrl:         controlPlaneURL,
		TrustedControlPlaneKeys: keyEvidence,
		CheckTime:               timestamppb.New(checkedAt),
	}, nil
}

func (n *AgentMeshNode) buildPeerEvidence(requested peer.ID, observation peerBiscuitObservation, checkedAt time.Time) (*api.PeerEvidenceResponse, error) {
	if requested == "" || observation.ConnectionPeer == "" || requested != observation.ConnectionPeer {
		return nil, fmt.Errorf("requested and connection PeerIDs differ")
	}
	opts := n.scopedVerifyOptions(checkedAt)
	keySPKIs, err := trustedControlPlaneKeySPKIs(opts)
	if unavailable := trustedControlPlaneKeysUnavailable(err, keySPKIs); unavailable != nil {
		return nil, unavailable
	}
	verified, err := identity.InspectVerifiedBiscuitWithScope(observation.Biscuit, n.BiscuitTimeout, opts)
	if err != nil {
		return nil, err
	}
	b := verified.Biscuit
	if err := identity.RequireAuthorityBinding(b, observation.ConnectionPeer); err != nil {
		return nil, err
	}
	selectedKey := verified.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(selectedKey) {
		selectedKey = verified.VerifyingKey
	}
	selectedSPKI, err := marshalPublicKeySPKI(selectedKey)
	if err != nil {
		return nil, err
	}
	if !spkiSetContains(keySPKIs, selectedSPKI) {
		return nil, fmt.Errorf("selected verification key is not in the trusted snapshot")
	}
	claims, err := extractBiscuitClaims(b, selectedKey, verified.Tier1Scope, n.BiscuitTimeout, checkedAt)
	if err != nil {
		return nil, err
	}
	effectiveExp := claims.Expiration
	if !verified.Expiration.IsZero() && verified.Expiration.Before(effectiveExp) {
		effectiveExp = verified.Expiration.UTC()
	}
	postNow := time.Now().UTC()
	if postNow.Before(checkedAt) {
		postNow = checkedAt
	}
	claimsPID, decErr := peer.Decode(claims.PeerID)
	if decErr != nil || claimsPID != requested || n.peerIsRevoked(requested) || n.IsBiscuitRevoked(b) ||
		n.checkClaimsNotRevoked(verified, postNow) != nil ||
		!n.stillTrustsKeySPKI(selectedSPKI, postNow) {
		return nil, fmt.Errorf("peer binding, revocation, or trust state changed during verification")
	}

	revocationIDs := make([]string, 0, len(b.RevocationIds()))
	for _, id := range b.RevocationIds() {
		revocationIDs = append(revocationIDs, hex.EncodeToString(id))
	}
	return &api.PeerEvidenceResponse{
		PeerId:        requested.String(),
		Biscuit:       append([]byte(nil), observation.Biscuit...),
		VerifyingKey:  slices.Clone(selectedSPKI),
		Roles:         append([]string(nil), claims.Roles...),
		Labels:        claims.Labels,
		ExpireTime:    timestamppb.New(effectiveExp),
		RevocationIds: revocationIDs,
		CheckTime:     timestamppb.New(checkedAt),
		HwTier:        claims.HWTier,
		HwFamily:      claims.HWFamily,
		HwKeyHash:     slices.Clone(claims.HWKeyHash),
		TupleDigest:   slices.Clone(claims.TupleDigest),
		HwCapMask:     claims.HWCapMask,
	}, nil
}

// peerIsRevoked reports whether the peer is in the revocation cache, which is
// reconciled against the control plane's ban set by every SyncControlPlane
// and updated by MeshEvent_BANNED.
func (n *AgentMeshNode) peerIsRevoked(peerID peer.ID) bool {
	return n.revocations.IsPeerIDBanned(peerID)
}

type biscuitClaims struct {
	PeerID      string
	Roles       []string
	Labels      map[string]string
	Expiration  time.Time
	HWTier      api.HardwareTier
	HWFamily    string
	HWKeyHash   []byte
	TupleDigest []byte
	HWCapMask   uint64
}

func extractBiscuitClaims(b *biscuit.Biscuit, key stdcrypto.PublicKey, tier1Scope *api.IssuerScopeConstraints, timeout time.Duration, checkedAt time.Time) (biscuitClaims, error) {
	authorizer, err := identity.NewScopedAuthorizer(b, key, tier1Scope, timeout)
	if err != nil {
		return biscuitClaims{}, err
	}
	authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactTime,
		IDs:  []biscuit.Term{biscuit.Date(checkedAt)},
	}})
	authorizer.AddCheck(api.ControlPlaneStaticTimeCheck)
	authorizer.AddPolicy(api.AllowIfTruePolicy)
	if err := authorizer.Authorize(); err != nil {
		return biscuitClaims{}, err
	}

	peerIDs, err := queryStringFacts(authorizer, api.FactNode)
	if err != nil || len(peerIDs) != 1 {
		return biscuitClaims{}, fmt.Errorf("expected exactly one node fact")
	}
	roles, err := queryStringFacts(authorizer, api.FactRole)
	if err != nil {
		return biscuitClaims{}, err
	}
	labels, err := queryLabelFacts(authorizer)
	if err != nil {
		return biscuitClaims{}, err
	}
	expiration, err := queryExpiration(authorizer)
	if err != nil {
		return biscuitClaims{}, err
	}
	sort.Strings(roles)
	hwTier, hwFamily, hwKeyHash, tupleDigest, hwCapMask, err := queryHardwarePostureFacts(authorizer)
	if err != nil {
		return biscuitClaims{}, err
	}
	return biscuitClaims{
		PeerID:      peerIDs[0],
		Roles:       roles,
		Labels:      labels,
		Expiration:  expiration.UTC(),
		HWTier:      hwTier,
		HWFamily:    hwFamily,
		HWKeyHash:   hwKeyHash,
		TupleDigest: tupleDigest,
		HWCapMask:   hwCapMask,
	}, nil
}

func queryHardwarePostureFacts(authorizer biscuit.Authorizer) (api.HardwareTier, string, []byte, []byte, uint64, error) {
	var tier api.HardwareTier
	tierFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("r"), biscuit.Variable("n")}},
		Body: []biscuit.Predicate{{Name: api.FactHWTier, IDs: []biscuit.Term{biscuit.Variable("r"), biscuit.Variable("n")}}},
	})
	if err != nil {
		return 0, "", nil, nil, 0, err
	}
	var worstRank int64 = -1
	for _, f := range tierFacts {
		if len(f.IDs) != 2 {
			return 0, "", nil, nil, 0, fmt.Errorf("unexpected %s fact shape", api.FactHWTier)
		}
		rTerm, okR := f.IDs[0].(biscuit.Integer)
		nTerm, okN := f.IDs[1].(biscuit.String)
		if !okR || !okN {
			return 0, "", nil, nil, 0, fmt.Errorf("unexpected %s fact type", api.FactHWTier)
		}
		t, tErr := api.HardwareTierFromRank(int64(rTerm))
		if tErr != nil || api.HardwareTierName(t) != string(nTerm) {
			return 0, "", nil, nil, 0, fmt.Errorf("inconsistent %s(%d, %q)", api.FactHWTier, int64(rTerm), string(nTerm))
		}
		if int64(rTerm) > worstRank {
			worstRank = int64(rTerm)
			tier = t
		}
	}

	families, err := queryStringFacts(authorizer, api.FactHWFamily)
	if err != nil {
		return 0, "", nil, nil, 0, err
	}
	hwFamily := ""
	if len(families) > 0 {
		sort.Strings(families)
		hwFamily = families[0]
	}

	queryFirstBytes32 := func(factName string) ([]byte, error) {
		facts, qErr := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("b")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("b")}}},
		})
		if qErr != nil {
			return nil, qErr
		}
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if raw, ok := f.IDs[0].(biscuit.Bytes); ok && len(raw) == sha256.Size {
					return slices.Clone(raw), nil
				}
			}
		}
		return nil, nil
	}
	hwKeyHash, err := queryFirstBytes32(api.FactHWKeyHash)
	if err != nil {
		return 0, "", nil, nil, 0, err
	}
	tupleDigest, err := queryFirstBytes32(api.FactTupleDigest)
	if err != nil {
		return 0, "", nil, nil, 0, err
	}

	caps, err := queryStringFacts(authorizer, api.FactHWCap)
	if err != nil {
		return 0, "", nil, nil, 0, err
	}
	var capMask uint64
	for _, c := range caps {
		if bit, cErr := api.HardwareCapBitFromName(c); cErr == nil {
			capMask |= bit
		}
	}
	return tier, hwFamily, hwKeyHash, tupleDigest, capMask, nil
}

func queryStringFacts(authorizer biscuit.Authorizer, factName string) ([]string, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("v")}}},
	})
	if err != nil {
		return nil, err
	}
	values := make([]string, 0, len(facts))
	for _, fact := range facts {
		if len(fact.IDs) != 1 {
			return nil, fmt.Errorf("unexpected %s fact shape", factName)
		}
		value, ok := fact.IDs[0].(biscuit.String)
		if !ok {
			return nil, fmt.Errorf("unexpected %s fact type", factName)
		}
		values = append(values, string(value))
	}
	return values, nil
}

func queryLabelFacts(authorizer biscuit.Authorizer) (map[string]string, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	})
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(facts))
	for _, fact := range facts {
		if len(fact.IDs) != 2 {
			return nil, fmt.Errorf("unexpected label fact shape")
		}
		key, keyOK := fact.IDs[0].(biscuit.String)
		value, valueOK := fact.IDs[1].(biscuit.String)
		if !keyOK || !valueOK {
			return nil, fmt.Errorf("unexpected label fact type")
		}
		if previous, exists := labels[string(key)]; exists && previous != string(value) {
			return nil, fmt.Errorf("conflicting attested label %q", key)
		}
		labels[string(key)] = string(value)
	}
	return labels, nil
}

func queryClaimFacts(authorizer biscuit.Authorizer) (map[string][]string, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	})
	if err != nil {
		return nil, err
	}
	if len(facts) == 0 {
		return nil, nil
	}
	claims := make(map[string][]string)
	for _, fact := range facts {
		if len(fact.IDs) != 2 {
			return nil, fmt.Errorf("unexpected claim fact shape")
		}
		key, keyOK := fact.IDs[0].(biscuit.String)
		value, valueOK := fact.IDs[1].(biscuit.String)
		if !keyOK || !valueOK {
			return nil, fmt.Errorf("unexpected claim fact type")
		}
		claims[string(key)] = append(claims[string(key)], string(value))
	}
	return claims, nil
}

func queryExpiration(authorizer biscuit.Authorizer) (time.Time, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("t")}},
		Body: []biscuit.Predicate{{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Variable("t")}}},
	})
	if err != nil {
		return time.Time{}, err
	}
	if len(facts) != 1 || len(facts[0].IDs) != 1 {
		return time.Time{}, fmt.Errorf("expected exactly one expiration fact")
	}
	expiration, ok := facts[0].IDs[0].(biscuit.Date)
	if !ok {
		return time.Time{}, fmt.Errorf("unexpected expiration fact type")
	}
	return time.Time(expiration), nil
}
