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

package api

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// KademliaEpochSaltBytes is the required size of ControlPlaneInfoResponse.kademlia_epoch_salt.
	KademliaEpochSaltBytes = 32
	// MinDirectoryCallerNonceBytes and MaxDirectoryCallerNonceBytes bound caller_nonce
	// on FindProviders/FindPeer requests that ask for a SignedDirectoryAnswer.
	MinDirectoryCallerNonceBytes = 16
	MaxDirectoryCallerNonceBytes = 64
	// MaxRootKeyEpoch is the inclusive upper bound of the 16-bit root key epoch.
	MaxRootKeyEpoch uint64 = maxRootKeyEpoch
	// MaxOperatorDomainBytes bounds UTF-8 encoded RouterInfo.operator_domain.
	MaxOperatorDomainBytes = 128
	// DirectoryTimestampMaxSkew bounds allowed clock skew on live receipt and
	// directory answer timestamps (closing backdated/future-dated proof evasion).
	DirectoryTimestampMaxSkew = time.Minute
	// DirectoryAnswerNonceWindow bounds the window during which routers reject
	// reused (epoch, key, caller_nonce) tuples and EQUIVOCATION proofs compare
	// two answers sharing the same (epoch, key, caller_nonce).
	DirectoryAnswerNonceWindow = 2 * time.Minute

	controlPlaneInfoDomainTag          = "agentmesh:cp-info:v1\x00"
	vrfKeyPoPDomainTag                 = "agentmesh:vrf-pop:v1\x00"
	kadKeyDomainTag                    = "mesh:kad:v2:key\x00"
	kadRouterDomainTag                 = "mesh:kad:v2:router\x00"
	signedProviderRecordDomainTag      = "agentmesh:dir-provider:v1\x00"
	signedWithdrawalDomainTag          = "agentmesh:dir-withdrawal:v1\x00"
	placementReceiptDomainTag          = "agentmesh:dir-receipt:v1\x00"
	signedDirectoryAnswerDomainTag     = "agentmesh:dir-answer:v1\x00"
	eventWatermarkReceiptDomainTag     = "agentmesh:event-watermark:v1\x00"
	suppressionEvidenceDomainTag       = "agentmesh:suppression-evidence:v1\x00"
	partitionSubEpochCertDomainTag     = "agentmesh:partition-subepoch:v1\x00"
	partitionQuarantineNoticeDomainTag = "agentmesh:partition-quarantine:v1\x00"
	recordSetDigestDomainTag           = "agentmesh:dir-record-set:v1\x00"
	partitionVRFAlphaDomainTag         = "agentmesh:partition-vrf:v1\x00"
	partitionSubEpochSaltDomainTag     = "agentmesh:partition-salt:v1\x00"
)

// ErrNoSuppressionViolation indicates that SuppressionEvidence is well-formed
// or rejected because the accused router acted within the protocol (e.g. a
// valid SignedWithdrawal, ban, TTL expiry, or identical answers) — zero false
// positives.
var ErrNoSuppressionViolation = errors.New("no provable suppression violation")

// ValidateNetworkStratum checks that s is a known NetworkStratum enum value.
func ValidateNetworkStratum(s NetworkStratum) error {
	switch s {
	case NetworkStratum_NETWORK_STRATUM_UNSPECIFIED,
		NetworkStratum_NETWORK_STRATUM_0_CORE,
		NetworkStratum_NETWORK_STRATUM_1_EDGE,
		NetworkStratum_NETWORK_STRATUM_2_ENDPOINT:
		return nil
	default:
		return fmt.Errorf("unknown network stratum %d", s)
	}
}

// SignerFromLibp2pPrivKey converts an Ed25519 libp2p identity private key into
// a stdlib crypto.Signer suitable for canonical payload signing helpers.
// AgentMesh restricts libp2p peer identities to Ed25519 because libp2p only
// inlines public keys <= 42 bytes into peer.ID (P-256 SPKI DER is hashed and
// cannot be extracted offline from peer.ID).
func SignerFromLibp2pPrivKey(sk libp2pcrypto.PrivKey) (crypto.Signer, error) {
	if isNilInterfaceOrValue(sk) {
		return nil, errors.New("libp2p private key is nil")
	}
	std, err := libp2pcrypto.PrivKeyToStdKey(sk)
	if err != nil {
		return nil, fmt.Errorf("convert libp2p private key: %w", err)
	}
	switch k := std.(type) {
	case *ed25519.PrivateKey:
		if k == nil {
			return nil, errors.New("ed25519 private key pointer is nil")
		}
		if err := validateConcreteEd25519PrivateKey(*k); err != nil {
			return nil, err
		}
		return *k, nil
	case ed25519.PrivateKey:
		if err := validateConcreteEd25519PrivateKey(k); err != nil {
			return nil, err
		}
		return k, nil
	default:
		return nil, fmt.Errorf("unsupported libp2p identity private key type %T (only Ed25519 is supported)", std)
	}
}

// PublicKeyFromPeerID extracts and validates the canonical Ed25519 public key
// embedded in an inline libp2p peer.ID.
func PublicKeyFromPeerID(pid peer.ID) (crypto.PublicKey, error) {
	if pid == "" {
		return nil, errors.New("peer ID is empty")
	}
	lp, err := pid.ExtractPublicKey()
	if err != nil {
		return nil, fmt.Errorf("extract public key for peer %s: %w", pid, err)
	}
	std, err := libp2pcrypto.PubKeyToStdKey(lp)
	if err != nil {
		return nil, fmt.Errorf("convert public key for peer %s: %w", pid, err)
	}
	switch k := std.(type) {
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return nil, err
		}
		return ed25519.PublicKey(slices.Clone(k)), nil
	case *ed25519.PublicKey:
		if k == nil {
			return nil, errors.New("ed25519 public key pointer is nil")
		}
		if err := validateEd25519PublicKey(*k); err != nil {
			return nil, err
		}
		return ed25519.PublicKey(slices.Clone(*k)), nil
	default:
		return nil, fmt.Errorf("unsupported peer public key type %T (only Ed25519 is supported)", std)
	}
}

func resolvePeerPublicKey(pid peer.ID, explicit crypto.PublicKey) (crypto.PublicKey, error) {
	if isNilInterfaceOrValue(explicit) {
		return PublicKeyFromPeerID(pid)
	}
	var (
		lp  libp2pcrypto.PubKey
		err error
	)
	switch k := explicit.(type) {
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return nil, fmt.Errorf("invalid explicit ed25519 public key for %s: %w", pid, err)
		}
		lp, err = libp2pcrypto.UnmarshalEd25519PublicKey(k)
	case *ed25519.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("nil explicit ed25519 public key for %s", pid)
		}
		if err := validateEd25519PublicKey(*k); err != nil {
			return nil, fmt.Errorf("invalid explicit ed25519 public key for %s: %w", pid, err)
		}
		lp, err = libp2pcrypto.UnmarshalEd25519PublicKey(*k)
	default:
		return nil, fmt.Errorf("unsupported explicit peer public key type %T for %s (only Ed25519 is supported)", explicit, pid)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid explicit public key for %s: %w", pid, err)
	}
	derived, err := peer.IDFromPublicKey(lp)
	if err != nil || derived != pid {
		return nil, fmt.Errorf("explicit public key does not match peer ID %s", pid)
	}
	return explicit, nil
}

// VRFKeyPoPPayload returns the domain-separated payload signed by a router's
// P-256 ECVRF private key to prove possession when binding vrfPub33 to pid.
func VRFKeyPoPPayload(pid peer.ID, vrfPub33 []byte) ([]byte, error) {
	if pid == "" {
		return nil, errors.New("peer ID is empty")
	}
	if _, err := ECVRFParsePublicKey(vrfPub33); err != nil {
		return nil, err
	}
	ps := pid.String()
	out := make([]byte, 0, len(vrfKeyPoPDomainTag)+len(ps)+len(vrfPub33))
	out = append(out, vrfKeyPoPDomainTag...)
	out = append(out, ps...)
	out = append(out, vrfPub33...)
	return out, nil
}

// SignVRFKeyPoP signs the canonical low-S P-256 proof-of-possession binding
// vrfPriv's compressed public key to pid.
func SignVRFKeyPoP(pid peer.ID, vrfPriv *ecdsa.PrivateKey) ([]byte, error) {
	if vrfPriv == nil {
		return nil, errors.New("vrf private key is nil")
	}
	pub33, err := ECVRFEncodePublicKey(&vrfPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	payload, err := VRFKeyPoPPayload(pid, pub33)
	if err != nil {
		return nil, err
	}
	return signCanonicalPayload(vrfPriv, payload)
}

// VerifyVRFKeyPoP verifies that sig is a canonical low-S P-256 signature by
// vrfPub33 over VRFKeyPoPPayload(pid, vrfPub33).
func VerifyVRFKeyPoP(pid peer.ID, vrfPub33, sig []byte) error {
	pub, err := ECVRFParsePublicKey(vrfPub33)
	if err != nil {
		return err
	}
	payload, err := VRFKeyPoPPayload(pid, vrfPub33)
	if err != nil {
		return err
	}
	return verifyCanonicalPayload(pub, payload, sig)
}

func decodeCanonicalPeerID(raw, label string) (peer.ID, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%s peer_id is empty or padded", label)
	}
	pid, err := peer.Decode(raw)
	if err != nil {
		return "", fmt.Errorf("%s invalid peer_id: %w", label, err)
	}
	if pid.String() != raw {
		return "", fmt.Errorf("%s peer_id is not canonical", label)
	}
	return pid, nil
}

func checkSignerMatchesPeerID(signer crypto.Signer, pid peer.ID) error {
	if isNilInterfaceOrValue(signer) {
		return errors.New("signing key is nil")
	}
	_, err := resolvePeerPublicKey(pid, signer.Public())
	return err
}

func marshalTaggedProto(domainTag string, msg proto.Message) ([]byte, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(domainTag)+len(raw))
	out = append(out, domainTag...)
	out = append(out, raw...)
	return out, nil
}

// ControlPlaneInfoPayload returns the domain-separated deterministic payload
// covered by ControlPlaneInfoResponse.signature (field 11). Only signature
// (field 11) and post-sign transparency_receipt (field 15) are cleared.
func ControlPlaneInfoPayload(resp *ControlPlaneInfoResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("control plane info response is nil")
	}
	clone := proto.Clone(resp).(*ControlPlaneInfoResponse)
	clone.Signature = nil
	clone.TransparencyReceipt = nil
	return marshalTaggedProto(controlPlaneInfoDomainTag, clone)
}

func validateControlPlaneInfoEntries(resp *ControlPlaneInfoResponse) error {
	if resp.GetQuorumEpoch() > maxRootKeyEpoch {
		return fmt.Errorf("quorum_epoch %d exceeds 16-bit root key epoch limit %d", resp.GetQuorumEpoch(), maxRootKeyEpoch)
	}
	if salt := resp.GetKademliaEpochSalt(); len(salt) != 0 && len(salt) != KademliaEpochSaltBytes {
		return fmt.Errorf("kademlia_epoch_salt must be %d bytes when set (got %d)", KademliaEpochSaltBytes, len(salt))
	}
	if h := resp.GetRevocationHeadHash(); len(h) != 0 && len(h) != sha256.Size {
		return fmt.Errorf("revocation_head_hash must be 32 bytes when set (got %d)", len(h))
	}
	if resp.GetRevocationHeadSeq() > 0 && len(resp.GetRevocationHeadHash()) != sha256.Size {
		return errors.New("revocation_head_seq > 0 requires 32-byte revocation_head_hash")
	}
	if resp.GetRevocationHeadSeq() == 0 && len(resp.GetRevocationHeadHash()) != 0 {
		return errors.New("revocation_head_hash must be empty when revocation_head_seq == 0")
	}
	seenPeers := make(map[string]bool, len(resp.GetRouters()))
	for i, ri := range resp.GetRouters() {
		if ri == nil {
			return fmt.Errorf("routers[%d] is nil", i)
		}
		pid, err := decodeCanonicalPeerID(ri.GetPeerId(), fmt.Sprintf("routers[%d]", i))
		if err != nil {
			return err
		}
		if seenPeers[pid.String()] {
			return fmt.Errorf("routers contains duplicate peer_id %s", pid)
		}
		seenPeers[pid.String()] = true
		if err := ValidateNetworkStratum(ri.GetStratum()); err != nil {
			return fmt.Errorf("routers[%d]: %w", i, err)
		}
		if op := ri.GetOperatorDomain(); !utf8.ValidString(op) || len(op) > MaxOperatorDomainBytes || strings.TrimSpace(op) != op {
			return fmt.Errorf("routers[%d] (%s) has invalid operator_domain", i, pid)
		}
		if ri.GetStratum() == NetworkStratum_NETWORK_STRATUM_0_CORE && strings.TrimSpace(ri.GetIngressUrl()) != "" {
			return fmt.Errorf("routers[%d] (%s) is Stratum-0 core but advertises ingress_url", i, pid)
		}
		if vrf := ri.GetVrfPublicKeyP256(); len(vrf) != 0 {
			if _, err := ECVRFParsePublicKey(vrf); err != nil {
				return fmt.Errorf("routers[%d] (%s) invalid vrf_public_key_p256: %w", i, pid, err)
			}
		}
		if hk := ri.GetHwKeyHash(); len(hk) != 0 && len(hk) != sha256.Size {
			return fmt.Errorf("routers[%d] (%s) hw_key_hash must be 32 bytes when set (got %d)", i, pid, len(hk))
		}
	}
	return nil
}

// SignControlPlaneInfo validates resp, stamps SignTime and SigningKeyId, and
// writes the signature into resp.Signature atomically.
func SignControlPlaneInfo(resp *ControlPlaneInfoResponse, signingKeyID uint32, signer crypto.Signer, now time.Time) error {
	if resp == nil {
		return errors.New("control plane info response is nil")
	}
	if signingKeyID != 0 && !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("control plane info signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", signingKeyID)
	}
	candidate := proto.Clone(resp).(*ControlPlaneInfoResponse)
	candidate.SignTime = timestamppb.New(now)
	candidate.SigningKeyId = signingKeyID
	if err := validateControlPlaneInfoEntries(candidate); err != nil {
		return err
	}
	payload, err := ControlPlaneInfoPayload(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	resp.SignTime = candidate.SignTime
	resp.SigningKeyId = signingKeyID
	resp.Signature = sig
	return nil
}

// VerifyControlPlaneInfo checks freshness, signature (before inspecting router
// entries), and structural invariants on a ControlPlaneInfoResponse.
func VerifyControlPlaneInfo(resp *ControlPlaneInfoResponse, trustedLegacy []ed25519.PublicKey, trustedTier0 map[uint32]crypto.PublicKey, now time.Time) error {
	if resp == nil {
		return errors.New("control plane info response is nil")
	}
	if err := checkResponseFreshness(resp.GetSignTime(), now, "control plane info response"); err != nil {
		return err
	}
	payload, err := ControlPlaneInfoPayload(resp)
	if err != nil {
		return err
	}
	if kid := resp.GetSigningKeyId(); kid != 0 {
		if !IsTier0RootKeyID(kid) {
			return fmt.Errorf("control plane info signing_key_id 0x%08x is not a valid Tier-0 root key ID", kid)
		}
		pub, ok := trustedTier0[kid]
		if !ok {
			return fmt.Errorf("control plane info signing_key_id 0x%08x is not trusted", kid)
		}
		if err := verifyCanonicalPayload(pub, payload, resp.GetSignature()); err != nil {
			return fmt.Errorf("control plane info signature invalid: %w", err)
		}
	} else {
		if len(trustedTier0) > 0 {
			return errors.New("control plane info signing_key_id == 0 rejected when Tier-0 root keys are trusted")
		}
		if len(trustedLegacy) == 0 {
			return errors.New("no trusted control plane key to verify /info against")
		}
		verified := false
		for _, pub := range trustedLegacy {
			if verifyCanonicalPayload(pub, payload, resp.GetSignature()) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return errors.New("control plane info response is not signed by any trusted control plane key")
		}
	}
	return validateControlPlaneInfoEntries(resp)
}

// KeyID computes the epoch-salted Kademlia overlay coordinate for a directory key:
// SHA-256("mesh:kad:v2:key\x00" || epochSalt || key).
func KeyID(epochSalt, key []byte) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(epochSalt) != KademliaEpochSaltBytes {
		return zero, fmt.Errorf("epoch_salt must be %d bytes, got %d", KademliaEpochSaltBytes, len(epochSalt))
	}
	if len(key) == 0 {
		return zero, errors.New("directory key is empty")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(kadKeyDomainTag))
	_, _ = h.Write(epochSalt)
	_, _ = h.Write(key)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

// OverlayID computes the hardware-bound, epoch-salted Kademlia coordinate for a
// Stratum-0 router: SHA-256("mesh:kad:v2:router\x00" || epochSalt || peerID || hwKeyHash).
// Because both epochSalt and hwKeyHash are fixed 32-byte slices, peerID cannot
// collide across boundaries.
func OverlayID(epochSalt []byte, peerID peer.ID, hwKeyHash []byte) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(epochSalt) != KademliaEpochSaltBytes {
		return zero, fmt.Errorf("epoch_salt must be %d bytes, got %d", KademliaEpochSaltBytes, len(epochSalt))
	}
	if peerID == "" {
		return zero, errors.New("peer ID is empty")
	}
	if len(hwKeyHash) != sha256.Size {
		return zero, fmt.Errorf("hw_key_hash must be %d bytes, got %d", sha256.Size, len(hwKeyHash))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(kadRouterDomainTag))
	_, _ = h.Write(epochSalt)
	_, _ = h.Write([]byte(peerID.String()))
	_, _ = h.Write(hwKeyHash)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

func xorDistance32(a, b [sha256.Size]byte) [sha256.Size]byte {
	var out [sha256.Size]byte
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func normalizeDomainLabel(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// SelectCommittee selects up to k Stratum-0 core routers closest to key under
// the epoch-salted XOR metric while enforcing simultaneous single-axis
// anti-monoculture caps on hw_family and operator_domain and a minimum distinct
// hw_family count (minDomains).
//
// Stratum-1 edge routers, Stratum-2 endpoints, routers advertising any
// ingress_url, and routers missing a 32-byte hw_key_hash are strictly excluded.
// When maxPerHWFamily > 0 or minDomains > 0, routers with empty hw_family are
// excluded; when maxPerOperator > 0, routers with empty operator_domain are
// excluded.
func SelectCommittee(routers []*RouterInfo, epochSalt, key []byte, k, maxPerHWFamily, maxPerOperator, minDomains int) ([]*RouterInfo, error) {
	if k < 1 {
		return nil, fmt.Errorf("committee size k must be >= 1, got %d", k)
	}
	if maxPerHWFamily < 0 || maxPerOperator < 0 || minDomains < 0 {
		return nil, errors.New("committee diversity bounds must not be negative")
	}
	if minDomains > k {
		return nil, fmt.Errorf("min_domains (%d) exceeds committee size k (%d)", minDomains, k)
	}
	targetID, err := KeyID(epochSalt, key)
	if err != nil {
		return nil, err
	}

	type candidate struct {
		info     *RouterInfo
		peerStr  string
		dist     [sha256.Size]byte
		hwKey    [sha256.Size]byte
		hwFamily string
		opDomain string
	}
	// Resolve duplicate peer_id entries fail-closed: if a peer appears as both
	// Stratum-0 and non-Stratum-0, exclude it completely.
	seen := make(map[string]int, len(routers))
	disqualified := make(map[string]bool)
	hwKeyCount := make(map[[sha256.Size]byte]int, len(routers))
	rawCands := make([]candidate, 0, len(routers))
	for _, r := range routers {
		if r == nil {
			continue
		}
		pid, err := decodeCanonicalPeerID(r.GetPeerId(), "router")
		if err != nil {
			continue
		}
		ps := pid.String()
		eligible := r.GetStratum() == NetworkStratum_NETWORK_STRATUM_0_CORE &&
			strings.TrimSpace(r.GetIngressUrl()) == "" &&
			HardwareTierRank(r.GetHwTier()) <= HardwareRankSplitEnclave &&
			len(r.GetHwKeyHash()) == sha256.Size
		if !eligible {
			disqualified[ps] = true
			continue
		}
		if _, dup := seen[ps]; dup {
			disqualified[ps] = true
			continue
		}
		hw := normalizeDomainLabel(r.GetHwFamily())
		op := normalizeDomainLabel(r.GetOperatorDomain())
		if (maxPerHWFamily > 0 || minDomains > 0) && hw == "" {
			continue
		}
		if maxPerOperator > 0 && op == "" {
			continue
		}
		oid, err := OverlayID(epochSalt, pid, r.GetHwKeyHash())
		if err != nil {
			continue
		}
		var hk [sha256.Size]byte
		copy(hk[:], r.GetHwKeyHash())
		seen[ps] = len(rawCands)
		hwKeyCount[hk]++
		rawCands = append(rawCands, candidate{
			info:     proto.Clone(r).(*RouterInfo),
			peerStr:  ps,
			dist:     xorDistance32(oid, targetID),
			hwKey:    hk,
			hwFamily: hw,
			opDomain: op,
		})
	}
	cands := make([]candidate, 0, len(rawCands))
	for _, c := range rawCands {
		if disqualified[c.peerStr] || hwKeyCount[c.hwKey] > 1 {
			continue
		}
		cands = append(cands, c)
	}
	slices.SortFunc(cands, func(a, b candidate) int {
		if cmp := bytes.Compare(a.dist[:], b.dist[:]); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.peerStr, b.peerStr)
	})

	selected := make([]*RouterInfo, 0, min(k, len(cands)))
	hwCount := make(map[string]int)
	opCount := make(map[string]int)
	for _, c := range cands {
		if len(selected) >= k {
			break
		}
		if maxPerHWFamily > 0 && hwCount[c.hwFamily] >= maxPerHWFamily {
			continue
		}
		if maxPerOperator > 0 && opCount[c.opDomain] >= maxPerOperator {
			continue
		}
		if minDomains > 0 {
			needed := minDomains - len(hwCount)
			slotsLeft := k - len(selected)
			if needed > 0 && slotsLeft <= needed && hwCount[c.hwFamily] > 0 {
				continue
			}
		}
		selected = append(selected, c.info)
		if c.hwFamily != "" {
			hwCount[c.hwFamily]++
		}
		if c.opDomain != "" {
			opCount[c.opDomain]++
		}
	}
	if len(selected) == k && (minDomains == 0 || len(hwCount) >= minDomains) {
		return selected, nil
	}

	// Bounded backtracking fallback when simultaneous hw_family/operator_domain
	// constraints starve the greedy pass.
	if len(cands) > 0 && (len(hwCount) < minDomains || len(selected) < min(k, len(cands))) {
		const maxSearchSteps = 20000
		steps := 0
		var best []*RouterInfo
		if len(selected) > 0 && (minDomains == 0 || len(hwCount) >= minDomains) {
			best = selected
		}
		cur := make([]*RouterInfo, 0, k)
		bHW := make(map[string]int)
		bOp := make(map[string]int)
		var dfs func(idx, target int) bool
		dfs = func(idx, target int) bool {
			steps++
			if steps > maxSearchSteps {
				return false
			}
			if len(cur) == target {
				if minDomains == 0 || len(bHW) >= minDomains {
					best = slices.Clone(cur)
					return true
				}
				return false
			}
			rem := target - len(cur)
			if len(cands)-idx < rem {
				return false
			}
			if minDomains > 0 && len(bHW)+rem < minDomains {
				return false
			}
			for i := idx; i <= len(cands)-rem; i++ {
				c := cands[i]
				if maxPerHWFamily > 0 && bHW[c.hwFamily] >= maxPerHWFamily {
					continue
				}
				if maxPerOperator > 0 && bOp[c.opDomain] >= maxPerOperator {
					continue
				}
				cur = append(cur, c.info)
				if c.hwFamily != "" {
					bHW[c.hwFamily]++
				}
				if c.opDomain != "" {
					bOp[c.opDomain]++
				}
				if dfs(i+1, target) {
					return true
				}
				cur = cur[:len(cur)-1]
				if c.hwFamily != "" {
					bHW[c.hwFamily]--
					if bHW[c.hwFamily] == 0 {
						delete(bHW, c.hwFamily)
					}
				}
				if c.opDomain != "" {
					bOp[c.opDomain]--
					if bOp[c.opDomain] == 0 {
						delete(bOp, c.opDomain)
					}
				}
				if steps > maxSearchSteps {
					return false
				}
			}
			return false
		}
		lower := max(1, minDomains)
		if len(best) > lower {
			lower = len(best)
		}
		for target := min(k, len(cands)); target >= lower; target-- {
			if target <= len(best) {
				break
			}
			if dfs(0, target) {
				break
			}
		}
		if len(best) > 0 {
			return best, nil
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("no eligible Stratum-0 core routers available for committee")
	}
	if minDomains > 0 && len(hwCount) < minDomains {
		return nil, fmt.Errorf("committee spans only %d distinct hw_family domain(s), need at least %d", len(hwCount), minDomains)
	}
	return selected, nil
}

// SignedProviderRecordPayload returns the domain-separated deterministic bytes
// covered by SignedProviderRecord.signature (field 10).
func SignedProviderRecordPayload(rec *SignedProviderRecord) ([]byte, error) {
	if rec == nil {
		return nil, errors.New("signed provider record is nil")
	}
	clone := proto.Clone(rec).(*SignedProviderRecord)
	clone.Signature = nil
	return marshalTaggedProto(signedProviderRecordDomainTag, clone)
}

func validateSignedProviderRecordStructure(rec *SignedProviderRecord) (peer.ID, error) {
	if rec == nil {
		return "", errors.New("signed provider record is nil")
	}
	if err := ValidateDirectoryKey(rec.GetKey()); err != nil {
		return "", err
	}
	pid, err := decodeCanonicalPeerID(rec.GetProviderPeerId(), "signed provider record")
	if err != nil {
		return "", err
	}
	if rec.GetSeqNo() == 0 {
		return "", errors.New("signed provider record seq_no must be >= 1")
	}
	if rec.GetEpoch() > maxRootKeyEpoch {
		return "", fmt.Errorf("signed provider record epoch %d exceeds limit %d", rec.GetEpoch(), maxRootKeyEpoch)
	}
	if len(rec.GetAddrs()) > DirectoryMaxAddrs {
		return "", fmt.Errorf("signed provider record carries %d addresses (max %d)", len(rec.GetAddrs()), DirectoryMaxAddrs)
	}
	if len(rec.GetProviderBiscuit()) == 0 {
		return "", errors.New("signed provider record missing provider_biscuit")
	}
	exp := rec.GetExpireTime()
	if exp == nil || !exp.IsValid() || exp.AsTime().Unix() <= 0 {
		return "", errors.New("signed provider record missing or invalid expire_time")
	}
	if svcType, svcName, err := ServiceOfRecord(pid, rec.GetKey(), rec.GetService()); err != nil {
		return "", err
	} else if rec.GetIngress() != nil {
		if svcName == "" {
			return "", errors.New("signed provider record ingress requires a named service")
		}
		nameKey, err := ServiceKey(svcType, svcName)
		if err != nil || !bytes.Equal(rec.GetKey(), nameKey) {
			return "", errors.New("signed provider record ingress requires a named service key")
		}
		if err := ValidateServiceIngress(svcType, rec.GetIngress()); err != nil {
			return "", err
		}
	}
	return pid, nil
}

// SignProviderRecord validates rec, checks that signer matches rec.ProviderPeerId,
// and writes the signature into rec.Signature atomically.
func SignProviderRecord(rec *SignedProviderRecord, signer crypto.Signer) error {
	pid, err := validateSignedProviderRecordStructure(rec)
	if err != nil {
		return err
	}
	if err := checkSignerMatchesPeerID(signer, pid); err != nil {
		return err
	}
	payload, err := SignedProviderRecordPayload(rec)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	rec.Signature = sig
	return nil
}

// VerifySignedProviderRecord validates rec's structure, expiry against now (when
// !now.IsZero()), and provider signature. If pub is nil, the provider's inline
// public key is extracted from rec.ProviderPeerId.
func VerifySignedProviderRecord(rec *SignedProviderRecord, pub crypto.PublicKey, now time.Time) error {
	pid, err := validateSignedProviderRecordStructure(rec)
	if err != nil {
		return err
	}
	if !now.IsZero() && !now.Before(rec.GetExpireTime().AsTime()) {
		return errors.New("signed provider record has expired")
	}
	resolved, err := resolvePeerPublicKey(pid, pub)
	if err != nil {
		return err
	}
	payload, err := SignedProviderRecordPayload(rec)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(resolved, payload, rec.GetSignature()); err != nil {
		return fmt.Errorf("signed provider record signature invalid: %w", err)
	}
	return nil
}

// SignedWithdrawalPayload returns the domain-separated deterministic bytes
// covered by SignedWithdrawal.signature (field 6).
func SignedWithdrawalPayload(w *SignedWithdrawal) ([]byte, error) {
	if w == nil {
		return nil, errors.New("signed withdrawal is nil")
	}
	clone := proto.Clone(w).(*SignedWithdrawal)
	clone.Signature = nil
	return marshalTaggedProto(signedWithdrawalDomainTag, clone)
}

func validateSignedWithdrawalStructure(w *SignedWithdrawal) (peer.ID, error) {
	if w == nil {
		return "", errors.New("signed withdrawal is nil")
	}
	if err := ValidateDirectoryKey(w.GetKey()); err != nil {
		return "", err
	}
	pid, err := decodeCanonicalPeerID(w.GetProviderPeerId(), "signed withdrawal")
	if err != nil {
		return "", err
	}
	if w.GetSeqNo() == 0 {
		return "", errors.New("signed withdrawal seq_no must be >= 1")
	}
	if w.GetEpoch() > maxRootKeyEpoch {
		return "", fmt.Errorf("signed withdrawal epoch %d exceeds limit %d", w.GetEpoch(), maxRootKeyEpoch)
	}
	ts := w.GetWithdrawTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return "", errors.New("signed withdrawal missing or invalid withdraw_time")
	}
	return pid, nil
}

// SignWithdrawal validates w and signs it with the provider's key.
func SignWithdrawal(w *SignedWithdrawal, signer crypto.Signer) error {
	pid, err := validateSignedWithdrawalStructure(w)
	if err != nil {
		return err
	}
	if err := checkSignerMatchesPeerID(signer, pid); err != nil {
		return err
	}
	payload, err := SignedWithdrawalPayload(w)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	w.Signature = sig
	return nil
}

// VerifySignedWithdrawal validates w and its provider signature.
func VerifySignedWithdrawal(w *SignedWithdrawal, pub crypto.PublicKey) error {
	pid, err := validateSignedWithdrawalStructure(w)
	if err != nil {
		return err
	}
	resolved, err := resolvePeerPublicKey(pid, pub)
	if err != nil {
		return err
	}
	payload, err := SignedWithdrawalPayload(w)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(resolved, payload, w.GetSignature()); err != nil {
		return fmt.Errorf("signed withdrawal signature invalid: %w", err)
	}
	return nil
}

// SignedProviderRecordDigest computes the canonical SHA-256 digest of rec
// (including its provider signature) committed inside DirectoryPlacementReceipt
// so a malicious provider cannot equivocate two distinct records at the same
// (key, provider_peer_id, epoch, seq_no) to frame an honest router.
func SignedProviderRecordDigest(rec *SignedProviderRecord) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if rec == nil {
		return zero, errors.New("signed provider record is nil")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(rec)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(raw), nil
}

// DirectoryPlacementReceiptPayload returns the domain-separated deterministic
// bytes covered by DirectoryPlacementReceipt.signature (field 7).
func DirectoryPlacementReceiptPayload(r *DirectoryPlacementReceipt) ([]byte, error) {
	if r == nil {
		return nil, errors.New("directory placement receipt is nil")
	}
	clone := proto.Clone(r).(*DirectoryPlacementReceipt)
	clone.Signature = nil
	return marshalTaggedProto(placementReceiptDomainTag, clone)
}

func validatePlacementReceiptStructure(r *DirectoryPlacementReceipt) (routerPID, providerPID peer.ID, err error) {
	if r == nil {
		return "", "", errors.New("directory placement receipt is nil")
	}
	routerPID, err = decodeCanonicalPeerID(r.GetRouterPeerId(), "placement receipt router")
	if err != nil {
		return "", "", err
	}
	if err := ValidateDirectoryKey(r.GetKey()); err != nil {
		return "", "", err
	}
	providerPID, err = decodeCanonicalPeerID(r.GetProviderPeerId(), "placement receipt provider")
	if err != nil {
		return "", "", err
	}
	if r.GetRecordSeqNo() == 0 {
		return "", "", errors.New("placement receipt record_seq_no must be >= 1")
	}
	if r.GetEpoch() > maxRootKeyEpoch {
		return "", "", fmt.Errorf("placement receipt epoch %d exceeds limit %d", r.GetEpoch(), maxRootKeyEpoch)
	}
	if len(r.GetRecordDigest()) != sha256.Size {
		return "", "", fmt.Errorf("placement receipt record_digest must be %d bytes (got %d)", sha256.Size, len(r.GetRecordDigest()))
	}
	ts := r.GetAcceptTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return "", "", errors.New("placement receipt missing or invalid accept_time")
	}
	expTS := r.GetEffectiveExpireTime()
	if expTS == nil || !expTS.IsValid() || expTS.AsTime().Unix() <= 0 {
		return "", "", errors.New("placement receipt missing or invalid effective_expire_time")
	}
	if !expTS.AsTime().After(ts.AsTime()) {
		return "", "", errors.New("placement receipt effective_expire_time must be after accept_time")
	}
	return routerPID, providerPID, nil
}

// SignDirectoryPlacementReceipt validates r and signs it with the router's key.
func SignDirectoryPlacementReceipt(r *DirectoryPlacementReceipt, signer crypto.Signer) error {
	routerPID, _, err := validatePlacementReceiptStructure(r)
	if err != nil {
		return err
	}
	if err := checkSignerMatchesPeerID(signer, routerPID); err != nil {
		return err
	}
	payload, err := DirectoryPlacementReceiptPayload(r)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	r.Signature = sig
	return nil
}

// VerifyDirectoryPlacementReceipt validates r, its router signature, and (when
// !now.IsZero()) that accept_time lies within DirectoryTimestampMaxSkew of now.
func VerifyDirectoryPlacementReceipt(r *DirectoryPlacementReceipt, expectedRouter peer.ID, pub crypto.PublicKey, now time.Time) error {
	routerPID, _, err := validatePlacementReceiptStructure(r)
	if err != nil {
		return err
	}
	if expectedRouter != "" && routerPID != expectedRouter {
		return fmt.Errorf("placement receipt router %s does not match expected %s", routerPID, expectedRouter)
	}
	if !now.IsZero() {
		at := r.GetAcceptTime().AsTime()
		if now.Sub(at) > DirectoryTimestampMaxSkew || at.Sub(now) > DirectoryTimestampMaxSkew {
			return fmt.Errorf("placement receipt accept_time %s outside allowed skew window", at.UTC().Format(time.RFC3339))
		}
	}
	resolved, err := resolvePeerPublicKey(routerPID, pub)
	if err != nil {
		return err
	}
	payload, err := DirectoryPlacementReceiptPayload(r)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(resolved, payload, r.GetSignature()); err != nil {
		return fmt.Errorf("placement receipt signature invalid: %w", err)
	}
	return nil
}

// ComputeRecordSetDigest computes the deterministic SHA-256 commitment over a
// set of SignedProviderRecords (sorted by canonical deterministic protobuf
// encoding, rejecting nil entries and duplicate provider_peer_id entries).
func ComputeRecordSetDigest(records []*SignedProviderRecord) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	encoded := make([][]byte, 0, len(records))
	seen := make(map[string]bool, len(records))
	for i, rec := range records {
		if rec == nil {
			return zero, fmt.Errorf("record_set[%d] is nil", i)
		}
		pid, err := decodeCanonicalPeerID(rec.GetProviderPeerId(), fmt.Sprintf("record_set[%d]", i))
		if err != nil {
			return zero, err
		}
		ps := pid.String()
		if seen[ps] {
			return zero, fmt.Errorf("record_set contains duplicate provider %s", ps)
		}
		seen[ps] = true
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(rec)
		if err != nil {
			return zero, err
		}
		encoded = append(encoded, raw)
	}
	slices.SortFunc(encoded, bytes.Compare)

	h := sha256.New()
	_, _ = h.Write([]byte(recordSetDigestDomainTag))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(encoded)))
	_, _ = h.Write(lenBuf[:])
	for _, raw := range encoded {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(raw)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

// SignedDirectoryAnswerPayload returns the domain-separated deterministic bytes
// covered by SignedDirectoryAnswer.signature (field 9).
func SignedDirectoryAnswerPayload(a *SignedDirectoryAnswer) ([]byte, error) {
	if a == nil {
		return nil, errors.New("signed directory answer is nil")
	}
	clone := proto.Clone(a).(*SignedDirectoryAnswer)
	clone.Signature = nil
	return marshalTaggedProto(signedDirectoryAnswerDomainTag, clone)
}

func validateSignedDirectoryAnswerStructure(a *SignedDirectoryAnswer) (peer.ID, error) {
	if a == nil {
		return "", errors.New("signed directory answer is nil")
	}
	routerPID, err := decodeCanonicalPeerID(a.GetRouterPeerId(), "signed directory answer router")
	if err != nil {
		return "", err
	}
	if err := ValidateDirectoryKey(a.GetKey()); err != nil {
		return "", err
	}
	if n := len(a.GetCallerNonce()); n < MinDirectoryCallerNonceBytes || n > MaxDirectoryCallerNonceBytes {
		return "", fmt.Errorf("signed directory answer caller_nonce length %d outside [%d, %d]", n, MinDirectoryCallerNonceBytes, MaxDirectoryCallerNonceBytes)
	}
	if a.GetEpoch() > maxRootKeyEpoch {
		return "", fmt.Errorf("signed directory answer epoch %d exceeds limit %d", a.GetEpoch(), maxRootKeyEpoch)
	}
	if len(a.GetRecordSetDigest()) != sha256.Size {
		return "", fmt.Errorf("signed directory answer record_set_digest must be 32 bytes (got %d)", len(a.GetRecordSetDigest()))
	}
	if h := a.GetRevocationHeadHash(); len(h) != 0 && len(h) != sha256.Size {
		return "", fmt.Errorf("signed directory answer revocation_head_hash must be 32 bytes when set (got %d)", len(h))
	}
	if a.GetRevocationHeadSeq() > 0 && len(a.GetRevocationHeadHash()) != sha256.Size {
		return "", errors.New("signed directory answer with revocation_head_seq > 0 must include 32-byte revocation_head_hash")
	}
	if a.GetRevocationHeadSeq() == 0 && len(a.GetRevocationHeadHash()) != 0 {
		return "", errors.New("signed directory answer with revocation_head_seq == 0 must leave revocation_head_hash empty")
	}
	ts := a.GetAnswerTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return "", errors.New("signed directory answer missing or invalid answer_time")
	}
	return routerPID, nil
}

// SignDirectoryAnswer validates a and signs it with the router's key.
func SignDirectoryAnswer(a *SignedDirectoryAnswer, signer crypto.Signer) error {
	routerPID, err := validateSignedDirectoryAnswerStructure(a)
	if err != nil {
		return err
	}
	if err := checkSignerMatchesPeerID(signer, routerPID); err != nil {
		return err
	}
	payload, err := SignedDirectoryAnswerPayload(a)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	a.Signature = sig
	return nil
}

// VerifySignedDirectoryAnswer validates a, its router signature, and (when
// !now.IsZero()) that answer_time lies within DirectoryTimestampMaxSkew of now.
func VerifySignedDirectoryAnswer(a *SignedDirectoryAnswer, expectedRouter peer.ID, pub crypto.PublicKey, now time.Time) error {
	routerPID, err := validateSignedDirectoryAnswerStructure(a)
	if err != nil {
		return err
	}
	if expectedRouter != "" && routerPID != expectedRouter {
		return fmt.Errorf("signed directory answer router %s does not match expected %s", routerPID, expectedRouter)
	}
	if !now.IsZero() {
		at := a.GetAnswerTime().AsTime()
		if now.Sub(at) > DirectoryTimestampMaxSkew || at.Sub(now) > DirectoryTimestampMaxSkew {
			return fmt.Errorf("signed directory answer answer_time %s outside allowed skew window", at.UTC().Format(time.RFC3339))
		}
	}
	resolved, err := resolvePeerPublicKey(routerPID, pub)
	if err != nil {
		return err
	}
	payload, err := SignedDirectoryAnswerPayload(a)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(resolved, payload, a.GetSignature()); err != nil {
		return fmt.Errorf("signed directory answer signature invalid: %w", err)
	}
	return nil
}

// EventWatermarkReceiptPayload returns the domain-separated deterministic bytes
// covered by EventWatermarkReceipt.signature (field 6).
func EventWatermarkReceiptPayload(w *EventWatermarkReceipt) ([]byte, error) {
	if w == nil {
		return nil, errors.New("event watermark receipt is nil")
	}
	clone := proto.Clone(w).(*EventWatermarkReceipt)
	clone.Signature = nil
	return marshalTaggedProto(eventWatermarkReceiptDomainTag, clone)
}

func validateEventWatermarkReceiptStructure(w *EventWatermarkReceipt) (peer.ID, error) {
	if w == nil {
		return "", errors.New("event watermark receipt is nil")
	}
	routerPID, err := decodeCanonicalPeerID(w.GetRouterPeerId(), "event watermark receipt router")
	if err != nil {
		return "", err
	}
	if w.GetQuorumEpoch() > maxRootKeyEpoch {
		return "", fmt.Errorf("event watermark receipt quorum_epoch %d exceeds limit %d", w.GetQuorumEpoch(), maxRootKeyEpoch)
	}
	if w.GetSeqNo() == 0 {
		return "", errors.New("event watermark receipt seq_no must be >= 1")
	}
	if len(w.GetEventHash()) != sha256.Size {
		return "", fmt.Errorf("event watermark receipt event_hash must be 32 bytes (got %d)", len(w.GetEventHash()))
	}
	ts := w.GetAckTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return "", errors.New("event watermark receipt missing or invalid ack_time")
	}
	return routerPID, nil
}

// SignEventWatermarkReceipt validates w and signs it with the router's key.
func SignEventWatermarkReceipt(w *EventWatermarkReceipt, signer crypto.Signer) error {
	routerPID, err := validateEventWatermarkReceiptStructure(w)
	if err != nil {
		return err
	}
	if err := checkSignerMatchesPeerID(signer, routerPID); err != nil {
		return err
	}
	payload, err := EventWatermarkReceiptPayload(w)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	w.Signature = sig
	return nil
}

// VerifyEventWatermarkReceipt validates w and its router signature.
func VerifyEventWatermarkReceipt(w *EventWatermarkReceipt, expectedRouter peer.ID, pub crypto.PublicKey) error {
	routerPID, err := validateEventWatermarkReceiptStructure(w)
	if err != nil {
		return err
	}
	if expectedRouter != "" && routerPID != expectedRouter {
		return fmt.Errorf("event watermark receipt router %s does not match expected %s", routerPID, expectedRouter)
	}
	resolved, err := resolvePeerPublicKey(routerPID, pub)
	if err != nil {
		return err
	}
	payload, err := EventWatermarkReceiptPayload(w)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(resolved, payload, w.GetSignature()); err != nil {
		return fmt.Errorf("event watermark receipt signature invalid: %w", err)
	}
	return nil
}

// SuppressionEvidencePayload returns the domain-separated deterministic bytes
// covered by SuppressionEvidence.reporter_signature (field 7).
func SuppressionEvidencePayload(ev *SuppressionEvidence) ([]byte, error) {
	if ev == nil {
		return nil, errors.New("suppression evidence is nil")
	}
	clone := proto.Clone(ev).(*SuppressionEvidence)
	clone.ReporterSignature = nil
	return marshalTaggedProto(suppressionEvidenceDomainTag, clone)
}

// SuppressionVerifyOptions supplies the auxiliary state needed for zero-false-
// positive offline verification of SuppressionEvidence (including the accused
// router's challenge-window defense artifacts).
type SuppressionVerifyOptions struct {
	// RouterKeys optionally pins explicit verifying keys by canonical router peer ID.
	// When non-nil, accused routers absent from the map are rejected.
	RouterKeys map[peer.ID]crypto.PublicKey
	// RecordTTL is required (> 0) for RECORD_OMISSION so expired records cannot
	// trigger false-positive accusations.
	RecordTTL time.Duration
	// ReceiptedRecord is required for RECORD_OMISSION: the exact signed record
	// referenced by placement_receipt (used to verify record expire_time).
	ReceiptedRecord *SignedProviderRecord
	// ProviderBiscuitExpiry is required (non-zero) for RECORD_OMISSION: the
	// verified expiration timestamp of ReceiptedRecord.ProviderBiscuit so short-
	// lived Biscuits that expired before answer_time cannot cause false positives.
	ProviderBiscuitExpiry time.Time
	// AnswerARecords holds the SignedProviderRecords returned alongside answer_a
	// (required for RECORD_OMISSION; hashed and checked against record_set_digest).
	AnswerARecords []*SignedProviderRecord
	// ActiveWithdrawals holds SignedWithdrawals (including any tombstone offered
	// by the accused router during the challenge window). Any cryptographically
	// valid withdrawal for (key, provider, epoch) with seq_no > record_seq_no
	// defeats RECORD_OMISSION (0% FP).
	ActiveWithdrawals []*SignedWithdrawal
	// BannedPeers lists canonical peer IDs whose directory records routers were
	// required to purge. A banned provider defeats RECORD_OMISSION (0% FP).
	BannedPeers map[peer.ID]bool
	// DefenseRevocations holds signed control-plane MeshEvents (e.g. BANNED,
	// QUARANTINE_COMMIT, BISCUIT_REVOKED, SUBJECT_REVOKED, HW_KEY_REVOKED,
	// HW_TIER_DOWNGRADED, INTERMEDIATE_REVOKED) verified against
	// TrustedControlPlaneLegacy / TrustedControlPlaneTier0.
	DefenseRevocations []*MeshEvent
	// DefenseRevocationResponses holds signed control-plane RevocationsResponse
	// snapshots justifying eviction during /revocations catch-up.
	DefenseRevocationResponses []*RevocationsResponse
	// DefenseControlPlaneInfos holds signed ControlPlaneInfoResponse snapshots
	// whose banned_peer_ids justified eviction during /info catch-up.
	DefenseControlPlaneInfos []*ControlPlaneInfoResponse
	// DefensePartitionQuarantines holds PartitionQuarantineNotices verified against the
	// contiguous cert chain DefensePartitionCertChain (anchored by DefensePartitionBaseSalt,
	// DefensePartitionLastInfoTime, DefensePartitionRoster, and DefensePartitionSettings).
	DefensePartitionQuarantines  []*PartitionQuarantineNotice
	DefensePartitionCertChain    []*PartitionSubEpochCert
	DefensePartitionBaseSalt     []byte
	DefensePartitionLastInfoTime time.Time
	DefensePartitionRoster       []*RouterInfo
	DefensePartitionSettings     DirectorySettings
	TrustedControlPlaneLegacy    []ed25519.PublicKey
	TrustedControlPlaneTier0     map[uint32]crypto.PublicKey
	// Optional provider Biscuit metadata used to match non-peer-ID defense events.
	ProviderBiscuitRevocationIDs [][]byte
	ProviderSubjectDigests       [][sha256.Size]byte
	ProviderHWKeyHashes          [][sha256.Size]byte
	ProviderRootKeyID            uint32
	// ReporterPublicKey, when non-nil, requires a valid reporter_signature.
	ReporterPublicKey crypto.PublicKey
}

func matchEncodedRevocationID(encoded string, rawIDs [][]byte) bool {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" || len(rawIDs) == 0 {
		return false
	}
	var decoded []byte
	if len(encoded) == 64 || len(encoded) == 128 {
		if b, err := hex.DecodeString(encoded); err == nil {
			decoded = b
		}
	}
	if decoded == nil {
		for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
			if b, err := enc.DecodeString(encoded); err == nil && len(b) > 0 {
				decoded = b
				break
			}
		}
	}
	for _, id := range rawIDs {
		if (decoded != nil && bytes.Equal(decoded, id)) || string(id) == encoded {
			return true
		}
	}
	return false
}

func defenseEventJustifiesEviction(ev *MeshEvent, providerPID peer.ID, acceptAt, answerAt time.Time, opts SuppressionVerifyOptions) bool {
	if ev == nil || ev.GetEventTime() == nil || !ev.GetEventTime().IsValid() {
		return false
	}
	evTime := ev.GetEventTime().AsTime()
	if evTime.After(answerAt.Add(DirectoryTimestampMaxSkew)) {
		return false
	}
	if revExp := ev.GetRevocationExpireTime(); revExp != nil && revExp.IsValid() {
		expAt := revExp.AsTime()
		if !expAt.After(evTime) || expAt.Before(acceptAt.Add(-DirectoryTimestampMaxSkew)) {
			return false
		}
	}
	// Reversible events (BANNED, HW_TIER_DOWNGRADED, QUARANTINE_COMMIT) from
	// before acceptAt - KeysResponseFreshness cannot justify dropping a freshly
	// accepted record (prevents replaying ancient lifted bans), while allowing
	// delayed delivery of any event valid under the router's acceptance window.
	switch ev.GetType() {
	case MeshEvent_BANNED, MeshEvent_HW_TIER_DOWNGRADED, MeshEvent_QUARANTINE_COMMIT:
		if evTime.Before(acceptAt.Add(-KeysResponseFreshness)) {
			return false
		}
	}
	if len(opts.TrustedControlPlaneLegacy) == 0 && len(opts.TrustedControlPlaneTier0) == 0 {
		return false
	}
	// Verify signature and structure using evTime so historical (already-stale
	// relative to wall clock) revocation events still serve as valid defenses.
	if err := VerifyMeshEvent(ev, opts.TrustedControlPlaneLegacy, opts.TrustedControlPlaneTier0, evTime, KeysResponseFreshness); err != nil {
		return false
	}
	switch ev.GetType() {
	case MeshEvent_BANNED, MeshEvent_HW_TIER_DOWNGRADED:
		p, err := peer.Decode(ev.GetPeerId())
		return err == nil && p == providerPID
	case MeshEvent_QUARANTINE_COMMIT:
		if ev.GetPeerId() != "" {
			if p, err := peer.Decode(ev.GetPeerId()); err == nil && p == providerPID {
				return true
			}
		}
		if len(ev.GetRevokedHwKeyHash()) == sha256.Size {
			for _, h := range opts.ProviderHWKeyHashes {
				if bytes.Equal(h[:], ev.GetRevokedHwKeyHash()) {
					return true
				}
			}
		}
	case MeshEvent_BISCUIT_REVOKED:
		for _, id := range opts.ProviderBiscuitRevocationIDs {
			if bytes.Equal(id, ev.GetRevocationDigest()) {
				return true
			}
		}
	case MeshEvent_SUBJECT_REVOKED:
		for _, d := range opts.ProviderSubjectDigests {
			if bytes.Equal(d[:], ev.GetRevocationDigest()) {
				return true
			}
		}
	case MeshEvent_HW_KEY_REVOKED:
		for _, h := range opts.ProviderHWKeyHashes {
			if bytes.Equal(h[:], ev.GetRevokedHwKeyHash()) {
				return true
			}
		}
	case MeshEvent_INTERMEDIATE_REVOKED:
		return opts.ProviderRootKeyID != 0 && ev.GetRevokedIntermediateKeyId() == opts.ProviderRootKeyID
	}
	return false
}

func defenseRevocationsResponseJustifiesEviction(resp *RevocationsResponse, providerPID peer.ID, acceptAt, answerAt time.Time, opts SuppressionVerifyOptions) bool {
	if resp == nil || resp.GetSignTime() == nil || !resp.GetSignTime().IsValid() {
		return false
	}
	if len(opts.TrustedControlPlaneLegacy) == 0 && len(opts.TrustedControlPlaneTier0) == 0 {
		return false
	}
	signAt := resp.GetSignTime().AsTime()
	if signAt.Before(acceptAt.Add(-KeysResponseFreshness)) || signAt.After(answerAt.Add(DirectoryTimestampMaxSkew)) {
		return false
	}
	if err := VerifyRevocationsResponse(resp, opts.TrustedControlPlaneLegacy, opts.TrustedControlPlaneTier0, signAt); err != nil {
		return false
	}
	wantPeer := providerPID.String()
	for _, bp := range resp.GetBannedPeerIds() {
		if p, err := peer.Decode(bp); err == nil && p == providerPID {
			return true
		}
	}
	for _, d := range resp.GetDowngradedPeerTiers() {
		if d != nil {
			if p, err := peer.Decode(d.GetPeerId()); err == nil && p.String() == wantPeer {
				return true
			}
		}
	}
	for _, id := range resp.GetRevocationIds() {
		if matchEncodedRevocationID(id, opts.ProviderBiscuitRevocationIDs) {
			return true
		}
	}
	for _, sd := range resp.GetRevokedSubjectDigests() {
		for _, want := range opts.ProviderSubjectDigests {
			if bytes.Equal(sd, want[:]) {
				return true
			}
		}
	}
	for _, hh := range resp.GetRevokedHwKeyHashes() {
		for _, want := range opts.ProviderHWKeyHashes {
			if bytes.Equal(hh, want[:]) {
				return true
			}
		}
	}
	if opts.ProviderRootKeyID != 0 {
		for _, kid := range resp.GetRevokedIntermediateKeyIds() {
			if kid == opts.ProviderRootKeyID {
				return true
			}
		}
	}
	return false
}

func defensePartitionQuarantineJustifiesEviction(qn *PartitionQuarantineNotice, providerPID peer.ID, receiptEpoch uint64, acceptAt, answerAt time.Time, opts SuppressionVerifyOptions) bool {
	if qn == nil || qn.GetNoticeTime() == nil || !qn.GetNoticeTime().IsValid() {
		return false
	}
	if len(opts.DefensePartitionCertChain) == 0 || len(opts.DefensePartitionBaseSalt) != KademliaEpochSaltBytes || opts.DefensePartitionLastInfoTime.IsZero() {
		return false
	}
	noticeAt := qn.GetNoticeTime().AsTime()
	if noticeAt.Before(acceptAt.Add(-DirectoryTimestampMaxSkew)) || noticeAt.After(answerAt.Add(DirectoryTimestampMaxSkew)) {
		return false
	}
	if qn.GetBaseQuorumEpoch() != receiptEpoch {
		return false
	}
	var prefix []*PartitionSubEpochCert
	for _, c := range opts.DefensePartitionCertChain {
		if c == nil {
			return false
		}
		prefix = append(prefix, c)
		if c.GetSubEpoch() == qn.GetSubEpoch() {
			break
		}
	}
	if len(prefix) == 0 || prefix[len(prefix)-1].GetSubEpoch() != qn.GetSubEpoch() {
		return false
	}
	activeCert := prefix[len(prefix)-1]
	if err := VerifyPartitionSubEpochCertChain(prefix, opts.DefensePartitionRoster, receiptEpoch, opts.DefensePartitionBaseSalt, opts.DefensePartitionSettings, opts.DefensePartitionLastInfoTime, noticeAt); err != nil {
		return false
	}
	if err := VerifyPartitionQuarantineNotice(qn, activeCert, opts.DefensePartitionRoster, opts.DefensePartitionSettings, noticeAt); err != nil {
		return false
	}
	if qn.GetTargetPeerId() != "" {
		if p, err := peer.Decode(qn.GetTargetPeerId()); err == nil && p == providerPID {
			return true
		}
	}
	if len(qn.GetTargetHwKeyHash()) == sha256.Size {
		for _, want := range opts.ProviderHWKeyHashes {
			if bytes.Equal(qn.GetTargetHwKeyHash(), want[:]) {
				return true
			}
		}
	}
	return false
}

func defenseControlPlaneInfoJustifiesEviction(info *ControlPlaneInfoResponse, providerPID peer.ID, acceptAt, answerAt time.Time, opts SuppressionVerifyOptions) bool {
	if info == nil || info.GetSignTime() == nil || !info.GetSignTime().IsValid() {
		return false
	}
	if len(opts.TrustedControlPlaneLegacy) == 0 && len(opts.TrustedControlPlaneTier0) == 0 {
		return false
	}
	signAt := info.GetSignTime().AsTime()
	if signAt.Before(acceptAt.Add(-KeysResponseFreshness)) || signAt.After(answerAt.Add(DirectoryTimestampMaxSkew)) {
		return false
	}
	if err := VerifyControlPlaneInfo(info, opts.TrustedControlPlaneLegacy, opts.TrustedControlPlaneTier0, signAt); err != nil {
		return false
	}
	for _, bp := range info.GetBannedPeerIds() {
		if p, err := peer.Decode(bp); err == nil && p == providerPID {
			return true
		}
	}
	return false
}

// VerifySuppressionEvidence performs strict offline zero-false-positive
// verification of a RECORD_OMISSION, REVOCATION_SUPPRESSION, or EQUIVOCATION
// fraud proof. Returns nil strictly when the accused router is cryptographically
// proven to have violated the directory protocol.
func VerifySuppressionEvidence(ev *SuppressionEvidence, opts SuppressionVerifyOptions) error {
	if ev == nil {
		return errors.New("suppression evidence is nil")
	}
	accusedPID, err := decodeCanonicalPeerID(ev.GetAccusedRouterPeerId(), "accused router")
	if err != nil {
		return err
	}
	if !isNilInterfaceOrValue(opts.ReporterPublicKey) {
		payload, err := SuppressionEvidencePayload(ev)
		if err != nil {
			return err
		}
		if err := verifyCanonicalPayload(opts.ReporterPublicKey, payload, ev.GetReporterSignature()); err != nil {
			return fmt.Errorf("reporter signature invalid: %w", err)
		}
	}
	var routerPub crypto.PublicKey
	if opts.RouterKeys != nil {
		var ok bool
		routerPub, ok = opts.RouterKeys[accusedPID]
		if !ok {
			return fmt.Errorf("accused router %s is not in trusted router key set", accusedPID)
		}
	}

	switch ev.GetKind() {
	case SuppressionEvidence_RECORD_OMISSION:
		if opts.RecordTTL <= 0 {
			return errors.New("record_ttl must be > 0 to verify RECORD_OMISSION")
		}
		if opts.ReceiptedRecord == nil {
			return errors.New("receipted_record is required to verify RECORD_OMISSION")
		}
		if opts.ProviderBiscuitExpiry.IsZero() {
			return errors.New("provider_biscuit_expiry is required to verify RECORD_OMISSION")
		}
		receipt := ev.GetPlacementReceipt()
		ans := ev.GetAnswerA()
		if err := VerifyDirectoryPlacementReceipt(receipt, accusedPID, routerPub, time.Time{}); err != nil {
			return fmt.Errorf("invalid placement_receipt: %w", err)
		}
		if err := VerifySignedDirectoryAnswer(ans, accusedPID, routerPub, time.Time{}); err != nil {
			return fmt.Errorf("invalid answer_a: %w", err)
		}
		if err := VerifySignedProviderRecord(opts.ReceiptedRecord, nil, time.Time{}); err != nil {
			return fmt.Errorf("invalid receipted_record: %w", err)
		}
		recDigest, err := SignedProviderRecordDigest(opts.ReceiptedRecord)
		if err != nil {
			return fmt.Errorf("hash receipted_record: %w", err)
		}
		if !bytes.Equal(recDigest[:], receipt.GetRecordDigest()) ||
			!bytes.Equal(opts.ReceiptedRecord.GetKey(), receipt.GetKey()) ||
			opts.ReceiptedRecord.GetProviderPeerId() != receipt.GetProviderPeerId() ||
			opts.ReceiptedRecord.GetEpoch() != receipt.GetEpoch() ||
			opts.ReceiptedRecord.GetSeqNo() != receipt.GetRecordSeqNo() {
			return errors.New("receipted_record does not match placement_receipt")
		}
		if !bytes.Equal(receipt.GetKey(), ans.GetKey()) {
			return fmt.Errorf("%w: placement receipt and answer keys differ", ErrNoSuppressionViolation)
		}
		if receipt.GetEpoch() != ans.GetEpoch() {
			return fmt.Errorf("%w: placement receipt and answer epochs differ", ErrNoSuppressionViolation)
		}
		acceptAt := receipt.GetAcceptTime().AsTime()
		answerAt := ans.GetAnswerTime().AsTime()
		if !answerAt.After(acceptAt) {
			return fmt.Errorf("%w: answer_time is not strictly after accept_time", ErrNoSuppressionViolation)
		}
		effectiveExp := acceptAt.Add(opts.RecordTTL)
		if rcptExp := receipt.GetEffectiveExpireTime().AsTime(); rcptExp.Before(effectiveExp) {
			effectiveExp = rcptExp
		}
		if recExp := opts.ReceiptedRecord.GetExpireTime().AsTime(); recExp.Before(effectiveExp) {
			effectiveExp = recExp
		}
		if opts.ProviderBiscuitExpiry.Before(effectiveExp) {
			effectiveExp = opts.ProviderBiscuitExpiry
		}
		if !answerAt.Before(effectiveExp) {
			return fmt.Errorf("%w: record or biscuit may have expired before answer_time", ErrNoSuppressionViolation)
		}
		providerPID, err := decodeCanonicalPeerID(receipt.GetProviderPeerId(), "receipt provider")
		if err != nil {
			return err
		}
		if opts.BannedPeers[providerPID] {
			return fmt.Errorf("%w: provider %s is banned", ErrNoSuppressionViolation, providerPID)
		}
		for _, dev := range opts.DefenseRevocations {
			if defenseEventJustifiesEviction(dev, providerPID, acceptAt, answerAt, opts) {
				return fmt.Errorf("%w: verified revocation event %v justifies eviction", ErrNoSuppressionViolation, dev.GetType())
			}
		}
		for _, dresp := range opts.DefenseRevocationResponses {
			if defenseRevocationsResponseJustifiesEviction(dresp, providerPID, acceptAt, answerAt, opts) {
				return fmt.Errorf("%w: verified RevocationsResponse justifies eviction", ErrNoSuppressionViolation)
			}
		}
		for _, dqn := range opts.DefensePartitionQuarantines {
			if defensePartitionQuarantineJustifiesEviction(dqn, providerPID, receipt.GetEpoch(), acceptAt, answerAt, opts) {
				return fmt.Errorf("%w: verified PartitionQuarantineNotice justifies eviction", ErrNoSuppressionViolation)
			}
		}
		for _, dinfo := range opts.DefenseControlPlaneInfos {
			if defenseControlPlaneInfoJustifiesEviction(dinfo, providerPID, acceptAt, answerAt, opts) {
				return fmt.Errorf("%w: verified ControlPlaneInfoResponse justifies eviction", ErrNoSuppressionViolation)
			}
		}
		for _, w := range opts.ActiveWithdrawals {
			if w == nil {
				continue
			}
			if !bytes.Equal(w.GetKey(), receipt.GetKey()) ||
				w.GetProviderPeerId() != receipt.GetProviderPeerId() ||
				w.GetEpoch() != receipt.GetEpoch() ||
				w.GetSeqNo() <= receipt.GetRecordSeqNo() {
				continue
			}
			if VerifySignedWithdrawal(w, nil) == nil {
				return fmt.Errorf("%w: valid withdrawal seq %d supersedes receipt seq %d", ErrNoSuppressionViolation, w.GetSeqNo(), receipt.GetRecordSeqNo())
			}
		}
		digest, err := ComputeRecordSetDigest(opts.AnswerARecords)
		if err != nil {
			return fmt.Errorf("invalid answer_a records: %w", err)
		}
		if !bytes.Equal(digest[:], ans.GetRecordSetDigest()) {
			return errors.New("answer_a records do not match signed record_set_digest")
		}
		for _, rec := range opts.AnswerARecords {
			if rec.GetProviderPeerId() == receipt.GetProviderPeerId() &&
				bytes.Equal(rec.GetKey(), receipt.GetKey()) &&
				rec.GetEpoch() == receipt.GetEpoch() &&
				rec.GetSeqNo() >= receipt.GetRecordSeqNo() &&
				VerifySignedProviderRecord(rec, nil, time.Time{}) == nil {
				return fmt.Errorf("%w: provider record seq %d is present in answer_a", ErrNoSuppressionViolation, rec.GetSeqNo())
			}
		}
		return nil

	case SuppressionEvidence_REVOCATION_SUPPRESSION:
		wm := ev.GetPriorWatermark()
		ans := ev.GetAnswerA()
		if err := VerifyEventWatermarkReceipt(wm, accusedPID, routerPub); err != nil {
			return fmt.Errorf("invalid prior_watermark: %w", err)
		}
		if err := VerifySignedDirectoryAnswer(ans, accusedPID, routerPub, time.Time{}); err != nil {
			return fmt.Errorf("invalid answer_a: %w", err)
		}
		if wm.GetQuorumEpoch() != ans.GetEpoch() {
			return fmt.Errorf("%w: watermark epoch %d differs from answer epoch %d", ErrNoSuppressionViolation, wm.GetQuorumEpoch(), ans.GetEpoch())
		}
		if !ans.GetAnswerTime().AsTime().After(wm.GetAckTime().AsTime()) {
			return fmt.Errorf("%w: answer_time is not strictly after watermark ack_time", ErrNoSuppressionViolation)
		}
		if ans.GetRevocationHeadSeq() < wm.GetSeqNo() {
			return nil
		}
		if ans.GetRevocationHeadSeq() == wm.GetSeqNo() && !bytes.Equal(ans.GetRevocationHeadHash(), wm.GetEventHash()) {
			return nil
		}
		return fmt.Errorf("%w: answer revocation head (%d) is consistent with or ahead of watermark (%d)", ErrNoSuppressionViolation, ans.GetRevocationHeadSeq(), wm.GetSeqNo())

	case SuppressionEvidence_EQUIVOCATION:
		ansA := ev.GetAnswerA()
		ansB := ev.GetAnswerB()
		if err := VerifySignedDirectoryAnswer(ansA, accusedPID, routerPub, time.Time{}); err != nil {
			return fmt.Errorf("invalid answer_a: %w", err)
		}
		if err := VerifySignedDirectoryAnswer(ansB, accusedPID, routerPub, time.Time{}); err != nil {
			return fmt.Errorf("invalid answer_b: %w", err)
		}
		if ansA.GetEpoch() != ansB.GetEpoch() {
			return fmt.Errorf("%w: answer epochs differ", ErrNoSuppressionViolation)
		}
		// Revocation head fork at the same (epoch, seq > 0) is always equivocation.
		if ansA.GetRevocationHeadSeq() > 0 &&
			ansA.GetRevocationHeadSeq() == ansB.GetRevocationHeadSeq() &&
			!bytes.Equal(ansA.GetRevocationHeadHash(), ansB.GetRevocationHeadHash()) {
			return nil
		}
		// Conflicting answers to the same (epoch, key, caller_nonce) are valid
		// equivocation strictly within DirectoryAnswerNonceWindow (matching the
		// router's durable replay cache so expired nonce reuse cannot frame).
		sameQuery := bytes.Equal(ansA.GetKey(), ansB.GetKey()) && bytes.Equal(ansA.GetCallerNonce(), ansB.GetCallerNonce())
		delta := ansA.GetAnswerTime().AsTime().Sub(ansB.GetAnswerTime().AsTime())
		if delta < 0 {
			delta = -delta
		}
		if sameQuery && delta < DirectoryAnswerNonceWindow && (!bytes.Equal(ansA.GetRecordSetDigest(), ansB.GetRecordSetDigest()) ||
			ansA.GetRevocationHeadSeq() != ansB.GetRevocationHeadSeq() ||
			!bytes.Equal(ansA.GetRevocationHeadHash(), ansB.GetRevocationHeadHash())) {
			return nil
		}
		return fmt.Errorf("%w: signed directory answers do not conflict", ErrNoSuppressionViolation)

	default:
		return fmt.Errorf("unsupported suppression evidence kind %d", ev.GetKind())
	}
}

// PartitionVRFAlpha computes the RFC 9381 ECVRF input alpha for partition sub-epoch
// leader sortition.
func PartitionVRFAlpha(baseEpoch uint64, subEpoch uint32, prevSalt []byte) ([]byte, error) {
	if subEpoch == 0 {
		return nil, errors.New("partition sub_epoch must be >= 1")
	}
	if len(prevSalt) != KademliaEpochSaltBytes {
		return nil, fmt.Errorf("prev_salt must be %d bytes, got %d", KademliaEpochSaltBytes, len(prevSalt))
	}
	out := make([]byte, 0, len(partitionVRFAlphaDomainTag)+8+4+KademliaEpochSaltBytes)
	out = append(out, partitionVRFAlphaDomainTag...)
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[0:8], baseEpoch)
	binary.BigEndian.PutUint32(buf[8:12], subEpoch)
	out = append(out, buf[:]...)
	out = append(out, prevSalt...)
	return out, nil
}

// DerivePartitionSubEpochSalt derives the next 32-byte Kademlia overlay salt from
// the elected partition leader's verified ECVRF output beta.
func DerivePartitionSubEpochSalt(baseEpoch uint64, subEpoch uint32, prevSalt, vrfOutput []byte) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if subEpoch == 0 {
		return zero, errors.New("partition sub_epoch must be >= 1")
	}
	if len(prevSalt) != KademliaEpochSaltBytes {
		return zero, fmt.Errorf("prev_salt must be %d bytes, got %d", KademliaEpochSaltBytes, len(prevSalt))
	}
	if len(vrfOutput) != ECVRFHashSizeP256 {
		return zero, fmt.Errorf("vrf_output must be %d bytes, got %d", ECVRFHashSizeP256, len(vrfOutput))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(partitionSubEpochSaltDomainTag))
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[0:8], baseEpoch)
	binary.BigEndian.PutUint32(buf[8:12], subEpoch)
	_, _ = h.Write(buf[:])
	_, _ = h.Write(prevSalt)
	_, _ = h.Write(vrfOutput)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

// PartitionSubEpochCertPayload returns the domain-separated deterministic bytes
// cosigned by Stratum-0 routers in PartitionSubEpochCert.cosignatures (field 9).
func PartitionSubEpochCertPayload(cert *PartitionSubEpochCert) ([]byte, error) {
	if cert == nil {
		return nil, errors.New("partition sub-epoch cert is nil")
	}
	clone := proto.Clone(cert).(*PartitionSubEpochCert)
	clone.Cosignatures = nil
	return marshalTaggedProto(partitionSubEpochCertDomainTag, clone)
}

// CosignPartitionSubEpochCert appends a canonical signature from peerID onto cert.
func CosignPartitionSubEpochCert(cert *PartitionSubEpochCert, peerID peer.ID, signer crypto.Signer) error {
	if cert == nil {
		return errors.New("partition sub-epoch cert is nil")
	}
	for _, existing := range cert.GetCosignatures() {
		if existing != nil && existing.GetPeerId() == peerID.String() {
			return fmt.Errorf("partition sub-epoch cert already cosigned by %s", peerID)
		}
	}
	if err := checkSignerMatchesPeerID(signer, peerID); err != nil {
		return err
	}
	payload, err := PartitionSubEpochCertPayload(cert)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	cert.Cosignatures = append(cert.Cosignatures, &Cosignature{PeerId: peerID.String(), Signature: sig})
	return nil
}

func indexEligibleStratum0(routers []*RouterInfo) map[peer.ID]*RouterInfo {
	out := make(map[peer.ID]*RouterInfo, len(routers))
	disqualified := make(map[peer.ID]bool)
	hwKeyOwner := make(map[[sha256.Size]byte]peer.ID, len(routers))
	for _, r := range routers {
		if r == nil {
			continue
		}
		pid, err := decodeCanonicalPeerID(r.GetPeerId(), "router")
		if err != nil {
			continue
		}
		eligible := r.GetStratum() == NetworkStratum_NETWORK_STRATUM_0_CORE &&
			strings.TrimSpace(r.GetIngressUrl()) == "" &&
			HardwareTierRank(r.GetHwTier()) <= HardwareRankSplitEnclave &&
			len(r.GetHwKeyHash()) == sha256.Size &&
			normalizeDomainLabel(r.GetHwFamily()) != ""
		if !eligible {
			disqualified[pid] = true
			delete(out, pid)
			continue
		}
		if _, dup := out[pid]; dup || disqualified[pid] {
			disqualified[pid] = true
			delete(out, pid)
			continue
		}
		var hk [sha256.Size]byte
		copy(hk[:], r.GetHwKeyHash())
		if owner, dupHK := hwKeyOwner[hk]; dupHK && owner != pid {
			disqualified[pid] = true
			disqualified[owner] = true
			delete(out, owner)
			continue
		}
		hwKeyOwner[hk] = pid
		out[pid] = r
	}
	return out
}

const (
	maxPartitionCosigVerifyTotal   = 4096
	maxPartitionCosigScanEntries   = 65536
	maxPartitionCosigVerifyPerPeer = 16
	maxPartitionCosigSearchSteps   = 100000
)

type verifiedCosigner struct {
	hw string
	op string
}

type cosigBucket struct {
	hw    string
	op    string
	items []*Cosignature
}

// findDiverseCosignerSubset returns a subset of exactly need verified
// cosignatures satisfying maxHW, maxOP, and minDomains, or nil if none exists
// within the shared cumulative step counter *steps.
func findDiverseCosignerSubset(bucketMap map[verifiedCosigner][]*Cosignature, need, maxHW, maxOP, minDomains int, steps *int) []*Cosignature {
	if need == 0 {
		if minDomains == 0 {
			return []*Cosignature{}
		}
		return nil
	}
	buckets := make([]cosigBucket, 0, len(bucketMap))
	for k, items := range bucketMap {
		if maxOP > 0 && k.op == "" {
			continue
		}
		cnt := len(items)
		if cnt > need {
			cnt = need
		}
		if maxHW > 0 && cnt > maxHW {
			cnt = maxHW
		}
		if maxOP > 0 && cnt > maxOP {
			cnt = maxOP
		}
		if cnt > 0 {
			buckets = append(buckets, cosigBucket{hw: k.hw, op: k.op, items: items[:cnt]})
		}
	}
	slices.SortFunc(buckets, func(a, b cosigBucket) int {
		if c := strings.Compare(a.hw, b.hw); c != 0 {
			return c
		}
		return strings.Compare(a.op, b.op)
	})
	n := len(buckets)
	suffixCap := make([]int, n+1)
	suffixDistinctHW := make([]int, n+1)
	suffixDistinctOP := make([]int, n+1)
	seenHW := make(map[string]struct{}, n)
	seenOP := make(map[string]struct{}, n)
	for i := n - 1; i >= 0; i-- {
		suffixCap[i] = suffixCap[i+1] + len(buckets[i].items)
		seenHW[buckets[i].hw] = struct{}{}
		suffixDistinctHW[i] = len(seenHW)
		if buckets[i].op != "" {
			seenOP[buckets[i].op] = struct{}{}
		}
		suffixDistinctOP[i] = len(seenOP)
	}
	if suffixCap[0] < need {
		return nil
	}
	hwCounts := make(map[string]int, n)
	opCounts := make(map[string]int, n)
	chosen := make([]*Cosignature, 0, need)
	var dfs func(idx, picked int) bool
	dfs = func(idx, picked int) bool {
		*steps++
		if *steps > maxPartitionCosigSearchSteps {
			return false
		}
		if picked == need {
			if len(hwCounts) < minDomains {
				return false
			}
			if maxOP > 0 && len(opCounts) < minDomains {
				return false
			}
			return true
		}
		if idx == n || suffixCap[idx] < need-picked {
			return false
		}
		if len(hwCounts)+suffixDistinctHW[idx] < minDomains {
			return false
		}
		if maxOP > 0 && len(opCounts)+suffixDistinctOP[idx] < minDomains {
			return false
		}
		b := buckets[idx]
		hi := min(len(b.items), need-picked)
		if maxHW > 0 {
			hi = min(hi, maxHW-hwCounts[b.hw])
		}
		if maxOP > 0 {
			hi = min(hi, maxOP-opCounts[b.op])
		}
		baseLen := len(chosen)
		for take := hi; take >= 0; take-- {
			if take > 0 {
				hwCounts[b.hw] += take
				if b.op != "" {
					opCounts[b.op] += take
				}
				chosen = append(chosen, b.items[:take]...)
			}
			if dfs(idx+1, picked+take) {
				return true
			}
			if take > 0 {
				chosen = chosen[:baseLen]
				hwCounts[b.hw] -= take
				if hwCounts[b.hw] == 0 {
					delete(hwCounts, b.hw)
				}
				if b.op != "" {
					opCounts[b.op] -= take
					if opCounts[b.op] == 0 {
						delete(opCounts, b.op)
					}
				}
			}
		}
		return false
	}
	if !dfs(0, 0) {
		return nil
	}
	return chosen
}

// verifyStratum0Cosignatures tolerates (skips) invalid, nil, wrong-length,
// duplicate, excluded, or over-cap entries in the unsigned Cosignatures slice
// so an adversary forwarding a valid certificate cannot trivially poison it
// with duplicates, wrong-length junk, or oversized trailing slices, while
// bounding total scanned entries, per-peer/total Ed25519 verifications, and
// cumulative DFS steps. On success it returns strictly the minimal verified
// diverse subset (length min_partition_stratum0) so callers never persist unstripped
// trailing or invalid entries. Aggregators forwarding certificates must still
// verify cosignatures before merging because unique valid-length garbage in an
// unsigned slice can consume the bounded per-peer verification budget.
func verifyStratum0Cosignatures(cosigs []*Cosignature, payload []byte, eligible map[peer.ID]*RouterInfo, settings DirectorySettings, excludePeer peer.ID, excludeHWKeyHash []byte, label string) ([]*Cosignature, error) {
	if settings.MinPartitionStratum0 == 0 || settings.MinPartitionDomains == 0 {
		return nil, fmt.Errorf("%s: min_partition_stratum0 and min_partition_domains must be >= 1", label)
	}
	type cosigPair struct {
		pid peer.ID
		sig [ed25519.SignatureSize]byte
	}
	need := int(settings.MinPartitionStratum0)
	maxHW := int(settings.MaxPerHWFamily)
	maxOP := int(settings.MaxPerOperator)
	minDomains := int(settings.MinPartitionDomains)
	bucketCap := need
	if maxHW > 0 && maxHW < bucketCap {
		bucketCap = maxHW
	}
	if maxOP > 0 && maxOP < bucketCap {
		bucketCap = maxOP
	}

	capHint := min(len(cosigs), maxPartitionCosigVerifyTotal)
	verified := make(map[peer.ID]bool, capHint)
	attempts := make(map[peer.ID]int, capHint)
	seenPair := make(map[cosigPair]struct{}, capHint)
	bucketMap := make(map[verifiedCosigner][]*Cosignature)
	distinctHW := make(map[string]struct{})
	distinctOP := make(map[string]struct{})
	validCount := 0
	usableCount := 0
	totalVerifies := 0
	searchSteps := 0
	for i, cs := range cosigs {
		if i >= maxPartitionCosigScanEntries || totalVerifies >= maxPartitionCosigVerifyTotal {
			break
		}
		if cs == nil {
			continue
		}
		sig := cs.GetSignature()
		if len(sig) != ed25519.SignatureSize {
			continue
		}
		pid, err := decodeCanonicalPeerID(cs.GetPeerId(), label)
		if err != nil {
			continue
		}
		if excludePeer != "" && pid == excludePeer {
			continue
		}
		if verified[pid] || attempts[pid] >= maxPartitionCosigVerifyPerPeer {
			continue
		}
		ri, ok := eligible[pid]
		if !ok {
			continue
		}
		if len(excludeHWKeyHash) == sha256.Size && bytes.Equal(ri.GetHwKeyHash(), excludeHWKeyHash) {
			continue
		}
		var pair cosigPair
		pair.pid = pid
		copy(pair.sig[:], sig)
		if _, dup := seenPair[pair]; dup {
			continue
		}
		seenPair[pair] = struct{}{}
		pub, err := PublicKeyFromPeerID(pid)
		if err != nil {
			continue
		}
		if _, isEd := pub.(ed25519.PublicKey); !isEd {
			continue
		}
		attempts[pid]++
		totalVerifies++
		if err := verifyCanonicalPayload(pub, payload, sig); err != nil {
			continue
		}
		verified[pid] = true
		validCount++
		cand := verifiedCosigner{
			hw: normalizeDomainLabel(ri.GetHwFamily()),
			op: normalizeDomainLabel(ri.GetOperatorDomain()),
		}
		if maxOP > 0 && cand.op == "" {
			continue
		}
		if len(bucketMap[cand]) >= bucketCap {
			continue
		}
		bucketMap[cand] = append(bucketMap[cand], &Cosignature{
			PeerId:    pid.String(),
			Signature: slices.Clone(sig),
		})
		usableCount++
		distinctHW[cand.hw] = struct{}{}
		if cand.op != "" {
			distinctOP[cand.op] = struct{}{}
		}
		if usableCount >= need && len(distinctHW) >= minDomains && (maxOP == 0 || len(distinctOP) >= minDomains) && searchSteps < maxPartitionCosigSearchSteps {
			if subset := findDiverseCosignerSubset(bucketMap, need, maxHW, maxOP, minDomains, &searchSteps); subset != nil {
				return subset, nil
			}
		}
	}
	if validCount < need {
		return nil, fmt.Errorf("%s: got %d valid Stratum-0 cosignature(s), need at least %d", label, validCount, settings.MinPartitionStratum0)
	}
	return nil, fmt.Errorf("%s: valid Stratum-0 cosignatures (%d) do not contain a subset satisfying diversity constraints (min_domains=%d, max_hw=%d, max_op=%d)", label, validCount, settings.MinPartitionDomains, settings.MaxPerHWFamily, settings.MaxPerOperator)
}

// VerifyAndPrunePartitionSubEpochCert verifies cert and returns a clone whose
// Cosignatures slice contains strictly the minimal verified diverse subset
// (stripping any invalid, duplicate, or unverified trailing entries).
func VerifyAndPrunePartitionSubEpochCert(cert *PartitionSubEpochCert, routers []*RouterInfo, prevSalt []byte, settings DirectorySettings, lastSignedInfoTime, now time.Time) (*PartitionSubEpochCert, error) {
	if cert == nil {
		return nil, errors.New("partition sub-epoch cert is nil")
	}
	if cert.GetBaseQuorumEpoch() > maxRootKeyEpoch {
		return nil, fmt.Errorf("partition base_quorum_epoch %d exceeds limit %d", cert.GetBaseQuorumEpoch(), maxRootKeyEpoch)
	}
	if cert.GetSubEpoch() == 0 {
		return nil, errors.New("partition sub_epoch must be >= 1")
	}
	if settings.MaxPartitionHorizon <= 0 {
		return nil, errors.New("partition max_partition_horizon must be positive")
	}
	if lastSignedInfoTime.IsZero() {
		return nil, errors.New("partition anchor timestamp (lastSignedInfoTime) is required")
	}
	startTS := cert.GetPartitionStartTime()
	expTS := cert.GetExpireTime()
	if startTS == nil || !startTS.IsValid() || startTS.AsTime().Unix() <= 0 {
		return nil, errors.New("partition cert missing or invalid partition_start_time")
	}
	if expTS == nil || !expTS.IsValid() || expTS.AsTime().Unix() <= 0 {
		return nil, errors.New("partition cert missing or invalid expire_time")
	}
	startAt := startTS.AsTime()
	expAt := expTS.AsTime()
	if !startAt.Before(expAt) {
		return nil, errors.New("partition cert expire_time must be after partition_start_time")
	}
	horizonEnd := lastSignedInfoTime.Add(settings.MaxPartitionHorizon)
	if startAt.Before(lastSignedInfoTime.Add(-DirectoryTimestampMaxSkew)) || !startAt.Before(horizonEnd) {
		return nil, errors.New("partition cert partition_start_time outside anchored partition window")
	}
	if expAt.After(horizonEnd) || expAt.After(startAt.Add(settings.MaxPartitionHorizon)) {
		return nil, errors.New("partition cert expire_time exceeds max_partition_horizon")
	}
	if !now.IsZero() {
		if !now.Before(horizonEnd) || !now.Before(expAt) {
			return nil, errors.New("partition cert has expired (past horizon)")
		}
		if startAt.After(now.Add(DirectoryTimestampMaxSkew)) {
			return nil, errors.New("partition cert partition_start_time is too far in the future")
		}
	}

	eligible := indexEligibleStratum0(routers)
	leaderPID, err := decodeCanonicalPeerID(cert.GetLeaderPeerId(), "partition leader")
	if err != nil {
		return nil, err
	}
	leaderInfo, ok := eligible[leaderPID]
	if !ok {
		return nil, fmt.Errorf("partition leader %s is not an eligible Stratum-0 router", leaderPID)
	}
	leaderVRFPK, err := ECVRFParsePublicKey(leaderInfo.GetVrfPublicKeyP256())
	if err != nil {
		return nil, fmt.Errorf("partition leader %s invalid VRF public key: %w", leaderPID, err)
	}
	alpha, err := PartitionVRFAlpha(cert.GetBaseQuorumEpoch(), cert.GetSubEpoch(), prevSalt)
	if err != nil {
		return nil, err
	}
	beta, err := ECVRFVerifyP256(leaderVRFPK, alpha, cert.GetVrfProof())
	if err != nil {
		return nil, fmt.Errorf("partition leader VRF proof invalid: %w", err)
	}
	if !bytes.Equal(beta[:], cert.GetVrfOutput()) {
		return nil, errors.New("partition cert vrf_output does not match verified proof output")
	}
	wantSalt, err := DerivePartitionSubEpochSalt(cert.GetBaseQuorumEpoch(), cert.GetSubEpoch(), prevSalt, beta[:])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(wantSalt[:], cert.GetSubEpochSalt()) {
		return nil, errors.New("partition cert sub_epoch_salt does not match derived salt")
	}
	payload, err := PartitionSubEpochCertPayload(cert)
	if err != nil {
		return nil, err
	}
	subset, err := verifyStratum0Cosignatures(cert.GetCosignatures(), payload, eligible, settings, "", nil, "partition sub-epoch cert")
	if err != nil {
		return nil, err
	}
	pruned := proto.Clone(cert).(*PartitionSubEpochCert)
	pruned.Cosignatures = subset
	return pruned, nil
}

// VerifyPartitionSubEpochCert verifies an ECVRF-P256-SHA256-TAI Partition sub-epoch
// certificate against the last signed Stratum-0 roster, chained prevSalt,
// externally anchored partition start (lastSignedInfoTime), strict horizon
// bound, and cross-domain Stratum-0 cosignatures.
func VerifyPartitionSubEpochCert(cert *PartitionSubEpochCert, routers []*RouterInfo, prevSalt []byte, settings DirectorySettings, lastSignedInfoTime, now time.Time) error {
	_, err := VerifyAndPrunePartitionSubEpochCert(cert, routers, prevSalt, settings, lastSignedInfoTime, now)
	return err
}

// VerifyPartitionSubEpochCertChain verifies a contiguous chain of partition sub-epoch
// certificates starting at sub_epoch=1 from baseEpoch and baseSalt, anchored
// to lastSignedInfoTime so rotating sub-epochs or minting a new chain can
// never reset or extend max_partition_horizon.
func VerifyPartitionSubEpochCertChain(certs []*PartitionSubEpochCert, routers []*RouterInfo, baseEpoch uint64, baseSalt []byte, settings DirectorySettings, lastSignedInfoTime, now time.Time) error {
	if len(certs) == 0 {
		return errors.New("partition sub-epoch cert chain is empty")
	}
	if lastSignedInfoTime.IsZero() {
		return errors.New("partition anchor timestamp (lastSignedInfoTime) is required")
	}
	prevSalt := baseSalt
	var anchorStart time.Time
	for i, cert := range certs {
		if cert == nil {
			return fmt.Errorf("partition cert[%d] is nil", i)
		}
		if cert.GetBaseQuorumEpoch() != baseEpoch {
			return fmt.Errorf("partition cert[%d] base_quorum_epoch %d != %d", i, cert.GetBaseQuorumEpoch(), baseEpoch)
		}
		if cert.GetSubEpoch() != uint32(i+1) {
			return fmt.Errorf("partition cert[%d] sub_epoch %d != expected %d", i, cert.GetSubEpoch(), i+1)
		}
		checkNow := time.Time{}
		if i == len(certs)-1 {
			checkNow = now
		}
		if err := VerifyPartitionSubEpochCert(cert, routers, prevSalt, settings, lastSignedInfoTime, checkNow); err != nil {
			return fmt.Errorf("partition cert[%d]: %w", i, err)
		}
		startAt := cert.GetPartitionStartTime().AsTime()
		if i == 0 {
			anchorStart = startAt
		} else if !startAt.Equal(anchorStart) {
			return fmt.Errorf("partition cert[%d] altered partition_start_time (%s != %s)", i, startAt.UTC().Format(time.RFC3339Nano), anchorStart.UTC().Format(time.RFC3339Nano))
		}
		prevSalt = cert.GetSubEpochSalt()
	}
	return nil
}

// SelectPartitionLeader picks the deterministic winning candidate (lowest 32-byte
// VRF output, tie-broken by canonical leader_peer_id). Callers MUST pass only
// VRF-verified candidates.
func SelectPartitionLeader(candidates []*PartitionSubEpochCert) *PartitionSubEpochCert {
	var best *PartitionSubEpochCert
	for _, c := range candidates {
		if c == nil || len(c.GetVrfOutput()) != ECVRFHashSizeP256 {
			continue
		}
		if _, err := decodeCanonicalPeerID(c.GetLeaderPeerId(), "partition candidate"); err != nil {
			continue
		}
		if best == nil {
			best = c
			continue
		}
		if cmp := bytes.Compare(c.GetVrfOutput(), best.GetVrfOutput()); cmp < 0 || (cmp == 0 && c.GetLeaderPeerId() < best.GetLeaderPeerId()) {
			best = c
		}
	}
	return best
}

// PartitionQuarantineNoticePayload returns the domain-separated deterministic bytes
// cosigned in PartitionQuarantineNotice.cosignatures (field 6).
func PartitionQuarantineNoticePayload(n *PartitionQuarantineNotice) ([]byte, error) {
	if n == nil {
		return nil, errors.New("partition quarantine notice is nil")
	}
	clone := proto.Clone(n).(*PartitionQuarantineNotice)
	clone.Cosignatures = nil
	return marshalTaggedProto(partitionQuarantineNoticeDomainTag, clone)
}

// CosignPartitionQuarantineNotice appends a canonical signature from peerID onto n.
func CosignPartitionQuarantineNotice(n *PartitionQuarantineNotice, peerID peer.ID, signer crypto.Signer) error {
	if n == nil {
		return errors.New("partition quarantine notice is nil")
	}
	for _, existing := range n.GetCosignatures() {
		if existing != nil && existing.GetPeerId() == peerID.String() {
			return fmt.Errorf("partition quarantine notice already cosigned by %s", peerID)
		}
	}
	if err := checkSignerMatchesPeerID(signer, peerID); err != nil {
		return err
	}
	payload, err := PartitionQuarantineNoticePayload(n)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	n.Cosignatures = append(n.Cosignatures, &Cosignature{PeerId: peerID.String(), Signature: sig})
	return nil
}

// VerifyAndPrunePartitionQuarantineNotice verifies n and returns a clone whose
// Cosignatures slice contains strictly the minimal verified diverse subset
// (stripping any invalid, duplicate, or unverified trailing entries).
func VerifyAndPrunePartitionQuarantineNotice(n *PartitionQuarantineNotice, activeCert *PartitionSubEpochCert, routers []*RouterInfo, settings DirectorySettings, now time.Time) (*PartitionQuarantineNotice, error) {
	if n == nil {
		return nil, errors.New("partition quarantine notice is nil")
	}
	if activeCert == nil {
		return nil, errors.New("partition quarantine notice requires a verified active PartitionSubEpochCert")
	}
	if n.GetSubEpoch() == 0 {
		return nil, errors.New("partition quarantine notice sub_epoch must be >= 1")
	}
	if n.GetBaseQuorumEpoch() > maxRootKeyEpoch {
		return nil, fmt.Errorf("partition quarantine notice base_quorum_epoch %d exceeds limit %d", n.GetBaseQuorumEpoch(), maxRootKeyEpoch)
	}
	if n.GetTargetPeerId() == "" && len(n.GetTargetHwKeyHash()) == 0 {
		return nil, errors.New("partition quarantine notice must target a peer_id or hw_key_hash")
	}
	var targetPID peer.ID
	if n.GetTargetPeerId() != "" {
		var err error
		targetPID, err = decodeCanonicalPeerID(n.GetTargetPeerId(), "partition quarantine target")
		if err != nil {
			return nil, err
		}
	}
	if h := n.GetTargetHwKeyHash(); len(h) != 0 && len(h) != sha256.Size {
		return nil, fmt.Errorf("partition quarantine notice target_hw_key_hash must be 32 bytes (got %d)", len(h))
	}
	ts := n.GetNoticeTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return nil, errors.New("partition quarantine notice missing or invalid notice_time")
	}
	noticeAt := ts.AsTime()
	if n.GetBaseQuorumEpoch() != activeCert.GetBaseQuorumEpoch() || n.GetSubEpoch() != activeCert.GetSubEpoch() {
		return nil, errors.New("partition quarantine notice does not match active sub-epoch cert")
	}
	if len(n.GetSubEpochSalt()) != KademliaEpochSaltBytes || !bytes.Equal(n.GetSubEpochSalt(), activeCert.GetSubEpochSalt()) {
		return nil, errors.New("partition quarantine notice sub_epoch_salt does not match active sub-epoch cert")
	}
	certStart := activeCert.GetPartitionStartTime().AsTime()
	certExp := activeCert.GetExpireTime().AsTime()
	if activeCert.GetPartitionStartTime() == nil || activeCert.GetExpireTime() == nil || !certStart.Before(certExp) {
		return nil, errors.New("active partition sub-epoch cert has invalid validity window")
	}
	if noticeAt.Before(certStart) || !noticeAt.Before(certExp) {
		return nil, errors.New("partition quarantine notice_time outside active sub-epoch cert window")
	}
	if !now.IsZero() && !now.Before(certExp) {
		return nil, errors.New("active partition sub-epoch cert has expired")
	}
	if !now.IsZero() && noticeAt.After(now.Add(DirectoryTimestampMaxSkew)) {
		return nil, errors.New("partition quarantine notice_time is too far in the future")
	}
	payload, err := PartitionQuarantineNoticePayload(n)
	if err != nil {
		return nil, err
	}
	subset, err := verifyStratum0Cosignatures(n.GetCosignatures(), payload, indexEligibleStratum0(routers), settings, targetPID, n.GetTargetHwKeyHash(), "partition quarantine notice")
	if err != nil {
		return nil, err
	}
	pruned := proto.Clone(n).(*PartitionQuarantineNotice)
	pruned.Cosignatures = subset
	return pruned, nil
}

// VerifyPartitionQuarantineNotice validates a partition local quarantine notice against a
// previously verified active PartitionSubEpochCert and the cross-domain Stratum-0
// threshold. The target peer itself is barred from cosigning.
func VerifyPartitionQuarantineNotice(n *PartitionQuarantineNotice, activeCert *PartitionSubEpochCert, routers []*RouterInfo, settings DirectorySettings, now time.Time) error {
	_, err := VerifyAndPrunePartitionQuarantineNotice(n, activeCert, routers, settings, now)
	return err
}
