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
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	// RestoreReseedPath is the narrow Stage-1 control-plane endpoint permitted
	// while a restored enclave's post-restore entropy gate is frozen.
	RestoreReseedPath = "/enclave/restore-reseed"

	// PartitionReseedPath is the partition-mode Stage-1 endpoint permitted only for
	// roles with partition_reseed_allowed=true presenting a verified partition sub-epoch
	// certificate chain.
	PartitionReseedPath = "/partition/reseed"

	// HeaderPartitionSubEpochCert carries one or more strict raw base64url-encoded
	// serialized PartitionSubEpochCert protobufs forming a contiguous sub-epoch chain.
	HeaderPartitionSubEpochCert = "X-AgentMesh-Partition-SubEpoch-Cert"

	// RestoreReseedEntropyBytes is the required size of quorum_entropy.
	RestoreReseedEntropyBytes = 32

	// RestoreReseedNonceBytes is the required size of clone_nonce_hw.
	RestoreReseedNonceBytes = 32

	restoreReseedDomainTag       = "agentmesh:restore-reseed-resp:v1\x00"
	peerReseedCommitDomainTag    = "agentmesh:peer-reseed-commit:v2\x00"
	stage1PeerReseedHKDFInfo     = "agentmesh:stage1-peer-reseed:v1"
	maxPeerReseedParticipants    = 1024
	maxPeerReseedIDBytes         = 256
	maxRestoreReseedBiscuitBytes = 64 * 1024
)

// IsAllZeroBytes reports in constant time whether every byte in b is zero.
func IsAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// HasUnknownProtoFields recursively reports whether m or any nested message,
// repeated message element, or map-value message contains unknown fields.
func HasUnknownProtoFields(m protoreflect.Message) bool {
	if !m.IsValid() {
		return false
	}
	if len(m.GetUnknown()) > 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList():
			if fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind {
				list := v.List()
				for i := 0; i < list.Len(); i++ {
					if HasUnknownProtoFields(list.Get(i).Message()) {
						found = true
						return false
					}
				}
			}
		case fd.IsMap():
			if fd.MapValue().Kind() == protoreflect.MessageKind || fd.MapValue().Kind() == protoreflect.GroupKind {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					if HasUnknownProtoFields(mv.Message()) {
						found = true
						return false
					}
					return true
				})
				if found {
					return false
				}
			}
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			if HasUnknownProtoFields(v.Message()) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// ValidateVMGenID checks that vmgenid is a 16-byte ACPI VMGENID or 32-byte
// enclave-provided generation identifier.
func ValidateVMGenID(vmgenid []byte) error {
	if len(vmgenid) != 16 && len(vmgenid) != 32 {
		return fmt.Errorf("vmgenid must be 16 or 32 bytes (got %d)", len(vmgenid))
	}
	return nil
}

// CanonicalPartitionHeaderDigest returns SHA-256 over the length-prefixed slice of
// raw base64url PartitionSubEpochCert header tokens so PartitionReseedChallenge binds the
// exact presented certificate chain without comma/whitespace ambiguity.
func CanonicalPartitionHeaderDigest(tokens []string) [sha256.Size]byte {
	h := sha256.New()
	var lb [4]byte
	for _, tok := range tokens {
		binary.BigEndian.PutUint32(lb[:], uint32(len(tok)))
		_, _ = h.Write(lb[:])
		_, _ = h.Write([]byte(tok))
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// RestoreReseedResponsePayload builds the canonical domain-separated payload
// signed for resp, binding the caller's 32-byte clone_nonce_hw and canonical
// old_peer_id so responses cannot be replayed or swapped across twin clones.
// Note: RestoreReseedResponse has no sign_time field; freshness relies on the
// freshly drawn Stage-0 clone_nonce_hw (snapshotting strictly between Stage 0
// and Stage 2 with a frozen local seed would allow replaying that session's
// response against the same clone_nonce_hw). Unverified Roughtime anchors are
// rejected fail-closed until Roughtime verification is wired.
func RestoreReseedResponsePayload(resp *RestoreReseedResponse, reqNonce []byte, oldPeerID string) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("restore reseed response is nil")
	}
	if HasUnknownProtoFields(resp.ProtoReflect()) {
		return nil, errors.New("restore reseed response contains unknown protobuf fields")
	}
	if resp.GetRoughtime() != nil {
		return nil, errors.New("restore reseed response carries unverified roughtime anchor")
	}
	if len(reqNonce) != RestoreReseedNonceBytes || IsAllZeroBytes(reqNonce) {
		return nil, errors.New("restore reseed clone_nonce_hw must be 32 non-zero bytes")
	}
	if len(resp.GetQuorumEntropy()) != RestoreReseedEntropyBytes || IsAllZeroBytes(resp.GetQuorumEntropy()) {
		return nil, errors.New("restore reseed quorum_entropy must be 32 non-zero bytes")
	}
	if resp.GetQuorumMinEpoch() == 0 {
		return nil, errors.New("restore reseed quorum_min_epoch must be >= 1")
	}
	if len(resp.GetFreshBiscuit()) > maxRestoreReseedBiscuitBytes {
		return nil, fmt.Errorf("restore reseed fresh_biscuit exceeds %d bytes", maxRestoreReseedBiscuitBytes)
	}
	if oldPeerID == "" {
		return nil, errors.New("restore reseed old_peer_id is required")
	}
	pid, err := peer.Decode(oldPeerID)
	if err != nil || pid.String() != oldPeerID {
		return nil, fmt.Errorf("restore reseed old_peer_id %q is not a canonical peer ID", oldPeerID)
	}
	if kid := resp.GetSigningKeyId(); kid != 0 && !IsTier0RootKeyID(kid) {
		return nil, fmt.Errorf("restore reseed signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", kid)
	}
	candidate := proto.Clone(resp).(*RestoreReseedResponse)
	defer clear(candidate.QuorumEntropy)
	candidate.QuorumSignature = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(candidate)
	if err != nil {
		return nil, fmt.Errorf("marshal restore reseed response: %w", err)
	}
	defer clear(raw)

	out := make([]byte, 0, len(restoreReseedDomainTag)+len(reqNonce)+4+len(oldPeerID)+len(raw))
	out = append(out, restoreReseedDomainTag...)
	out = append(out, reqNonce...)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(oldPeerID)))
	out = append(out, lb[:]...)
	out = append(out, oldPeerID...)
	out = append(out, raw...)
	return out, nil
}

// SignRestoreReseedResponse stamps SigningKeyId (0 or Tier-0) and
// QuorumSignature onto resp, binding reqNonce and canonical oldPeerID.
func SignRestoreReseedResponse(resp *RestoreReseedResponse, reqNonce []byte, oldPeerID string, signingKeyID uint32, signer crypto.Signer) error {
	if resp == nil {
		return errors.New("restore reseed response is nil")
	}
	if IsNilInterfaceOrValue(signer) {
		return errors.New("restore reseed signer is nil")
	}
	if signingKeyID != 0 && !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("restore reseed signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", signingKeyID)
	}
	candidate := proto.Clone(resp).(*RestoreReseedResponse)
	defer clear(candidate.QuorumEntropy)
	candidate.SigningKeyId = signingKeyID
	payload, err := RestoreReseedResponsePayload(candidate, reqNonce, oldPeerID)
	if err != nil {
		return err
	}
	defer clear(payload)
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	resp.SigningKeyId = signingKeyID
	resp.QuorumSignature = sig
	return nil
}

// VerifyRestoreReseedResponse verifies the canonical signature and request
// binding (reqNonce, oldPeerID) of resp against trustedTier0 (when
// signing_key_id != 0) or trustedLegacy (when signing_key_id == 0 and no Tier-0
// keys are pinned).
func VerifyRestoreReseedResponse(resp *RestoreReseedResponse, reqNonce []byte, oldPeerID string, trustedLegacy []ed25519.PublicKey, trustedTier0 map[uint32]crypto.PublicKey) error {
	if resp == nil {
		return errors.New("restore reseed response is nil")
	}
	if len(resp.GetQuorumSignature()) == 0 {
		return errors.New("restore reseed response is missing quorum_signature")
	}
	payload, err := RestoreReseedResponsePayload(resp, reqNonce, oldPeerID)
	if err != nil {
		return err
	}
	defer clear(payload)
	if kid := resp.GetSigningKeyId(); kid != 0 {
		if !IsTier0RootKeyID(kid) {
			return fmt.Errorf("restore reseed signing_key_id 0x%08x is not a valid Tier-0 root key ID", kid)
		}
		pub, ok := trustedTier0[kid]
		if !ok || IsNilInterfaceOrValue(pub) {
			return fmt.Errorf("restore reseed signing_key_id 0x%08x is not trusted", kid)
		}
		if err := verifyCanonicalPayload(pub, payload, resp.GetQuorumSignature()); err != nil {
			return fmt.Errorf("restore reseed signature invalid: %w", err)
		}
		return nil
	}
	if len(trustedTier0) > 0 {
		return errors.New("untagged restore reseed response (signing_key_id=0) rejected when Tier-0 keys are pinned")
	}
	if len(trustedLegacy) == 0 {
		return errors.New("no trusted legacy control plane key to verify untagged restore reseed response")
	}
	for _, pub := range trustedLegacy {
		if verifyCanonicalPayload(pub, payload, resp.GetQuorumSignature()) == nil {
			return nil
		}
	}
	return errors.New("restore reseed response is not signed by any trusted control plane key")
}

func validatePeerReseedLabel(label, kind string) error {
	if label == "" || strings.TrimSpace(label) != label {
		return fmt.Errorf("%s must be non-empty and trimmed", kind)
	}
	if len(label) > maxPeerReseedIDBytes {
		return fmt.Errorf("%s exceeds %d bytes", kind, maxPeerReseedIDBytes)
	}
	if !utf8.ValidString(label) {
		return fmt.Errorf("%s must be valid UTF-8", kind)
	}
	return nil
}

func validatePeerReseedSessionParams(quorumEpoch uint64, cloneNonceHW []byte, oldPeerID string) error {
	if quorumEpoch == 0 {
		return errors.New("peer reseed quorum_epoch must be >= 1")
	}
	if len(cloneNonceHW) != RestoreReseedNonceBytes || IsAllZeroBytes(cloneNonceHW) {
		return errors.New("peer reseed clone_nonce_hw must be 32 non-zero bytes")
	}
	if oldPeerID == "" || len(oldPeerID) > maxPeerReseedIDBytes || !utf8.ValidString(oldPeerID) {
		return errors.New("peer reseed old_peer_id is missing or invalid")
	}
	pid, err := peer.Decode(oldPeerID)
	if err != nil || pid.String() != oldPeerID {
		return fmt.Errorf("peer reseed old_peer_id %q is not a canonical peer ID", oldPeerID)
	}
	return nil
}

// ComputePeerReseedCommit computes a participant's session-bound Round-1
// SHA-256 commitment for the STAGE_1_PEER_RESEED 2-round commit-reveal coin
// toss. Binding (quorumEpoch, cloneNonceHW, oldPeerID) prevents cross-session
// replay of a previously revealed (commit, reveal) pair to bias the XOR output.
func ComputePeerReseedCommit(operatorDomain, participantID string, quorumEpoch uint64, cloneNonceHW []byte, oldPeerID string, reveal []byte) ([sha256.Size]byte, error) {
	if err := validatePeerReseedLabel(operatorDomain, "operator domain"); err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := validatePeerReseedLabel(participantID, "participant ID"); err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := validatePeerReseedSessionParams(quorumEpoch, cloneNonceHW, oldPeerID); err != nil {
		return [sha256.Size]byte{}, err
	}
	if len(reveal) != RestoreReseedEntropyBytes {
		return [sha256.Size]byte{}, fmt.Errorf("reveal must be %d bytes (got %d)", RestoreReseedEntropyBytes, len(reveal))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(peerReseedCommitDomainTag))
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], quorumEpoch)
	_, _ = h.Write(ep[:])
	_, _ = h.Write(cloneNonceHW)
	writeStr := func(s string) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		_, _ = h.Write(lb[:])
		_, _ = h.Write([]byte(s))
	}
	writeStr(oldPeerID)
	writeStr(operatorDomain)
	writeStr(participantID)
	_, _ = h.Write(reveal)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

type peerReseedCommitEntry struct {
	domain string
	commit [sha256.Size]byte
}

// PeerReseedSession runs a single-use STAGE_1_PEER_RESEED 2-round commit-reveal
// coin toss across >= threshold distinct attested operator domains and
// participant IDs. Round 2 cannot accept new commits, and Finalize requires
// every committed participant to reveal so a rushing adversary cannot
// selectively abort to bias the XOR output (on abort, call Abort and start a
// fresh session without the aborting peer).
type PeerReseedSession struct {
	mu             sync.Mutex
	threshold      int
	quorumEpoch    uint64
	cloneNonceHW   [RestoreReseedNonceBytes]byte
	oldPeerID      string
	commits        map[string]peerReseedCommitEntry
	seenDomains    map[string]bool
	reveals        map[string][]byte
	revealsStarted bool
	finalized      bool
}

// NewPeerReseedSession initializes a single-use STAGE_1_PEER_RESEED session.
func NewPeerReseedSession(threshold int, quorumEpoch uint64, cloneNonceHW []byte, oldPeerID string) (*PeerReseedSession, error) {
	if threshold < 2 || threshold > maxPeerReseedParticipants {
		return nil, fmt.Errorf("peer reseed threshold %d out of range [2, %d]", threshold, maxPeerReseedParticipants)
	}
	if err := validatePeerReseedSessionParams(quorumEpoch, cloneNonceHW, oldPeerID); err != nil {
		return nil, err
	}
	s := &PeerReseedSession{
		threshold:   threshold,
		quorumEpoch: quorumEpoch,
		oldPeerID:   oldPeerID,
		commits:     make(map[string]peerReseedCommitEntry, threshold),
		seenDomains: make(map[string]bool, threshold),
		reveals:     make(map[string][]byte, threshold),
	}
	copy(s.cloneNonceHW[:], cloneNonceHW)
	return s, nil
}

// Abort immediately zeroes all recorded reveals, commits, and session nonce
// material and marks the session closed so no further calls succeed.
func (s *PeerReseedSession) Abort() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scrubLocked()
	s.finalized = true
}

func (s *PeerReseedSession) scrubLocked() {
	for id, r := range s.reveals {
		clear(r)
		delete(s.reveals, id)
	}
	clear(s.commits)
	clear(s.seenDomains)
	clear(s.cloneNonceHW[:])
}

// AddCommit records a Round-1 commitment from an attested participant.
// Duplicate participant IDs, duplicate (case-insensitive) operator domains,
// all-zero commits, and late commits after Round 2 begins are rejected.
func (s *PeerReseedSession) AddCommit(operatorDomain, participantID string, commit [sha256.Size]byte) error {
	if s == nil {
		return errors.New("peer reseed session is nil")
	}
	if err := validatePeerReseedLabel(operatorDomain, "operator domain"); err != nil {
		return err
	}
	if err := validatePeerReseedLabel(participantID, "participant ID"); err != nil {
		return err
	}
	if IsAllZeroBytes(commit[:]) {
		return errors.New("commit digest must be non-zero")
	}
	normDomain := strings.ToLower(operatorDomain)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return errors.New("peer reseed session already finalized")
	}
	if s.revealsStarted {
		return errors.New("cannot accept commit after reveal phase has started")
	}
	if len(s.commits) >= maxPeerReseedParticipants {
		return fmt.Errorf("peer reseed commit count exceeds %d", maxPeerReseedParticipants)
	}
	if _, dup := s.commits[participantID]; dup {
		return fmt.Errorf("duplicate commit for participant %q", participantID)
	}
	if s.seenDomains[normDomain] {
		return fmt.Errorf("duplicate commit for operator domain %q", operatorDomain)
	}
	s.commits[participantID] = peerReseedCommitEntry{domain: operatorDomain, commit: commit}
	s.seenDomains[normDomain] = true
	return nil
}

// AddReveal verifies and records a Round-2 reveal for a previously committed
// participant. Locks out further AddCommit calls once a valid participant enters Round 2.
func (s *PeerReseedSession) AddReveal(participantID string, reveal []byte) error {
	if s == nil {
		return errors.New("peer reseed session is nil")
	}
	if len(reveal) != RestoreReseedEntropyBytes {
		return fmt.Errorf("reveal must be %d bytes (got %d)", RestoreReseedEntropyBytes, len(reveal))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return errors.New("peer reseed session already finalized")
	}
	if len(s.commits) < s.threshold {
		return fmt.Errorf("cannot start reveal phase with %d commits (need >= %d)", len(s.commits), s.threshold)
	}
	entry, ok := s.commits[participantID]
	if !ok {
		return fmt.Errorf("uncommitted participant %q", participantID)
	}
	if _, dup := s.reveals[participantID]; dup {
		return fmt.Errorf("duplicate reveal for participant %q", participantID)
	}
	want, err := ComputePeerReseedCommit(entry.domain, participantID, s.quorumEpoch, s.cloneNonceHW[:], s.oldPeerID, reveal)
	if err != nil {
		return err
	}
	s.revealsStarted = true
	if subtle.ConstantTimeCompare(want[:], entry.commit[:]) != 1 {
		return fmt.Errorf("reveal for participant %q does not match Round-1 commitment", participantID)
	}
	s.reveals[participantID] = slices.Clone(reveal)
	return nil
}

// Finalize derives the 32-byte quorum_entropy via HKDF-SHA256 over the XOR of
// all reveals bound to (clone_nonce_hw, old_peer_id, quorum_epoch), then zeroes
// all reveal, commit, and nonce buffers and marks the session finalized.
func (s *PeerReseedSession) Finalize() ([RestoreReseedEntropyBytes]byte, error) {
	if s == nil {
		return [RestoreReseedEntropyBytes]byte{}, errors.New("peer reseed session is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return [RestoreReseedEntropyBytes]byte{}, errors.New("peer reseed session already finalized")
	}
	if len(s.commits) < s.threshold {
		return [RestoreReseedEntropyBytes]byte{}, fmt.Errorf("only %d commits recorded (need >= %d)", len(s.commits), s.threshold)
	}
	if len(s.reveals) != len(s.commits) {
		return [RestoreReseedEntropyBytes]byte{}, fmt.Errorf("only %d of %d committed participants revealed", len(s.reveals), len(s.commits))
	}
	ids := make([]string, 0, len(s.reveals))
	for id := range s.reveals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var xorBuf [RestoreReseedEntropyBytes]byte
	for _, id := range ids {
		r := s.reveals[id]
		for i := range xorBuf {
			xorBuf[i] ^= r[i]
		}
	}
	salt := make([]byte, 0, RestoreReseedNonceBytes+4+len(s.oldPeerID)+8)
	salt = append(salt, s.cloneNonceHW[:]...)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(s.oldPeerID)))
	salt = append(salt, lb[:]...)
	salt = append(salt, s.oldPeerID...)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], s.quorumEpoch)
	salt = append(salt, ep[:]...)

	s.scrubLocked()
	s.finalized = true
	defer clear(xorBuf[:])
	defer clear(salt)
	if IsAllZeroBytes(xorBuf[:]) {
		return [RestoreReseedEntropyBytes]byte{}, errors.New("degenerate all-zero combined reveal")
	}

	prk, err := hkdf.Extract(sha256.New, xorBuf[:], salt)
	if err != nil {
		return [RestoreReseedEntropyBytes]byte{}, fmt.Errorf("hkdf extract: %w", err)
	}
	defer clear(prk)
	derived, err := hkdf.Expand(sha256.New, prk, stage1PeerReseedHKDFInfo, RestoreReseedEntropyBytes)
	if err != nil {
		return [RestoreReseedEntropyBytes]byte{}, fmt.Errorf("hkdf expand: %w", err)
	}
	defer clear(derived)
	var out [RestoreReseedEntropyBytes]byte
	copy(out[:], derived)
	return out, nil
}
