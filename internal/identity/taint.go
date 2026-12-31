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

package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
)

const (
	// MaxDeclassifyTTL caps the maximum lifetime of a single-shot P-256
	// tp_declassify third-party block.
	MaxDeclassifyTTL = 60 * time.Second
)

// ErrFlowTaintDenied indicates that monotonic information-flow tainting blocked
// an outbound request to a denied FlowRole.
var ErrFlowTaintDenied = errors.New("request denied by monotonic information-flow taint")

// DeclassifyPayloadDigest computes the domain-separated 32-byte commitment
// bound inside tp_declassify(..., payload_sha256, ...):
//
//	SHA-256("agentmesh:declassify:v1:" || peer_id || 0x00 || bigEndian(clone_gen) || payload)
//
// Binding peer_id and clone_gen prevents a single-shot declassification grant
// from being replayed across peers, snapshot clones, or mutated payloads.
func DeclassifyPayloadDigest(peerID string, cloneGen uint64, payload []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:declassify:v1:"))
	h.Write([]byte(peerID))
	h.Write([]byte{0x00})
	var genBuf [8]byte
	binary.BigEndian.PutUint64(genBuf[:], cloneGen)
	h.Write(genBuf[:])
	h.Write(payload)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// DeclassifyHTTPPayloadDigest computes the domain-separated 32-byte commitment
// for an HTTP request bound inside tp_declassify(..., payload_sha256, ...):
//
//	SHA-256("agentmesh:declassify-http:v1:" || peer_id || 0x00 || bigEndian(clone_gen)
//	        || len32(METHOD) || METHOD || len32(path) || path
//	        || len32(rawQuery) || rawQuery || len32(contentType) || contentType
//	        || body)
//
// Binding method, exact forwarded path, raw query, and canonical bare
// Content-Type alongside the body (while stripping all non-allowlisted headers)
// prevents empty-body GET/DELETE reuse and header/path covert channels.
func DeclassifyHTTPPayloadDigest(peerID string, cloneGen uint64, method, path, rawQuery, contentType string, body []byte) [sha256.Size]byte {
	writeLenPrefixed := func(h interface{ Write([]byte) (int, error) }, s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	h := sha256.New()
	h.Write([]byte("agentmesh:declassify-http:v1:"))
	h.Write([]byte(peerID))
	h.Write([]byte{0x00})
	var genBuf [8]byte
	binary.BigEndian.PutUint64(genBuf[:], cloneGen)
	h.Write(genBuf[:])
	writeLenPrefixed(h, strings.ToUpper(strings.TrimSpace(method)))
	writeLenPrefixed(h, path)
	writeLenPrefixed(h, rawQuery)
	writeLenPrefixed(h, strings.ToLower(strings.TrimSpace(contentType)))
	h.Write(body)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// DeclassifyNonceKey computes the canonical 32-byte lookup key for a
// (declassifierKeyHash, nonce) pair used in enclave epoch tracking and replay
// caches.
func DeclassifyNonceKey(keyHash [sha256.Size]byte, nonce []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(keyHash[:])
	h.Write(nonce)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// TaintFloor holds the monotonic taint state recorded in enclave memory for a
// single TaintDomainID (e.g., Linux SO_PEERPIDFD -> cgroup v2 inode) so a
// workload cannot bypass tainting by replaying an older pre-taint or
// pre-re-taint Biscuit.
type TaintFloor struct {
	DomainID    uint64
	TaintEpoch  uint64
	TaintLabels []string
	DeniedRoles []api.FlowRole

	// DeclassifyEpochs maps DeclassifyNonceKey(keyHash, nonce) to the enclave
	// TaintEpoch at which that declassification was registered. When
	// TaintEpoch > 0, a tp_declassify block can clear this EnclaveFloor ONLY if
	// it was registered at an epoch >= TaintEpoch (preventing replay of an
	// earlier tp_declassify after a subsequent PRIVATE_DATA / UNTRUSTED_INPUT
	// taint event).
	DeclassifyEpochs map[[sha256.Size]byte]uint64
}

// TaintEvaluationRequest carries the wire context and verification handles for
// chronological evaluation of tar_block and tp_declassify chains.
type TaintEvaluationRequest struct {
	TaskRequest     api.TaskRequestContext
	DestinationOnly bool

	// TargetFlowRoles are the configured FlowRoles of the destination service
	// or egress endpoint (e.g. FLOW_ROLE_EXTERNAL_EGRESS, FLOW_ROLE_UNTRUSTED_INPUT).
	TargetFlowRoles []api.FlowRole

	// TargetScope is the exact scope string required to match tp_declassify
	// (e.g., "egress://api.example.com@<peerID>" or "egress://api.example.com").
	TargetScope string

	// AllowedTargetScopes optionally lists multiple acceptable exact target
	// scopes (for example, both egress-peer-pinned and canonical egress scope
	// at the Control Plane) without first-block shadowing.
	AllowedTargetScopes []string

	// PayloadSHA256 is the 32-byte DeclassifyPayloadDigest for the exact
	// outbound payload being evaluated for single-shot declassification.
	PayloadSHA256 []byte

	// EnclaveFloor, when non-nil, enforces the enclave's monotonic taint floor
	// for the caller's TaintDomainID against pre-taint token replay.
	EnclaveFloor *TaintFloor

	// DeclassifyNonceCache tracks single-use tp_declassify nonces. Required
	// (fail-closed) whenever a tp_declassify block is relied on to clear taint.
	DeclassifyNonceCache *HWPoPNonceCache

	// PreCheckOnly checks replay status without consuming nonces (used on
	// multi-pass verifiers prior to the final authorization pass).
	PreCheckOnly bool

	// AllowedConsumedNonces optionally lists exact DeclassifyNonceKey digests
	// already consumed by the outer request verifier for this exact in-flight
	// request (valid only when PreCheckOnly is true and DeclassifyNonceCache is
	// non-nil). Downstream same-request verifiers (such as brokered egress STS
	// token minting) verify full signature, expiry, target scope,
	// payload_sha256, and enclave floor while confirming each relied-on nonce
	// is present in both AllowedConsumedNonces and DeclassifyNonceCache.
	AllowedConsumedNonces [][sha256.Size]byte

	// Authorizer, when non-nil, cryptographically verifies any relied-on
	// tp_declassify third-party block and Block-0 declassifier_key directly
	// inside the root-verified Biscuit Authorizer.
	Authorizer biscuit.Authorizer

	Now time.Time
}

// TaintChainOutcome summarizes the evaluated state after scanning blocks 1..k.
type TaintChainOutcome struct {
	ActiveTaintLabels   []string
	ActiveDeniedRoles   []api.FlowRole
	PinnedToolManifests map[string][sha256.Size]byte
	TaintDomainID       uint64
	UsedDeclassify      bool
	ApproverID          string
	ConsumedNonceKeys   [][sha256.Size]byte
}

type chainEvent struct {
	blockIndex int
	tar        *api.TaskAuthorizationRule
	declassify *ParsedThirdPartyBlock
}

// EvaluateTaskAndTaintChain chronologically scans appended tar_block and
// tp_declassify blocks in strict block-index order (1..k), enforcing:
//  1. Standard TaskAuthorizationRule intersection and expire_time monotonicity
//     (never bypassed by tp_declassify).
//  2. Monotonic taint_labels, denied_roles, taint_domain_id consistency, and
//     conflict-free pinned_tool_manifests accumulation.
//  3. Chronological chain-prefix P-256 tp_declassify clearing ONLY taint
//     accumulated at block indices < j for an exact target_scope, exact
//     domain-separated payload_sha256, valid <=60s expiry, verified Block-0
//     declassifier_key + Authorizer trust scope, and single-use nonce.
//  4. Re-tainting by any tar_block at index > j, and enclave floor enforcement
//     preventing pre-taint Biscuit replay.
func EvaluateTaskAndTaintChain(parsed *ParsedInboundBiscuit, req TaintEvaluationRequest) (*TaintChainOutcome, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	for _, r := range req.TargetFlowRoles {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED {
			if err := api.ValidateFlowRole(r); err != nil {
				return nil, fmt.Errorf("invalid target flow role: %w", err)
			}
		}
	}

	var events []chainEvent
	if parsed != nil {
		if len(parsed.TaskRules) != len(parsed.TARBlockIndices) {
			return nil, fmt.Errorf("inconsistent parsed TAR block index metadata (%d rules vs %d indices)", len(parsed.TaskRules), len(parsed.TARBlockIndices))
		}
		for i, tar := range parsed.TaskRules {
			events = append(events, chainEvent{
				blockIndex: parsed.TARBlockIndices[i],
				tar:        tar,
			})
		}
		for _, tp := range parsed.ThirdPartyBlocks {
			if tp != nil && tp.Kind == api.FactTPDeclassify {
				events = append(events, chainEvent{
					blockIndex: tp.BlockIndex,
					declassify: tp,
				})
			}
		}
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].blockIndex < events[j].blockIndex
	})
	for i := 1; i < len(events); i++ {
		if events[i].blockIndex <= events[i-1].blockIndex {
			return nil, fmt.Errorf("duplicate or non-monotonic block index %d in taint chain", events[i].blockIndex)
		}
	}

	activeLabels := make(map[string]bool)
	activeDeniedRoles := make(map[api.FlowRole]bool)
	pinnedManifests := make(map[string][sha256.Size]byte)
	var tokenDomainID uint64

	// Track which roles and labels were explicitly asserted in a tar_block and
	// then cleared by a subsequent matching tp_declassify whose enclave epoch
	// (when EnclaveFloor.TaintEpoch > 0) is current, so an EnclaveFloor cannot
	// be bypassed by replaying a pre-taint or pre-re-taint Biscuit.
	clearedRoles := make(map[api.FlowRole]bool)
	clearedLabels := make(map[string]bool)
	floorClearedRoles := make(map[api.FlowRole]bool)
	floorClearedLabels := make(map[string]bool)

	var appliedDeclassifies []*ParsedThirdPartyBlock
	var lastApproverID string

	for _, ev := range events {
		if ev.tar != nil {
			block := ev.tar
			if req.DestinationOnly {
				if err := api.EvaluateTaskRulesForDestination([]*api.TaskAuthorizationRule{block}, req.TaskRequest.ServiceType, req.TaskRequest.ServiceName, now); err != nil {
					return nil, err
				}
			} else {
				if err := api.EvaluateTaskRules([]*api.TaskAuthorizationRule{block}, req.TaskRequest, now); err != nil {
					return nil, err
				}
			}

			if did := block.GetTaintDomainId(); did != 0 {
				if tokenDomainID != 0 && tokenDomainID != did {
					return nil, fmt.Errorf("%w: conflicting taint_domain_id %d vs %d across TAR chain", ErrFlowTaintDenied, tokenDomainID, did)
				}
				tokenDomainID = did
			}

			for _, lbl := range block.GetTaintLabels() {
				activeLabels[lbl] = true
				delete(clearedLabels, lbl)
				delete(floorClearedLabels, lbl)
			}
			for _, dr := range block.GetDeniedRoles() {
				activeDeniedRoles[dr] = true
				delete(clearedRoles, dr)
				delete(floorClearedRoles, dr)
			}
			for svc, rawDigest := range block.GetPinnedToolManifests() {
				if len(rawDigest) != sha256.Size {
					return nil, fmt.Errorf("%w: invalid pinned manifest digest length for %q", api.ErrToolManifestMismatch, svc)
				}
				var d [sha256.Size]byte
				copy(d[:], rawDigest)
				if existing, exists := pinnedManifests[svc]; exists && existing != d {
					return nil, fmt.Errorf("%w: conflicting pinned_tool_manifests for %q in TAR chain", api.ErrToolManifestMismatch, svc)
				}
				pinnedManifests[svc] = d
			}
			continue
		}

		if ev.declassify != nil {
			tp := ev.declassify
			dec := tp.Declassify
			if dec == nil {
				continue
			}
			if !declassifyMatchesRequest(tp, req, now) {
				continue
			}
			// Fail closed: tp_declassify cryptographic authenticity MUST be
			// verified inside a root-verified Biscuit Authorizer (external ECDSA
			// signature + Block-0 declassifier_key pin).
			if req.Authorizer == nil {
				return nil, fmt.Errorf("tp_declassify block %d requires a root-verified Authorizer", tp.BlockIndex)
			}
			if err := verifyDeclassifyInAuthorizer(req.Authorizer, tp); err != nil {
				return nil, fmt.Errorf("tp_declassify block %d cryptographic verification failed: %w", tp.BlockIndex, err)
			}

			// Check replay cache without consuming yet (consumed atomically
			// below only if this declassification is actually relied upon and
			// the entire chain authorizes the request).
			if req.DeclassifyNonceCache == nil {
				return nil, errors.New("tp_declassify nonce cache is not configured")
			}
			nk := DeclassifyNonceKey(tp.KeyHash, dec.Nonce)
			if req.PreCheckOnly && slices.Contains(req.AllowedConsumedNonces, nk) {
				if !req.DeclassifyNonceCache.IsReplayed(tp.KeyHash, dec.Nonce, now) {
					return nil, errors.New("tp_declassify nonce was not consumed by outer verifier")
				}
			} else if req.DeclassifyNonceCache.IsReplayed(tp.KeyHash, dec.Nonce, now) {
				return nil, errors.New("tp_declassify nonce replay detected")
			}

			canClearFloor := true
			if req.EnclaveFloor != nil {
				if req.EnclaveFloor.DomainID != 0 && tokenDomainID != req.EnclaveFloor.DomainID {
					canClearFloor = false
				}
				if req.EnclaveFloor.TaintEpoch > 0 {
					nk := DeclassifyNonceKey(tp.KeyHash, dec.Nonce)
					recEpoch, ok := req.EnclaveFloor.DeclassifyEpochs[nk]
					if !ok || recEpoch < req.EnclaveFloor.TaintEpoch {
						canClearFloor = false
					}
				}
			}

			clearedAny := false
			for _, c := range dec.Clears {
				switch c.Kind {
				case "taint_label":
					if activeLabels[c.Value] {
						delete(activeLabels, c.Value)
						clearedLabels[c.Value] = true
						if canClearFloor {
							floorClearedLabels[c.Value] = true
						}
						clearedAny = true
					}
				case "flow_role":
					role, err := api.ParseFlowRole(c.Value)
					if err != nil {
						return nil, fmt.Errorf("invalid flow_role %q in tp_declassify_clear: %w", c.Value, err)
					}
					if activeDeniedRoles[role] {
						delete(activeDeniedRoles, role)
						clearedRoles[role] = true
						if canClearFloor {
							floorClearedRoles[role] = true
						}
						clearedAny = true
					}
				}
			}
			if clearedAny {
				appliedDeclassifies = append(appliedDeclassifies, tp)
				lastApproverID = dec.ApproverID
			}
		}
	}

	// Enforce monotonic enclave floor (anti-pre-taint-replay):
	// Any floor domain mismatch fails closed, and any floor label/role that was
	// not explicitly present in a tar_block and validly cleared by a subsequent
	// tp_declassify remains active.
	if req.EnclaveFloor != nil {
		if req.EnclaveFloor.DomainID != 0 && tokenDomainID != 0 && tokenDomainID != req.EnclaveFloor.DomainID {
			return nil, fmt.Errorf("%w: token taint_domain_id %d does not match caller domain %d", ErrFlowTaintDenied, tokenDomainID, req.EnclaveFloor.DomainID)
		}
		if tokenDomainID == 0 {
			tokenDomainID = req.EnclaveFloor.DomainID
		}
		for _, lbl := range req.EnclaveFloor.TaintLabels {
			if !floorClearedLabels[lbl] {
				activeLabels[lbl] = true
			}
		}
		for _, dr := range req.EnclaveFloor.DeniedRoles {
			if !floorClearedRoles[dr] {
				activeDeniedRoles[dr] = true
			}
		}
	}

	// Check whether any target FlowRole is currently denied.
	reliedOnRoleClear := false
	for _, targetRole := range req.TargetFlowRoles {
		if targetRole == api.FlowRole_FLOW_ROLE_UNSPECIFIED {
			continue
		}
		if activeDeniedRoles[targetRole] {
			name, _ := api.FlowRoleName(targetRole)
			return nil, fmt.Errorf("%w: target flow_role %q is denied", ErrFlowTaintDenied, name)
		}
		if clearedRoles[targetRole] {
			reliedOnRoleClear = true
		}
	}

	// If this request is only permitted because tp_declassify cleared a target
	// FlowRole, EVERY active taint label accumulated prior to (or after!) the
	// declassification must ALSO be cleared so partial label declassification
	// cannot exfiltrate uncleared sensitive data.
	if reliedOnRoleClear && len(activeLabels) > 0 {
		remaining := make([]string, 0, len(activeLabels))
		for lbl := range activeLabels {
			remaining = append(remaining, lbl)
		}
		sort.Strings(remaining)
		return nil, fmt.Errorf("%w: tp_declassify left uncleared taint labels %v", ErrFlowTaintDenied, remaining)
	}

	// Consume single-use nonces atomically ONLY when this request actually
	// relied on tp_declassify to clear a target role (and not in PreCheckOnly).
	usedDeclassify := false
	var consumedNonceKeys [][sha256.Size]byte
	if reliedOnRoleClear && len(appliedDeclassifies) > 0 {
		if req.DeclassifyNonceCache == nil {
			return nil, errors.New("tp_declassify nonce cache is not configured")
		}
		for _, tp := range appliedDeclassifies {
			dec := tp.Declassify
			nk := DeclassifyNonceKey(tp.KeyHash, dec.Nonce)
			if req.PreCheckOnly {
				if slices.Contains(req.AllowedConsumedNonces, nk) {
					if !req.DeclassifyNonceCache.IsReplayed(tp.KeyHash, dec.Nonce, now) {
						return nil, errors.New("tp_declassify nonce was not consumed by outer verifier")
					}
				} else if req.DeclassifyNonceCache.IsReplayed(tp.KeyHash, dec.Nonce, now) {
					return nil, errors.New("tp_declassify nonce replay detected")
				}
			} else {
				if !req.DeclassifyNonceCache.CheckAndMark(tp.KeyHash, dec.Nonce, dec.Expiry, now) {
					return nil, errors.New("tp_declassify nonce replay detected")
				}
				consumedNonceKeys = append(consumedNonceKeys, nk)
			}
		}
		usedDeclassify = true
	}

	outLabels := make([]string, 0, len(activeLabels))
	for l := range activeLabels {
		outLabels = append(outLabels, l)
	}
	sort.Strings(outLabels)

	outRoles := make([]api.FlowRole, 0, len(activeDeniedRoles))
	for r := range activeDeniedRoles {
		outRoles = append(outRoles, r)
	}
	sort.Slice(outRoles, func(i, j int) bool { return outRoles[i] < outRoles[j] })

	return &TaintChainOutcome{
		ActiveTaintLabels:   outLabels,
		ActiveDeniedRoles:   outRoles,
		PinnedToolManifests: pinnedManifests,
		TaintDomainID:       tokenDomainID,
		UsedDeclassify:      usedDeclassify,
		ApproverID:          lastApproverID,
		ConsumedNonceKeys:   consumedNonceKeys,
	}, nil
}

func declassifyMatchesRequest(tp *ParsedThirdPartyBlock, req TaintEvaluationRequest, now time.Time) bool {
	if tp == nil || tp.Declassify == nil {
		return false
	}
	dec := tp.Declassify
	if dec.Expiry.IsZero() || now.After(dec.Expiry) {
		return false
	}
	if dec.Expiry.Sub(now) > MaxDeclassifyTTL+HWPoPClockSkew {
		return false
	}
	scopeOK := (req.TargetScope != "" && dec.TargetScope == req.TargetScope) ||
		slices.Contains(req.AllowedTargetScopes, dec.TargetScope)
	if !scopeOK {
		return false
	}
	if len(req.PayloadSHA256) != sha256.Size {
		return false
	}
	if subtle.ConstantTimeCompare(dec.PayloadSHA256[:], req.PayloadSHA256) != 1 {
		return false
	}
	return true
}

func verifyDeclassifyInAuthorizer(authorizer biscuit.Authorizer, tp *ParsedThirdPartyBlock) error {
	if authorizer == nil || tp == nil || tp.Declassify == nil {
		return errors.New("missing authorizer or tp_declassify block")
	}
	// Verify Block-0 declassifier_key pin directly in the root-verified authorizer.
	pinFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_dk", IDs: []biscuit.Term{biscuit.Variable("h")}},
		Body: []biscuit.Predicate{{Name: api.FactDeclassifierKey, IDs: []biscuit.Term{biscuit.Variable("h")}}},
	})
	if err != nil {
		return fmt.Errorf("query %s: %w", api.FactDeclassifierKey, err)
	}
	pinned := false
	for _, f := range pinFacts {
		if len(f.IDs) == 1 {
			if raw, ok := f.IDs[0].(biscuit.Bytes); ok && len(raw) == sha256.Size {
				var h [sha256.Size]byte
				copy(h[:], raw)
				if h == tp.KeyHash {
					pinned = true
					break
				}
			}
		}
	}
	if !pinned {
		return errors.New("tp_declassify key is not pinned in verified Block-0 declassifier_key")
	}

	tpPK, err := biscuit.PublicKeyFrom(tp.PublicKey)
	if err != nil {
		return fmt.Errorf("build tp_declassify trust scope: %w", err)
	}
	trustScope := biscuit.TrustingPublicKey(tpPK)
	dec := tp.Declassify
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_dec", IDs: []biscuit.Term{biscuit.Variable("a")}},
		Body: []biscuit.Predicate{{
			Name: api.FactTPDeclassify,
			IDs: []biscuit.Term{
				biscuit.Variable("a"),
				biscuit.String(dec.TargetScope),
				biscuit.Bytes(slices.Clone(dec.PayloadSHA256[:])),
				biscuit.Bytes(slices.Clone(dec.Nonce)),
				biscuit.Date(dec.Expiry.UTC()),
			},
		}},
		Scopes: []biscuit.Scope{trustScope},
	})
	if err != nil {
		return fmt.Errorf("query tp_declassify fact: %w", err)
	}
	if len(facts) == 0 {
		return errors.New("tp_declassify fact did not verify under external public key")
	}
	return nil
}

// ExtractAuthorityToolManifests reads Block-0 mcp_tool_manifest("mcp", "<svc>", <32B>)
// facts from a root-verified Biscuit Authorizer. Fails closed if two Block-0 facts
// pin conflicting digests for the same service.
func ExtractAuthorityToolManifests(authorizer biscuit.Authorizer) (map[string][sha256.Size]byte, error) {
	if authorizer == nil {
		return nil, nil
	}
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{
			Name: "q_mm",
			IDs:  []biscuit.Term{biscuit.Variable("t"), biscuit.Variable("s"), biscuit.Variable("d")},
		},
		Body: []biscuit.Predicate{{
			Name: api.FactMCPToolManifest,
			IDs:  []biscuit.Term{biscuit.Variable("t"), biscuit.Variable("s"), biscuit.Variable("d")},
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", api.FactMCPToolManifest, err)
	}
	if len(facts) == 0 {
		return nil, nil
	}
	out := make(map[string][sha256.Size]byte, len(facts))
	for _, f := range facts {
		if len(f.IDs) != 3 {
			continue
		}
		typ, okT := f.IDs[0].(biscuit.String)
		svc, okS := f.IDs[1].(biscuit.String)
		raw, okD := f.IDs[2].(biscuit.Bytes)
		if !okT || !okS || !okD || strings.ToLower(string(typ)) != api.ServiceTypeStringMCP || len(raw) != sha256.Size {
			return nil, fmt.Errorf("%w: malformed Block-0 %s fact", api.ErrToolManifestMismatch, api.FactMCPToolManifest)
		}
		key := api.MCPServicePrefix + string(svc)
		var d [sha256.Size]byte
		copy(d[:], raw)
		if prev, exists := out[key]; exists && prev != d {
			return nil, fmt.Errorf("%w: conflicting Block-0 %s digests for %q", api.ErrToolManifestMismatch, api.FactMCPToolManifest, key)
		}
		out[key] = d
	}
	return out, nil
}

// MergePinnedToolManifests combines pinned MCP tool-manifest SHA-256 digests
// from multiple authoritative sources (ServiceInfo, Block-0 facts, TAR blocks)
// for canonical service key "mcp://<name>", failing closed if any two non-empty
// sources disagree.
func MergePinnedToolManifests(digests ...[]byte) ([sha256.Size]byte, bool, error) {
	var out [sha256.Size]byte
	has := false
	for _, raw := range digests {
		if len(raw) == 0 {
			continue
		}
		if len(raw) != sha256.Size {
			return out, false, fmt.Errorf("%w: pinned manifest digest length %d != %d", api.ErrToolManifestMismatch, len(raw), sha256.Size)
		}
		var d [sha256.Size]byte
		copy(d[:], raw)
		if has && subtle.ConstantTimeCompare(out[:], d[:]) != 1 {
			return out, false, fmt.Errorf("%w: conflicting pinned tool manifest digests across policy/token sources", api.ErrToolManifestMismatch)
		}
		out = d
		has = true
	}
	return out, has, nil
}
