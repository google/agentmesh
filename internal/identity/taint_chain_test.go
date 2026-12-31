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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestTaintDeclassifyInvariantsAndWireSealing proves all 6 P-256
// tp_declassify chronological chain-prefix invariants, monotonic EnclaveFloor
// anti-replay, and unsealed enclave handle vs. sealed wire-copy separation.
func TestTaintDeclassifyInvariantsAndWireSealing(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(t)
	otherPeer := newTestPeerID(t)
	_, nodeHWHash, _ := newTestP256Signer(t)
	approverSigner, approverKeyHash, approverPubBytes := newTestP256Signer(t)
	tupleDigest := sha256.Sum256([]byte("enclave-tuple-digest"))
	now := time.Now().UTC().Truncate(time.Second)

	role := &api.PolicyRole{
		Name:                         "taint-agent",
		AllowedServices:              []string{"egress://api.example.com", "egress://search.untrusted.example"},
		AllowedTargets:               []string{"*"},
		MinHwTier:                    api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		AllowedDeclassifierKeyHashes: [][]byte{approverKeyHash[:]},
	}

	// Mint Tier-1 enclave Biscuit pinned to approverKeyHash (Tier-3 human FIDO2 approver).
	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "agent-enclave"}, nil, nodePeer, now.Add(time.Hour),
		[]string{"taint-agent"}, []*api.PolicyRole{role}, nil, nil,
		&HardwarePosture{
			Tier:        api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			Family:      "sev_snp",
			CapMask:     api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave | api.HWCapMeasuredVsockVerity,
			HWKeyHash:   nodeHWHash[:],
			TupleDigest: tupleDigest[:],
			AttestedAt:  now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}

	// Verify unsealed working handle vs. sealed wire copy.
	if sealed, err := IsBiscuitSealed(baseToken); err != nil || sealed {
		t.Fatalf("baseToken sealed=(%v,%v), want (false,nil)", sealed, err)
	}
	wireCopy, err := SealBiscuitCopy(baseToken)
	if err != nil {
		t.Fatalf("SealBiscuitCopy: %v", err)
	}
	if sealed, err := IsBiscuitSealed(wireCopy); err != nil || !sealed {
		t.Fatalf("wireCopy sealed=(%v,%v), want (true,nil)", sealed, err)
	}
	if sealed, err := IsBiscuitSealed(baseToken); err != nil || sealed {
		t.Fatalf("SealBiscuitCopy mutated original handle")
	}
	// Downstream holder CANNOT append further blocks to wireCopy!
	if _, err := AttenuateBiscuit(wireCopy, &api.TaskAuthorizationRule{
		Name:  "after-seal",
		Rules: []*api.TaskRule{{AllowedServices: []string{"*"}}},
	}); err == nil {
		t.Fatalf("expected AttenuateBiscuit on sealed wire copy to fail")
	}

	// Append taint tar_block[1] (simulating reading PRIVATE_DATA).
	taintTAR1 := &api.TaskAuthorizationRule{
		Name:          "taint-1",
		Rules:         []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels:   []string{"secret", "pii"},
		DeniedRoles:   []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
		TaintDomainId: 4242,
	}
	tainted1, err := AttenuateBiscuit(baseToken, taintTAR1)
	if err != nil {
		t.Fatalf("AttenuateBiscuit(taint1): %v", err)
	}

	approverTier3Key := &api.ThirdPartyVerifierKey{
		KeyId:          "human-approver-fido2-t3",
		Algorithm:      api.HWKeyAlgSecp256r1,
		PublicKey:      approverPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}
	verifyOpts := InboundVerifyOptions{
		TrustedThirdPartyKeys: []*api.ThirdPartyVerifierKey{approverTier3Key},
		Now:                   now,
	}
	nonceCache := NewHWPoPNonceCache(256)

	eval := func(tok []byte, req TaintEvaluationRequest) (*TaintChainOutcome, *VerifiedBiscuitClaims, error) {
		claims, err := InspectVerifiedBiscuitWithOptions(tok, []ed25519.PublicKey{rootPub}, time.Second, verifyOpts)
		if err != nil {
			return nil, nil, err
		}
		auth, err := claims.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
		if err != nil {
			return nil, claims, err
		}
		req.Authorizer = auth
		if req.Now.IsZero() {
			req.Now = now
		}
		if req.DeclassifyNonceCache == nil {
			req.DeclassifyNonceCache = nonceCache
		}
		out, err := EvaluateTaskAndTaintChain(claims.Parsed, req)
		return out, claims, err
	}

	payload := []byte(`{"summary":"redacted quarterly total"}`)
	cloneGen := uint64(7)
	targetScope := "egress://api.example.com"
	wantDigest := DeclassifyPayloadDigest(nodePeer.String(), cloneGen, payload)

	baseEvalReq := func() TaintEvaluationRequest {
		return TaintEvaluationRequest{
			TaskRequest:     api.TaskRequestContext{ServiceType: "egress", ServiceName: "api.example.com"},
			TargetFlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
			TargetScope:     targetScope,
			PayloadSHA256:   wantDigest[:],
			EnclaveFloor: &TaintFloor{
				DomainID:    4242,
				TaintLabels: []string{"secret", "pii"},
				DeniedRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
			},
		}
	}

	// Without tp_declassify, BOTH EXTERNAL_EGRESS and UNTRUSTED_INPUT are DENIED,
	// while INTERNAL_CONTROL remains ALLOWED.
	if _, _, err := eval(tainted1, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("tainted EXTERNAL_EGRESS without tp_declassify = %v, want ErrFlowTaintDenied", err)
	}
	ctrlReq := baseEvalReq()
	ctrlReq.TargetFlowRoles = []api.FlowRole{api.FlowRole_FLOW_ROLE_INTERNAL_CONTROL}
	if _, _, err := eval(tainted1, ctrlReq); err != nil {
		t.Fatalf("tainted INTERNAL_CONTROL unexpectedly denied: %v", err)
	}

	// Anti-replay: replaying untainted baseToken against EnclaveFloor MUST FAIL CLOSED!
	if _, _, err := eval(baseToken, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("pre-taint baseToken bypassed EnclaveFloor: %v", err)
	}

	// Partial declassification (clears flow_role:external_egress + taint_label:pii, omits "secret") MUST FAIL!
	partialTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(30*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(partial): %v", err)
	}
	if _, _, err := eval(partialTok, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("partial label declassification allowed exfiltration: %v", err)
	}

	// INVARIANT 2: Expired or >60s TTL tp_declassify MUST FAIL at BOTH
	// creation time (AppendDeclassifyBlock) and verification time (rogue signer)!
	expiredTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(-1*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(expired): %v", err)
	}
	if _, _, err := eval(expiredTok, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 2 FAILED: expired tp_declassify succeeded: %v", err)
	}
	if _, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(120*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	}); err == nil {
		t.Fatalf("AppendDeclassifyBlock accepted >60s TTL")
	}
	// Craft an adversarial >60s TTL tp_declassify block directly using biscuit-go
	// to prove EvaluateTaskAndTaintChain also enforces <=60s at verification time.
	rogueBiscuit, err := biscuit.Unmarshal(tainted1)
	if err != nil {
		t.Fatalf("biscuit.Unmarshal(tainted1): %v", err)
	}
	rogueReq, err := rogueBiscuit.ThirdPartyBlockRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	rogueBuilder := biscuit.NewThirdPartyBlockBuilder()
	rogueNonce := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(rogueNonce)
	_ = rogueBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactTPDeclassify,
		IDs: []biscuit.Term{
			biscuit.String("secops@example.com"),
			biscuit.String(targetScope),
			biscuit.Bytes(wantDigest[:]),
			biscuit.Bytes(rogueNonce),
			biscuit.Date(now.Add(120 * time.Second).UTC()),
		},
	}})
	for _, clr := range []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	} {
		_ = rogueBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactTPDeclassifyClear,
			IDs:  []biscuit.Term{biscuit.String(clr.Kind), biscuit.String(clr.Value)},
		}})
	}
	rogueBlock, err := rogueReq.SignRequest(approverSigner, rogueBuilder)
	if err != nil {
		t.Fatalf("CreateBlock(rogue >60s): %v", err)
	}
	rogueLongBiscuit, err := rogueBiscuit.AppendThirdPartyBlock(rand.Reader, approverSigner.Public(), rogueBlock)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock(rogue >60s): %v", err)
	}
	longTTLTk, err := rogueLongBiscuit.Serialize()
	if err != nil {
		t.Fatalf("Serialize(rogue >60s): %v", err)
	}
	if _, _, err := eval(longTTLTk, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 2 FAILED: rogue >60s TTL tp_declassify succeeded: %v", err)
	}

	// Valid P-256 tp_declassify[2] clearing external_egress + secret + pii.
	declassTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(45*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(valid): %v", err)
	}

	// Fail closed if Authorizer is nil!
	parsedNoAuth, err := UnmarshalInboundWithOptions(declassTok, verifyOpts)
	if err != nil {
		t.Fatalf("UnmarshalInboundWithOptions: %v", err)
	}
	noAuthReq := baseEvalReq()
	noAuthReq.DeclassifyNonceCache = nonceCache
	noAuthReq.Now = now
	if _, err := EvaluateTaskAndTaintChain(parsedNoAuth, noAuthReq); err == nil {
		t.Fatalf("EvaluateTaskAndTaintChain accepted tp_declassify with nil Authorizer")
	}

	// INVARIANT 3: Wrong target_scope MUST FAIL!
	wrongTargetReq := baseEvalReq()
	wrongTargetReq.TargetScope = "egress://attacker.example.com"
	if _, _, err := eval(declassTok, wrongTargetReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 3 FAILED: wrong target_scope succeeded: %v", err)
	}

	// INVARIANT 4: 1-byte payload mutation, different peer_id, OR different clone_gen MUST FAIL!
	mutPayload := DeclassifyPayloadDigest(nodePeer.String(), cloneGen, []byte(`{"summary":"redacted quarterly totaL"}`))
	mutReq := baseEvalReq()
	mutReq.PayloadSHA256 = mutPayload[:]
	if _, _, err := eval(declassTok, mutReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 4a FAILED: 1-byte payload mutation succeeded: %v", err)
	}
	otherPeerDigest := DeclassifyPayloadDigest(otherPeer.String(), cloneGen, payload)
	otherPeerReq := baseEvalReq()
	otherPeerReq.PayloadSHA256 = otherPeerDigest[:]
	if _, _, err := eval(declassTok, otherPeerReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 4b FAILED: cross-peer digest succeeded: %v", err)
	}
	otherCloneDigest := DeclassifyPayloadDigest(nodePeer.String(), cloneGen+1, payload)
	otherCloneReq := baseEvalReq()
	otherCloneReq.PayloadSHA256 = otherCloneDigest[:]
	if _, _, err := eval(declassTok, otherCloneReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 4c FAILED: cross-clone_gen digest succeeded: %v", err)
	}

	// UNTRUSTED_INPUT was NOT cleared by tp_declassify -> still DENIED!
	untrustedReq := baseEvalReq()
	untrustedReq.TargetFlowRoles = []api.FlowRole{api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT}
	if _, _, err := eval(declassTok, untrustedReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("UNTRUSTED_INPUT should remain denied when only external_egress was cleared: %v", err)
	}

	// INVARIANT 1 & 5: Valid single-shot execution SUCCEEDS AND preserves Tier-1 orthogonality!
	outcome, claims, err := eval(declassTok, baseEvalReq())
	if err != nil {
		t.Fatalf("valid tp_declassify denied unexpectedly: %v", err)
	}
	if !outcome.UsedDeclassify || outcome.ApproverID != "secops@example.com" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if claims.EffectiveHWRank != api.HardwareRankSplitEnclave {
		t.Fatalf("Invariant 1 FAILED: Tier-3 approver polluted Tier-1 workload EffectiveHWRank=%d", claims.EffectiveHWRank)
	}

	// INVARIANT 5: Replaying exact same single-use nonce MUST FAIL!
	if _, _, err := eval(declassTok, baseEvalReq()); err == nil {
		t.Fatalf("Invariant 5 FAILED: tp_declassify single-use nonce replay succeeded")
	}

	// INVARIANT 6: Chronological re-taint AFTER tp_declassify[2] via tar_block[3] MUST OVERRIDE block 2!
	freshDeclassTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(45*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(fresh): %v", err)
	}
	retaintedTok, err := AttenuateBiscuitWithOptions(rand.Reader, freshDeclassTok, &api.TaskAuthorizationRule{
		Name:          "taint-after-declassify",
		Rules:         []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels:   []string{"secret"},
		DeniedRoles:   []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		TaintDomainId: 4242,
	}, verifyOpts)
	if err != nil {
		t.Fatalf("AttenuateBiscuitWithOptions(re-taint): %v", err)
	}
	if _, _, err := eval(retaintedTok, baseEvalReq()); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("Invariant 6 FAILED: tar_block[3] after tp_declassify[2] did not re-taint chain: %v", err)
	}

	// Replaying an older pre-re-taint tp_declassify token (whose
	// nonce was registered at TaintEpoch=1) AFTER the enclave advances to
	// TaintEpoch=2 MUST FAIL CLOSED even against a fresh nonce cache!
	epochNonce := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(epochNonce)
	epochDeclassTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope, wantDigest[:], epochNonce, now.Add(45*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(epoch): %v", err)
	}
	nk := DeclassifyNonceKey(approverKeyHash, epochNonce)
	staleEpochReq := baseEvalReq()
	staleEpochReq.DeclassifyNonceCache = NewHWPoPNonceCache(16)
	staleEpochReq.EnclaveFloor = &TaintFloor{
		DomainID:         4242,
		TaintEpoch:       2,
		TaintLabels:      []string{"secret", "pii"},
		DeniedRoles:      []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
		DeclassifyEpochs: map[[sha256.Size]byte]uint64{nk: 1},
	}
	if _, _, err := eval(epochDeclassTok, staleEpochReq); !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("stale epoch-1 tp_declassify bypassed TaintEpoch=2 EnclaveFloor: %v", err)
	}
	// When TaintEpoch matches (epoch 1 == 1), it succeeds cleanly.
	validEpochReq := baseEvalReq()
	validEpochReq.DeclassifyNonceCache = NewHWPoPNonceCache(16)
	validEpochReq.EnclaveFloor = &TaintFloor{
		DomainID:         4242,
		TaintEpoch:       1,
		TaintLabels:      []string{"secret", "pii"},
		DeniedRoles:      []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
		DeclassifyEpochs: map[[sha256.Size]byte]uint64{nk: 1},
	}
	if _, _, err := eval(epochDeclassTok, validEpochReq); err != nil {
		t.Fatalf("valid current-epoch tp_declassify unexpectedly denied: %v", err)
	}

	// Expired pinned-scope tp_declassify MUST NOT shadow a
	// subsequent valid canonical-scope tp_declassify under AllowedTargetScopes.
	expPinnedTok, err := AppendDeclassifyBlock(tainted1, approverSigner, "secops@example.com", targetScope+"@"+nodePeer.String(), wantDigest[:], nil, now.Add(-2*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(expPinned): %v", err)
	}
	dualScopeTok, err := AppendDeclassifyBlock(expPinnedTok, approverSigner, "secops@example.com", targetScope, wantDigest[:], nil, now.Add(45*time.Second), []DeclassifyClear{
		{Kind: "flow_role", Value: "external_egress"},
		{Kind: "taint_label", Value: "secret"},
		{Kind: "taint_label", Value: "pii"},
	})
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(canonical): %v", err)
	}
	multiScopeReq := baseEvalReq()
	multiScopeReq.AllowedTargetScopes = []string{targetScope + "@" + nodePeer.String(), targetScope}
	multiScopeReq.DeclassifyNonceCache = NewHWPoPNonceCache(16)
	if _, _, err := eval(dualScopeTok, multiScopeReq); err != nil {
		t.Fatalf("expired first-scope tp_declassify shadowed valid second-scope tp_declassify: %v", err)
	}

	// AuthorizeIngressDelegatedBiscuit MUST enforce monotonic
	// taint chains on external ingress services carrying PRIV_WRITE / EGRESS.
	ingressRole := &api.PolicyRole{
		Name:            "ingress-writer",
		AllowedServices: []string{"http://admin-api"},
		AllowedTargets:  []string{"*"},
	}
	ingressRules, _ := api.BuildPolicyRules([]*api.PolicyRole{ingressRole}, nil)
	parsedIngressRules, err := api.ParseDatalogRules(api.PolicyRuleTexts(ingressRules))
	if err != nil {
		t.Fatalf("ParseDatalogRules(ingress): %v", err)
	}
	ingTok, _, err := MintBiscuitToken(rootPriv, jwt.MapClaims{"sub": "ext-agent"}, nil, nodePeer, now.Add(time.Hour), []string{"ingress-writer"}, []*api.PolicyRole{ingressRole}, nil)
	if err != nil {
		t.Fatalf("MintBiscuitToken(ingress): %v", err)
	}
	taintedIngTok, err := AttenuateBiscuit(ingTok, &api.TaskAuthorizationRule{
		Name:        "taint-untrusted-ingress",
		Rules:       []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels: []string{"untrusted_input"},
		DeniedRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVILEGED_WRITE, api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(ingress): %v", err)
	}
	ingClaims, err := InspectVerifiedBiscuitWithOptions(taintedIngTok, []ed25519.PublicKey{rootPub}, time.Second, InboundVerifyOptions{})
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuitWithOptions(ingress): %v", err)
	}
	_, err = AuthorizeIngressDelegatedBiscuit(ingClaims, IngressEvalParams{
		MeshPolicyRules: parsedIngressRules,
		ServiceType:     "http",
		ServiceName:     "admin-api",
		Method:          "POST",
		Path:            "/deploy",
		TargetFlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVILEGED_WRITE},
		TargetScope:     "http://admin-api",
		Now:             now,
	})
	if !errors.Is(err, ErrFlowTaintDenied) {
		t.Fatalf("tainted Biscuit bypassed AuthorizeIngressDelegatedBiscuit: %v", err)
	}
}
