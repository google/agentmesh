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
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// opaqueSigner wraps a stdcrypto.Signer while hiding its concrete private key
// type to prove hardware-backed non-exportable KMS/TPM/HSM/SE signers work.
type opaqueSigner struct {
	inner stdcrypto.Signer
}

func (o *opaqueSigner) Public() stdcrypto.PublicKey {
	return o.inner.Public()
}

func (o *opaqueSigner) Sign(rng io.Reader, digest []byte, opts stdcrypto.SignerOpts) ([]byte, error) {
	return o.inner.Sign(rng, digest, opts)
}

func newTestPeerID(t testing.TB) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}
	return pid
}

func newTestP256Signer(t testing.TB) (*opaqueSigner, [sha256.Size]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	hwHash, _, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ComputeHardwareKeyHashFromPublicKey: %v", err)
	}
	return &opaqueSigner{inner: priv}, hwHash, canonicalPub
}

func compileTestMeshRules(t testing.TB, roles []*api.PolicyRole) []biscuit.Rule {
	t.Helper()
	polRules, _ := api.BuildPolicyRules(roles, nil)
	rules, err := api.ParseDatalogRules(api.PolicyRuleTexts(polRules))
	if err != nil {
		t.Fatalf("ParseDatalogRules: %v", err)
	}
	return rules
}

func TestWeakestLinkHardwareLatticeAndDynamicAuditorFloor(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	actorPeer := newTestPeerID(t)
	_, subjHWHash, _ := newTestP256Signer(t)
	_, actorHWHash, _ := newTestP256Signer(t)
	tupleDigest := sha256.Sum256([]byte("sev-snp-v1-enclave-image"))
	now := time.Now().UTC()

	// Role requires Tier 2 (rank <= 20) and split_ring_enclave capability.
	tier2Role := &api.PolicyRole{
		Name:            "vault-tier2",
		AllowedServices: []string{"mcp://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		RequiredHwCaps:  api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
	}
	// Role requires Tier 3 (rank <= 30) and hw_key_non_exportable only.
	tier3Role := &api.PolicyRole{
		Name:            "vault-tier3",
		AllowedServices: []string{"mcp://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		RequiredHwCaps:  api.HWCapHWKeyNonExportable,
	}
	// Legacy role with no HW floor.
	legacyRole := &api.PolicyRole{
		Name:            "legacy-reader",
		AllowedServices: []string{"mcp://docs"},
		AllowedTargets:  []string{"*"},
	}

	subjectHW := &HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		Family:      "sev_snp",
		CapMask:     api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave | api.HWCapMeasuredVsockVerity,
		HWKeyHash:   subjHWHash[:],
		TupleDigest: tupleDigest[:],
		AttestedAt:  now,
	}
	actorHW := &HardwarePosture{
		Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		Family:     "fido2",
		CapMask:    api.HWCapHWKeyNonExportable | api.HWCapUPUVHumanPresence,
		HWKeyHash:  actorHWHash[:],
		AttestedAt: now,
	}

	// Mint a delegated Biscuit where Tier-1 enclave subject acts through Tier-3 FIDO2 laptop.
	tokenBytes, err := MintDelegatedBiscuitTokenWithHardware(
		rootPriv,
		jwt.MapClaims{"sub": "agent-1", "iss": "https://idp.example"},
		actorPeer,
		now.Add(time.Hour),
		[]string{"vault-tier2", "vault-tier3"},
		[]*api.PolicyRole{tier2Role, tier3Role},
		nil,
		subjectHW, actorHW,
		nil, false,
	)
	if err != nil {
		t.Fatalf("MintDelegatedBiscuitTokenWithHardware: %v", err)
	}

	claims, err := InspectVerifiedBiscuit(tokenBytes, []ed25519.PublicKey{rootPub}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit: %v", err)
	}
	if claims.EffectiveHWRank != api.HardwareRankHWRootedHost {
		t.Fatalf("EffectiveHWRank = %d, want %d (weakest link of Tier 1 and Tier 3)", claims.EffectiveHWRank, api.HardwareRankHWRootedHost)
	}
	if claims.EffectiveHWCapMask != api.HWCapHWKeyNonExportable {
		t.Fatalf("EffectiveHWCapMask = 0x%x, want 0x%x (bitwise intersection)", claims.EffectiveHWCapMask, api.HWCapHWKeyNonExportable)
	}
	for _, r := range claims.Roles {
		if r == "vault-tier2" {
			t.Fatalf("vault-tier2 should have been filtered out at mint time for Tier-1-via-Tier-3 delegation")
		}
	}

	// Under policy with vault-tier3 requiring Tier 3 + hw_key_non_exportable, request over libp2p succeeds.
	meshRules := compileTestMeshRules(t, []*api.PolicyRole{tier3Role})
	auth, err := claims.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	req := MeshRequest{
		ServiceType:    "mcp",
		ServiceName:    "vault",
		ConnectionPeer: actorPeer,
	}
	if err := AuthorizeMeshRequest(auth, req, MeshPolicy{MeshRules: meshRules}); err != nil {
		t.Fatalf("expected Tier-3 delegated request to succeed: %v", err)
	}

	// Simulate dynamic MeshEvent_HW_TIER_DOWNGRADED lowering peer to Tier 4 (auditor_tier_floor=40).
	// Even though Block 0 STILL carries role("vault-tier3"), reject if hw_policy_violation MUST deny!
	authDowngraded, err := claims.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(downgraded): %v", err)
	}
	reqDowngraded := req
	reqDowngraded.AuditorTierFloorRank = api.HardwareRankSoftwareOnly
	if err := AuthorizeMeshRequest(authDowngraded, reqDowngraded, MeshPolicy{MeshRules: meshRules}); err == nil {
		t.Fatalf("expected AuditorTierFloorRank=40 to deny pre-minted Tier-3 role via reject if hw_policy_violation")
	}

	// Verify dynamic policy tightening of RequiredHwCaps (requiring split_ring_enclave which actor lacks).
	tighterRules := compileTestMeshRules(t, []*api.PolicyRole{{
		Name:            "vault-tier3",
		AllowedServices: []string{"mcp://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		RequiredHwCaps:  api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
	}})
	authCaps, err := claims.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(caps): %v", err)
	}
	if err := AuthorizeMeshRequest(authCaps, req, MeshPolicy{MeshRules: tighterRules}); err == nil {
		t.Fatalf("expected bitwise intersection cap mismatch (actor lacks split_ring_enclave) to deny")
	}

	// Legacy Biscuit without any hw_tier facts:
	// - allowed on role without min_hw_tier;
	// - DENIED (fail-closed) if policy adds min_hw_tier dynamically.
	legacyPeer := newTestPeerID(t)
	legacyBytes, _, err := MintBiscuitToken(rootPriv, jwt.MapClaims{"sub": "legacy"}, nil, legacyPeer, now.Add(time.Hour), []string{"legacy-reader"}, []*api.PolicyRole{legacyRole}, nil)
	if err != nil {
		t.Fatalf("MintBiscuitToken(legacy): %v", err)
	}
	legacyB, _, err := UnmarshalInbound(legacyBytes)
	if err != nil {
		t.Fatalf("UnmarshalInbound(legacy): %v", err)
	}
	legacyAuthOK, err := legacyB.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(legacy OK): %v", err)
	}
	if err := AuthorizeMeshRequest(legacyAuthOK, MeshRequest{
		ServiceType:    "mcp",
		ServiceName:    "docs",
		ConnectionPeer: legacyPeer,
	}, MeshPolicy{MeshRules: compileTestMeshRules(t, []*api.PolicyRole{legacyRole})}); err != nil {
		t.Fatalf("legacy token should remain compatible when min_hw_tier is unset: %v", err)
	}

	legacyTightenedRules := compileTestMeshRules(t, []*api.PolicyRole{{
		Name:            "legacy-reader",
		AllowedServices: []string{"mcp://docs"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
	}})
	legacyAuthFail, err := legacyB.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(legacy tightened): %v", err)
	}
	if err := AuthorizeMeshRequest(legacyAuthFail, MeshRequest{
		ServiceType:    "mcp",
		ServiceName:    "docs",
		ConnectionPeer: legacyPeer,
	}, MeshPolicy{MeshRules: legacyTightenedRules}); err == nil {
		t.Fatalf("legacy token missing hw_tier must fail closed when policy sets min_hw_tier")
	}

	// EgressDestination.MinServerHwTier + dynamic AuditorTierFloorRank
	// overrides pre-minted Block-0 granted_publish_exact on RequirePublishWithFloor.
	egressDest := &api.EgressDestination{
		Name:            "db.internal",
		TargetUrl:       "https://db.internal",
		ServedBy:        []string{api.RoleNode},
		MinServerHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
	}
	egressNodePeer := newTestPeerID(t)
	_, egressHWHash, _ := newTestP256Signer(t)
	egressRoles := api.WithEgressPublishWithHardware(
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedTargets: []string{"*"}}},
		[]*api.EgressDestination{egressDest},
		[]string{api.RoleNode}, nil,
		api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		api.HWCapHWKeyNonExportable|api.HWCapSplitRingEnclave,
	)
	egressTok, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "egress-srv"}, nil, egressNodePeer, now.Add(time.Hour),
		[]string{api.RoleNode}, egressRoles, nil, nil,
		&HardwarePosture{
			Tier:        api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			Family:      "sev_snp",
			CapMask:     api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
			HWKeyHash:   egressHWHash[:],
			TupleDigest: tupleDigest[:],
			AttestedAt:  now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(egress): %v", err)
	}
	egressB, _, err := UnmarshalInbound(egressTok)
	if err != nil {
		t.Fatalf("UnmarshalInbound(egress): %v", err)
	}
	egressPolRules := api.BuildEgressServingRules([]*api.EgressDestination{egressDest})
	egressDatalog := make([]biscuit.Rule, 0, len(egressPolRules))
	for _, pr := range egressPolRules {
		egressDatalog = append(egressDatalog, pr.Rule)
	}
	if err := RequirePublishWithFloor(egressB, rootPub, "egress", "db.internal", egressDatalog, 0, time.Second); err != nil {
		t.Fatalf("expected Tier-1 egress server to pass RequirePublishWithFloor(0): %v", err)
	}
	if err := RequirePublishWithFloor(egressB, rootPub, "egress", "db.internal", egressDatalog, api.HardwareRankSoftwareOnly, time.Second); err == nil {
		t.Fatalf("RequirePublishWithFloor(40) allowed downgraded egress server via pre-minted granted_publish_exact")
	}

	// a pre-minted Tier-3 FIDO2 Biscuit carries hw_tier(30, ...)
	// and hw_family("fido2") (so hw_tier_missing is NOT injected) but lacks
	// tuple_digest(...). When PolicyBinding dynamically tightens
	// allowed_tuple_digests, the token MUST fail closed via hw_tuple_digest_missing!
	fidoPeer := newTestPeerID(t)
	_, fidoHWHash, _ := newTestP256Signer(t)
	fidoRole := &api.PolicyRole{
		Name:            "tuple-locked",
		AllowedServices: []string{"mcp://vault"},
		AllowedTargets:  []string{"*"},
	}
	fidoTok, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "fido-host"}, nil, fidoPeer, now.Add(time.Hour),
		[]string{"tuple-locked"}, []*api.PolicyRole{fidoRole}, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			Family:     "fido2",
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  fidoHWHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(fido): %v", err)
	}
	fidoB, _, err := UnmarshalInbound(fidoTok)
	if err != nil {
		t.Fatalf("UnmarshalInbound(fido): %v", err)
	}
	tightTuplePol, _ := api.BuildPolicyRules(
		[]*api.PolicyRole{fidoRole},
		[]*api.PolicyBinding{{
			Role:                "tuple-locked",
			Members:             []string{api.SystemAuthenticated},
			AllowedTupleDigests: [][]byte{tupleDigest[:]},
		}},
	)
	tightTupleRules, err := api.ParseDatalogRules(api.PolicyRuleTexts(tightTuplePol))
	if err != nil {
		t.Fatalf("ParseDatalogRules(tightTuple): %v", err)
	}
	fidoAuth, err := fidoB.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(fido): %v", err)
	}
	if err := AuthorizeMeshRequest(fidoAuth, MeshRequest{
		ServiceType:    "mcp",
		ServiceName:    "vault",
		ConnectionPeer: fidoPeer,
	}, MeshPolicy{MeshRules: tightTupleRules}); err == nil {
		t.Fatalf("pre-minted Tier-3 FIDO2 Biscuit lacking tuple_digest bypassed tightened PolicyBinding.allowed_tuple_digests")
	}
	// Also verify hw_family_missing catches a token carrying hw_tier without hw_family when allowed_hw_families tightens.
	noFamilyTok, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "no-fam"}, nil, fidoPeer, now.Add(time.Hour),
		[]string{"tuple-locked"}, []*api.PolicyRole{fidoRole}, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  fidoHWHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(no-fam): %v", err)
	}
	noFamB, _, err := UnmarshalInbound(noFamilyTok)
	if err != nil {
		t.Fatalf("UnmarshalInbound(no-fam): %v", err)
	}
	tightFamPol, _ := api.BuildPolicyRules(
		[]*api.PolicyRole{fidoRole},
		[]*api.PolicyBinding{{
			Role:              "tuple-locked",
			Members:           []string{api.SystemAuthenticated},
			AllowedHwFamilies: []string{"sev_snp"},
		}},
	)
	tightFamRules, err := api.ParseDatalogRules(api.PolicyRuleTexts(tightFamPol))
	if err != nil {
		t.Fatalf("ParseDatalogRules(tightFam): %v", err)
	}
	noFamAuth, err := noFamB.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(no-fam): %v", err)
	}
	if err := AuthorizeMeshRequest(noFamAuth, MeshRequest{
		ServiceType:    "mcp",
		ServiceName:    "vault",
		ConnectionPeer: fidoPeer,
	}, MeshPolicy{MeshRules: tightFamRules}); err == nil {
		t.Fatalf("token lacking hw_family bypassed tightened PolicyBinding.allowed_hw_families")
	}
}

func TestThirdPartyHWPoPOpaqueP256AndTransplantProtection(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(t)
	hwSigner, hwHash, _ := newTestP256Signer(t)
	rogueSigner, _, _ := newTestP256Signer(t)
	tupleDigest := sha256.Sum256([]byte("cvm-tuple-v1"))
	now := time.Now().UTC().Truncate(time.Second)

	role := &api.PolicyRole{
		Name:            "secret-caller",
		AllowedServices: []string{"http://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
	}
	meshRules := compileTestMeshRules(t, []*api.PolicyRole{role})
	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "test-node"}, nil, nodePeer, now.Add(time.Hour),
		[]string{"secret-caller"}, []*api.PolicyRole{role}, nil, nil,
		&HardwarePosture{
			Tier:        api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			Family:      "sev_snp",
			CapMask:     api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave | api.HWCapMeasuredVsockVerity,
			HWKeyHash:   hwHash[:],
			TupleDigest: tupleDigest[:],
			AttestedAt:  now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}

	replay := NewHWPoPNonceCache(1024)

	// 1. HTTPS request (ConnectionPeer == "") WITHOUT tp_hw_pop MUST be denied because min_hw_tier <= Tier 3.
	parsedBase, err := UnmarshalInboundWithOptions(baseToken, InboundVerifyOptions{})
	if err != nil {
		t.Fatalf("UnmarshalInboundWithOptions(base): %v", err)
	}
	authNoPoP, err := parsedBase.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(base): %v", err)
	}
	if err := AuthorizeMeshRequest(authNoPoP, MeshRequest{
		ServiceType:     "http",
		ServiceName:     "vault",
		HasHTTP:         true,
		Method:          "GET",
		Path:            "/secret",
		HWPoPTarget:     "http://vault/secret",
		HWPoPNonceCache: replay,
		ParsedInbound:   parsedBase,
		Now:             now,
	}, MeshPolicy{MeshRules: meshRules}); err == nil {
		t.Fatalf("expected HTTPS request without tp_hw_pop to be denied")
	}

	// 2. Append opaque P-256 tp_hw_pop block and verify end-to-end.
	nonce := make([]byte, HWPoPNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	popToken, err := AppendHWPoPBlock(baseToken, hwSigner, "GET", "http://vault/secret", nonce, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock: %v", err)
	}
	parsedPoP, err := UnmarshalInboundWithOptions(popToken, InboundVerifyOptions{})
	if err != nil {
		t.Fatalf("UnmarshalInboundWithOptions(pop): %v", err)
	}
	authPoP, err := parsedPoP.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(pop): %v", err)
	}
	if err := AuthorizeMeshRequest(authPoP, MeshRequest{
		ServiceType:     "http",
		ServiceName:     "vault",
		HasHTTP:         true,
		Method:          "GET",
		Path:            "/secret",
		HWPoPTarget:     "http://vault/secret",
		HWPoPNonceCache: replay,
		ParsedInbound:   parsedPoP,
		Now:             now,
	}, MeshPolicy{MeshRules: meshRules}); err != nil {
		t.Fatalf("expected valid opaque P-256 tp_hw_pop to succeed: %v", err)
	}

	// 3. Replaying the exact same tp_hw_pop MUST be rejected.
	authReplay, err := parsedPoP.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(replay): %v", err)
	}
	if err := AuthorizeMeshRequest(authReplay, MeshRequest{
		ServiceType:     "http",
		ServiceName:     "vault",
		HasHTTP:         true,
		Method:          "GET",
		Path:            "/secret",
		HWPoPTarget:     "http://vault/secret",
		HWPoPNonceCache: replay,
		ParsedInbound:   parsedPoP,
		Now:             now,
	}, MeshPolicy{MeshRules: meshRules}); err == nil {
		t.Fatalf("expected tp_hw_pop nonce replay to be rejected")
	}

	// 4. Transplanting tp_hw_pop to a different target/method MUST be rejected.
	nonce2 := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(nonce2)
	popToken2, err := AppendHWPoPBlock(baseToken, hwSigner, "GET", "http://vault/secret", nonce2, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(2): %v", err)
	}
	parsedPoP2, err := UnmarshalInboundWithOptions(popToken2, InboundVerifyOptions{})
	if err != nil {
		t.Fatalf("UnmarshalInboundWithOptions(pop2): %v", err)
	}
	authTransplant, err := parsedPoP2.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
	if err != nil {
		t.Fatalf("Authorizer(transplant): %v", err)
	}
	if err := AuthorizeMeshRequest(authTransplant, MeshRequest{
		ServiceType:     "http",
		ServiceName:     "vault",
		HasHTTP:         true,
		Method:          "POST",
		Path:            "/admin",
		HWPoPTarget:     "http://vault/admin",
		HWPoPNonceCache: replay,
		ParsedInbound:   parsedPoP2,
		Now:             now,
	}, MeshPolicy{MeshRules: meshRules}); err == nil {
		t.Fatalf("expected transplanted tp_hw_pop for wrong method/target to be rejected")
	}

	// 5. Unpinned rogue P-256 key MUST be rejected pre-ECDSA inside UnmarshalInboundWithOptions.
	nonce3 := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(nonce3)
	rogueToken, err := AppendHWPoPBlock(baseToken, rogueSigner, "GET", "http://vault/secret", nonce3, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(rogue): %v", err)
	}
	if _, err := UnmarshalInboundWithOptions(rogueToken, InboundVerifyOptions{}); err == nil {
		t.Fatalf("expected unpinned rogue tp_hw_pop key to be rejected pre-ECDSA")
	}

	// 6. Revoked H(PK_hw) MUST be rejected pre-ECDSA inside UnmarshalInboundWithOptions.
	if _, err := UnmarshalInboundWithOptions(popToken2, InboundVerifyOptions{
		RevokedHWKeys: func(h [sha256.Size]byte) bool { return h == hwHash },
	}); err == nil {
		t.Fatalf("expected revoked H(PK_hw) tp_hw_pop to be rejected pre-ECDSA")
	}
}

func TestThirdPartyBacktrackingDoSRejectedPreECDSA(t *testing.T) {
	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(t)
	hwSigner, hwHash, _ := newTestP256Signer(t)
	now := time.Now().UTC()

	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "test-node"}, nil, nodePeer, now.Add(time.Hour),
		[]string{api.RoleNode}, nil, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			Family:     "piv",
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  hwHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}

	// Build a malicious third-party block carrying a Datalog rule + check (backtracking DoS payload),
	// even signed by the node's own pinned hardware key!
	b, err := biscuit.Unmarshal(baseToken)
	if err != nil {
		t.Fatalf("biscuit.Unmarshal: %v", err)
	}
	tpReq, err := b.ThirdPartyBlockRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	bb := biscuit.NewThirdPartyBlockBuilder()
	badRule, err := parser.FromStringRule(`evil($x, $y) <- role($x), role($y)`)
	if err != nil {
		t.Fatalf("FromStringRule: %v", err)
	}
	if err := bb.AddRule(badRule); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	badCheck, err := parser.FromStringCheck(`check if role($x)`)
	if err != nil {
		t.Fatalf("FromStringCheck: %v", err)
	}
	if err := bb.AddCheck(badCheck); err != nil {
		t.Fatalf("AddCheck: %v", err)
	}
	tpBlock, err := tpReq.SignRequest(hwSigner, bb)
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	maliciousBiscuit, err := b.AppendThirdPartyBlock(rand.Reader, hwSigner.Public(), tpBlock)
	if err != nil {
		t.Fatalf("AppendThirdParty: %v", err)
	}
	maliciousBytes, err := maliciousBiscuit.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	start := time.Now()
	if _, err := UnmarshalInboundWithOptions(maliciousBytes, InboundVerifyOptions{}); err == nil {
		t.Fatalf("expected third-party block with rules/checks to be rejected pre-ECDSA")
	}
	elapsed := time.Since(start)
	t.Logf("Pre-ECDSA third-party backtracking DoS rejection latency: %s", elapsed)
}

func TestThirdPartyDeclassifyDualKeyPinningAndOrthogonality(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(t)
	_, nodeHWHash, _ := newTestP256Signer(t)
	approverSigner, approverKeyHash, approverPubBytes := newTestP256Signer(t)
	now := time.Now().UTC().Truncate(time.Second)

	role := &api.PolicyRole{
		Name:                         "declassify-worker",
		AllowedServices:              []string{"egress://api.example.com"},
		AllowedTargets:               []string{"*"},
		AllowedDeclassifierKeyHashes: [][]byte{approverKeyHash[:]},
	}
	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "test-node"}, nil, nodePeer, now.Add(time.Hour),
		[]string{"declassify-worker"}, []*api.PolicyRole{role}, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			Family:     "tpm2",
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  nodeHWHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}

	payloadHash := sha256.Sum256([]byte(`{"summary":"sanitized"}`))
	nonce := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(nonce)
	declassToken, err := AppendDeclassifyBlock(
		baseToken, approverSigner, "secops-reviewer@example.com", "egress://api.example.com",
		payloadHash[:], nonce, now.Add(45*time.Second),
		[]DeclassifyClear{{Kind: "taint_label", Value: "secret"}},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock: %v", err)
	}

	// 1. Fails if approver key is NOT in TrustedThirdPartyKeys.
	if _, err := UnmarshalInboundWithOptions(declassToken, InboundVerifyOptions{Now: now}); err == nil {
		t.Fatalf("expected tp_declassify without TrustedThirdPartyKeys match to fail")
	}

	// 2. Fails if TrustedThirdPartyKeys approver is Tier 4 (software-only).
	tier4Key := &api.ThirdPartyVerifierKey{
		KeyId:          "approver-t4",
		Algorithm:      api.HWKeyAlgSecp256r1,
		PublicKey:      approverPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}
	if _, err := UnmarshalInboundWithOptions(declassToken, InboundVerifyOptions{
		TrustedThirdPartyKeys: []*api.ThirdPartyVerifierKey{tier4Key},
		Now:                   now,
	}); err == nil {
		t.Fatalf("expected tp_declassify with Tier-4 software approver to fail")
	}

	// 3. Succeeds when pinned in BOTH Block 0 declassifier_key AND TrustedThirdPartyKeys (approver <= Tier 3).
	tier2Key := &api.ThirdPartyVerifierKey{
		KeyId:          "approver-t2",
		Algorithm:      api.HWKeyAlgSecp256r1,
		PublicKey:      approverPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}
	opts := InboundVerifyOptions{
		TrustedThirdPartyKeys: []*api.ThirdPartyVerifierKey{tier2Key},
		Now:                   now,
	}
	claims, err := InspectVerifiedBiscuitWithOptions(declassToken, []ed25519.PublicKey{rootPub}, time.Second, opts)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuitWithOptions(declassify): %v", err)
	}
	// Orthogonality invariant: approver's Tier-2 key MUST NOT alter workload's Tier-3 effective_hw_rank!
	if claims.EffectiveHWRank != api.HardwareRankHWRootedHost {
		t.Fatalf("EffectiveHWRank = %d, want %d (must stay orthogonal to approver Tier 2)", claims.EffectiveHWRank, api.HardwareRankHWRootedHost)
	}
	if claims.Parsed == nil || len(claims.Parsed.ThirdPartyBlocks) != 1 || claims.Parsed.ThirdPartyBlocks[0].Declassify == nil {
		t.Fatalf("expected parsed tp_declassify block in VerifiedBiscuitClaims")
	}

	// 4. Fails if Block 0 lacks declassifier_key even when key is in TrustedThirdPartyKeys.
	unpinnedToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "unpinned"}, nil, nodePeer, now.Add(time.Hour),
		[]string{api.RoleNode}, nil, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			Family:     "tpm2",
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  nodeHWHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(unpinned): %v", err)
	}
	unpinnedDeclass, err := AppendDeclassifyBlock(
		unpinnedToken, approverSigner, "secops-reviewer@example.com", "egress://api.example.com",
		payloadHash[:], nonce, now.Add(45*time.Second),
		[]DeclassifyClear{{Kind: "taint_label", Value: "secret"}},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(unpinned): %v", err)
	}
	if _, err := UnmarshalInboundWithOptions(unpinnedDeclass, opts); err == nil {
		t.Fatalf("expected tp_declassify without Block-0 declassifier_key pin to fail")
	}
}

func BenchmarkThirdPartyHWPoPVerify(b *testing.B) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(b)
	hwSigner, hwHash, _ := newTestP256Signer(b)
	now := time.Now().UTC().Truncate(time.Second)

	role := &api.PolicyRole{
		Name:            "bench-tier2",
		AllowedServices: []string{"http://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
	}
	meshRules := compileTestMeshRules(b, []*api.PolicyRole{role})
	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "test-node"}, nil, nodePeer, now.Add(time.Hour),
		[]string{"bench-tier2"}, []*api.PolicyRole{role}, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			Family:     "sev_snp",
			CapMask:    api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
			HWKeyHash:  hwHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		b.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}
	nonce := make([]byte, HWPoPNonceBytes)
	_, _ = rand.Read(nonce)
	popToken, err := AppendHWPoPBlock(baseToken, hwSigner, "GET", "http://vault/secret", nonce, now, now.Add(45*time.Second))
	if err != nil {
		b.Fatalf("AppendHWPoPBlock: %v", err)
	}
	replay := NewHWPoPNonceCache(64)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := UnmarshalInboundWithOptions(popToken, InboundVerifyOptions{})
		if err != nil {
			b.Fatalf("UnmarshalInboundWithOptions: %v", err)
		}
		auth, err := parsed.Biscuit.Authorizer(rootPub, AuthorizerOptions(time.Second)...)
		if err != nil {
			b.Fatalf("Authorizer: %v", err)
		}
		if err := AuthorizeMeshRequest(auth, MeshRequest{
			ServiceType:       "http",
			ServiceName:       "vault",
			HasHTTP:           true,
			Method:            "GET",
			Path:              "/secret",
			HWPoPPreCheckOnly: true,
			HWPoPTarget:       "http://vault/secret",
			HWPoPNonceCache:   replay,
			ParsedInbound:     parsed,
			Now:               now,
		}, MeshPolicy{MeshRules: meshRules}); err != nil {
			b.Fatalf("AuthorizeMeshRequest: %v", err)
		}
	}
}

func BenchmarkThirdPartyBacktrackingDoSReject(b *testing.B) {
	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("ed25519.GenerateKey: %v", err)
	}
	nodePeer := newTestPeerID(b)
	hwSigner, hwHash, _ := newTestP256Signer(b)
	now := time.Now().UTC()

	baseToken, _, err := MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "test-node"}, nil, nodePeer, now.Add(time.Hour),
		[]string{api.RoleNode}, nil, nil, nil,
		&HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			Family:     "piv",
			CapMask:    api.HWCapHWKeyNonExportable,
			HWKeyHash:  hwHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		b.Fatalf("MintBiscuitTokenWithHardware: %v", err)
	}
	parsedB, err := biscuit.Unmarshal(baseToken)
	if err != nil {
		b.Fatalf("Unmarshal: %v", err)
	}
	tpReq, err := parsedB.ThirdPartyBlockRequest()
	if err != nil {
		b.Fatalf("ThirdPartyRequest: %v", err)
	}
	bb := biscuit.NewThirdPartyBlockBuilder()
	badRule, _ := parser.FromStringRule(`evil($x, $y) <- role($x), role($y)`)
	_ = bb.AddRule(badRule)
	tpBlock, err := tpReq.SignRequest(hwSigner, bb)
	if err != nil {
		b.Fatalf("CreateBlock: %v", err)
	}
	maliciousBiscuit, err := parsedB.AppendThirdPartyBlock(rand.Reader, hwSigner.Public(), tpBlock)
	if err != nil {
		b.Fatalf("AppendThirdParty: %v", err)
	}
	maliciousBytes, err := maliciousBiscuit.Serialize()
	if err != nil {
		b.Fatalf("Serialize: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := UnmarshalInboundWithOptions(maliciousBytes, InboundVerifyOptions{}); err == nil {
			b.Fatalf("expected backtracking DoS block to fail pre-ECDSA")
		}
	}
}
