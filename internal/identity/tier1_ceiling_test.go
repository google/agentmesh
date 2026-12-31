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
	"bytes"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func testPeer(t *testing.T) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func mintRawWithFacts(t *testing.T, priv ed25519.PrivateKey, kid uint32, facts []biscuit.Fact, addRule bool) []byte {
	t.Helper()
	b := biscuit.NewBuilderWithSigner(priv, biscuit.WithRootKeyID(kid))
	for _, f := range facts {
		if err := b.AddAuthorityFact(f); err != nil {
			t.Fatal(err)
		}
	}
	if addRule {
		if err := b.AddAuthorityRule(biscuit.Rule{
			Head: biscuit.Predicate{Name: "role", IDs: []biscuit.Term{biscuit.String("mesh:role:router")}},
			Body: []biscuit.Predicate{{Name: "role", IDs: []biscuit.Term{biscuit.String("mesh:role:node")}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTier1CeilingOfflineEnforcementAndRootKeyIDClasses(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	t0Pub, t0Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t1Pub, t1Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tier1ID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	cert := &api.IntermediateIssuerCert{
		KeyId:         tier1ID,
		Algorithm:     api.HWKeyAlgEd25519,
		PublicKey:     t1Pub,
		NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:    timestamppb.New(now.Add(15 * time.Minute)),
		Scope: &api.IssuerScopeConstraints{
			AllowedRoles:         []string{api.RoleNode},
			ForbiddenRoles:       []string{api.RoleRouter},
			MaxTokenTtl:          durationpb.New(15 * time.Minute),
			MaxAssuredHwTier:     api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			AllowedLabelPatterns: []string{"region=us-east"},
			AllowedHwCapsMask:    api.HWCapHWKeyNonExportable,
			AllowedClaimIssuers:  []string{"https://idp.example"},
		},
	}
	if err := api.SignIntermediateIssuerCert(cert, tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}

	trustedTier0 := map[uint32]stdcrypto.PublicKey{tier0ID: t0Pub}
	pid := testPeer(t)
	baseOpts := func() ScopedVerifyOptions {
		return ScopedVerifyOptions{
			TrustedTier0:           trustedTier0,
			IntermediateCerts:      map[uint32]*api.IntermediateIssuerCert{tier1ID: cert},
			RequireStrictRootKeyID: true,
			Now:                    now,
		}
	}

	// Legitimate Tier-1 Biscuit succeeds via MintBootstrapBiscuitTokenWithSigner.
	validRaw, err := MintBootstrapBiscuitTokenWithSigner(t1Priv, &tier1ID, pid, api.RoleNode, now.Add(10*time.Minute), nil, map[string]string{"region": "us-east"}, &HardwarePosture{
		Tier:    api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:  "sev_snp",
		CapMask: api.HWCapHWKeyNonExportable,
	})
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitTokenWithSigner: %v", err)
	}
	if _, _, gotKID, _, err := VerifyBiscuitWithScope(validRaw, pid, time.Second, baseOpts()); err != nil || gotKID == nil || *gotKID != tier1ID {
		t.Fatalf("valid Tier-1 biscuit rejected: kid=%v err=%v", gotKID, err)
	}

	baseFacts := func() []biscuit.Fact {
		return []biscuit.Fact{
			{Predicate: biscuit.Predicate{Name: api.FactIssuedBy, IDs: []biscuit.Term{biscuit.Integer(int64(tier1ID))}}},
			{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(now.Add(10 * time.Minute))}}},
			{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleNode)}}},
			{Predicate: biscuit.Predicate{Name: api.FactHWTier, IDs: []biscuit.Term{biscuit.Integer(api.HardwareRankSingleEnclave), biscuit.String(api.HardwareTierNameSingleEnclave)}}},
		}
	}

	cases := []struct {
		name  string
		build func() []byte
	}{
		{
			name: "forged router role",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleRouter)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "forged auditor role",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleAuditor)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "forged 24h expiry",
			build: func() []byte {
				fs := baseFacts()
				fs[1] = biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(now.Add(24 * time.Hour))}}}
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "forged hw_tier 0",
			build: func() []byte {
				fs := baseFacts()
				fs[5] = biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactHWTier, IDs: []biscuit.Term{biscuit.Integer(api.HardwareRankSiliconInterlock), biscuit.String(api.HardwareTierNameSiliconInterlock)}}}
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "missing hw_tier",
			build: func() []byte {
				return mintRawWithFacts(t, t1Priv, tier1ID, baseFacts()[:5], false)
			},
		},
		{
			name: "duplicate hw_tier",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactHWTier, IDs: []biscuit.Term{biscuit.Integer(api.HardwareRankSoftwareOnly), biscuit.String(api.HardwareTierNameSoftwareOnly)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "disallowed hw_cap",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactHWCap, IDs: []biscuit.Term{biscuit.String("nic_taint_interlock")}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "disallowed declassifier_key",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactDeclassifierKey, IDs: []biscuit.Term{biscuit.Bytes(bytes.Repeat([]byte{0x11}, 32))}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "disallowed stratum",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactStratum, IDs: []biscuit.Term{biscuit.Integer(0)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "disallowed region label",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.String("region"), biscuit.String("eu-west")}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "disallowed claim issuer",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.String("iss"), biscuit.String("https://evil.example")}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "wrong issued_by",
			build: func() []byte {
				fs := baseFacts()
				fs[0] = biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactIssuedBy, IDs: []biscuit.Term{biscuit.Integer(int64(tier0ID))}}}
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "reserved right relay",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactRight, IDs: []biscuit.Term{biscuit.String(api.RightRelay)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "unknown custom predicate",
			build: func() []byte {
				fs := append(baseFacts(), biscuit.Fact{Predicate: biscuit.Predicate{Name: "smuggled_flag", IDs: []biscuit.Term{biscuit.Bool(true)}}})
				return mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			},
		},
		{
			name: "block-0 rule rejected",
			build: func() []byte {
				return mintRawWithFacts(t, t1Priv, tier1ID, baseFacts(), true)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, _, err := VerifyBiscuitWithScope(tc.build(), pid, time.Second, baseOpts()); !errors.Is(err, ErrTier1CeilingViolation) {
				t.Fatalf("expected ErrTier1CeilingViolation, got %v", err)
			}
		})
	}

	// 4th rogue artifact: MeshEvent_KEY_ROTATION signed by Tier-1 key_id rejected offline.
	ev := &api.MeshEvent{Type: api.MeshEvent_KEY_ROTATION, NewPublicKey: t1Pub}
	if err := api.SignMeshEvent(ev, tier1ID, t1Priv, now); err == nil {
		t.Fatal("SignMeshEvent must refuse Tier-1 key_id")
	}

	// Instant revocation via IsIntermediateRevoked.
	revOpts := baseOpts()
	revOpts.IsIntermediateRevoked = func(id uint32) bool { return id == tier1ID }
	if _, _, _, _, err := VerifyBiscuitWithScope(validRaw, pid, time.Second, revOpts); !errors.Is(err, ErrIntermediateKeyRevoked) {
		t.Fatalf("expected ErrIntermediateKeyRevoked, got %v", err)
	}

	// Monotonic T_effective rejects expired biscuit and expired cert even if wall clock rolled back.
	futureOpts := baseOpts()
	futureOpts.Now = now.Add(20 * time.Minute)
	if _, _, _, _, err := VerifyBiscuitWithScope(validRaw, pid, time.Second, futureOpts); err == nil {
		t.Fatal("expected expired biscuit/cert rejection under monotonic T_effective")
	}

	// 0x3 canary trap and 0x4 reserved class rejected.
	canaryID, err := api.EncodeRootKeyID(api.RootKeyClassTier1CanaryTrap, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	canaryRaw := mintRawWithFacts(t, t1Priv, canaryID, baseFacts(), false)
	if _, _, _, _, err := VerifyBiscuitWithScope(canaryRaw, pid, time.Second, baseOpts()); !errors.Is(err, ErrCanaryTrapToken) {
		t.Fatalf("expected ErrCanaryTrapToken, got %v", err)
	}
	reservedID := uint32(0x4000_1001)
	reservedRaw := mintRawWithFacts(t, t1Priv, reservedID, baseFacts(), false)
	if _, _, _, _, err := VerifyBiscuitWithScope(reservedRaw, pid, time.Second, baseOpts()); err == nil {
		t.Fatal("expected reserved class 0x4 rejection")
	}

	// 0x2 partition cell rejected without active verified PartitionSubEpochCert, accepted with one.
	partitionID, err := api.EncodeRootKeyID(api.RootKeyClassTier1PartitionCell, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	partitionPub, partitionPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	partitionCert := &api.IntermediateIssuerCert{
		KeyId:         partitionID,
		Algorithm:     api.HWKeyAlgEd25519,
		PublicKey:     partitionPub,
		NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:    timestamppb.New(now.Add(2 * time.Hour)),
		Scope: &api.IssuerScopeConstraints{
			AllowedRoles:     []string{api.RoleNode},
			MaxTokenTtl:      durationpb.New(30 * time.Minute),
			MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
		},
	}
	if err := api.SignIntermediateIssuerCert(partitionCert, tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	partitionRaw, err := MintBootstrapBiscuitTokenWithSigner(partitionPriv, &partitionID, pid, api.RoleNode, now.Add(15*time.Minute), nil, nil, &HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY})
	if err != nil {
		t.Fatal(err)
	}
	partitionOpts := baseOpts()
	partitionOpts.IntermediateCerts[partitionID] = partitionCert
	if _, _, _, _, err := VerifyBiscuitWithScope(partitionRaw, pid, time.Second, partitionOpts); !errors.Is(err, ErrPartitionCellNotActive) {
		t.Fatalf("expected ErrPartitionCellNotActive without PartitionSubEpochCert, got %v", err)
	}
	// Construct a valid 2-router PartitionSubEpochCert and verify acceptance.
	makeR := func(hw, op string) (ed25519.PrivateKey, *ecdsa.PrivateKey, peer.ID, *api.RouterInfo) {
		rp, rpriv, _ := ed25519.GenerateKey(rand.Reader)
		lp, _ := crypto.UnmarshalEd25519PublicKey(rp)
		rpid, _ := peer.IDFromPublicKey(lp)
		vp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		vpb, _ := api.ECVRFEncodePublicKey(&vp.PublicKey)
		hk := sha256.Sum256(rp)
		return rpriv, vp, rpid, &api.RouterInfo{
			PeerId: rpid.String(), Stratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE,
			HwTier: api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, HwFamily: hw, OperatorDomain: op,
			HwKeyHash: hk[:], VrfPublicKeyP256: vpb,
		}
	}
	r0Priv, r0VRF, r0PID, r0Info := makeR("amd-sev-snp", "op-a")
	r1Priv, _, r1PID, r1Info := makeR("intel-tdx", "op-b")
	baseSalt := bytes.Repeat([]byte{0x3c}, api.KademliaEpochSaltBytes)
	alpha, _ := api.PartitionVRFAlpha(1, 1, baseSalt)
	proof, beta, vrfErr := api.ECVRFProveP256(r0VRF, alpha)
	var nextSalt [32]byte
	if fips140.Enabled() {
		if !errors.Is(vrfErr, api.ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFProveP256 in FIPS mode = %v, want ErrECVRFDisabledInFIPS", vrfErr)
		}
		copy(nextSalt[:], baseSalt)
		// Partition contingency certs MUST also fail closed in VerifyBiscuitWithScope under FIPS.
		subCert := &api.PartitionSubEpochCert{
			BaseQuorumEpoch: 1, SubEpoch: 1, SubEpochSalt: nextSalt[:], VrfOutput: make([]byte, 32), VrfProof: make([]byte, 80),
			LeaderPeerId: r0PID.String(), PartitionStartTime: timestamppb.New(now), ExpireTime: timestamppb.New(now.Add(time.Hour)),
		}
		_ = api.CosignPartitionSubEpochCert(subCert, r0PID, r0Priv)
		_ = api.CosignPartitionSubEpochCert(subCert, r1PID, r1Priv)
		partitionOpts.PartitionCertChain = []*api.PartitionSubEpochCert{subCert}
		partitionOpts.PartitionRoster = []*api.RouterInfo{r0Info, r1Info}
		partitionOpts.PartitionBaseEpoch = 1
		partitionOpts.PartitionBaseSalt = baseSalt
		partitionOpts.PartitionSettings = api.DirectorySettings{Replication: 2, Reprovide: time.Minute, RecordTTL: 3 * time.Minute, MaxPartitionHorizon: time.Hour, MinPartitionStratum0: 2, MinPartitionDomains: 2}
		partitionOpts.PartitionAnchorTime = now
		if _, _, _, _, err := VerifyBiscuitWithScope(partitionRaw, pid, time.Second, partitionOpts); !errors.Is(err, api.ErrECVRFDisabledInFIPS) {
			t.Fatalf("0x2 partition token in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
		}
	} else {
		if vrfErr != nil {
			t.Fatalf("ECVRFProveP256: %v", vrfErr)
		}
		nextSalt, _ = api.DerivePartitionSubEpochSalt(1, 1, baseSalt, beta[:])
		subCert := &api.PartitionSubEpochCert{
			BaseQuorumEpoch: 1, SubEpoch: 1, SubEpochSalt: nextSalt[:], VrfOutput: beta[:], VrfProof: proof,
			LeaderPeerId: r0PID.String(), PartitionStartTime: timestamppb.New(now), ExpireTime: timestamppb.New(now.Add(time.Hour)),
		}
		if err := api.CosignPartitionSubEpochCert(subCert, r0PID, r0Priv); err != nil {
			t.Fatal(err)
		}
		if err := api.CosignPartitionSubEpochCert(subCert, r1PID, r1Priv); err != nil {
			t.Fatal(err)
		}
		partitionOpts.PartitionCertChain = []*api.PartitionSubEpochCert{subCert}
		partitionOpts.PartitionRoster = []*api.RouterInfo{r0Info, r1Info}
		partitionOpts.PartitionBaseEpoch = 1
		partitionOpts.PartitionBaseSalt = baseSalt
		partitionOpts.PartitionSettings = api.DirectorySettings{Replication: 2, Reprovide: time.Minute, RecordTTL: 3 * time.Minute, MaxPartitionHorizon: time.Hour, MinPartitionStratum0: 2, MinPartitionDomains: 2}
		partitionOpts.PartitionAnchorTime = now
		if _, _, _, _, err := VerifyBiscuitWithScope(partitionRaw, pid, time.Second, partitionOpts); err != nil {
			t.Fatalf("expected 0x2 partition token accepted with active verified PartitionSubEpochCert, got %v", err)
		}
	}

	t.Run("ceiling enforcement and typed-nil regressions", func(t *testing.T) {
		// Typed-nil ed25519.PrivateKey rejected without panic.
		var nilPriv ed25519.PrivateKey
		if _, err := MintBootstrapBiscuitTokenWithHardware(nilPriv, pid, api.RoleNode, now.Add(time.Minute), nil, nil, nil); err == nil {
			t.Fatal("expected error for typed-nil ed25519.PrivateKey")
		}
		// Pre-materialized granted_* and target_unrestricted facts are rejected in Tier-1 Block 0.
		for _, badFact := range []biscuit.Fact{
			{Predicate: biscuit.Predicate{Name: api.FactGrantedServiceAllTypes, IDs: []biscuit.Term{biscuit.Bool(true)}}},
			{Predicate: biscuit.Predicate{Name: api.FactTargetUnrestricted, IDs: []biscuit.Term{biscuit.Bool(true)}}},
			{Predicate: biscuit.Predicate{Name: api.FactRight, IDs: []biscuit.Term{biscuit.String("custom")}}},
			{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(testPeer(t).String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactGroup, IDs: []biscuit.Term{biscuit.String("admins")}}},
			{Predicate: biscuit.Predicate{Name: api.FactHWKeyHash, IDs: []biscuit.Term{biscuit.Bytes(bytes.Repeat([]byte{1}, 32))}}},
		} {
			fs := baseFacts()
			if badFact.Name == api.FactHWKeyHash {
				fs = append(fs, biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactHWKeyHash, IDs: []biscuit.Term{biscuit.Bytes(bytes.Repeat([]byte{2}, 32))}}})
			}
			fs = append(fs, badFact)
			raw := mintRawWithFacts(t, t1Priv, tier1ID, fs, false)
			if _, _, _, _, err := VerifyBiscuitWithScope(raw, "", time.Second, baseOpts()); !errors.Is(err, ErrTier1CeilingViolation) {
				t.Fatalf("fact %s: got %v, want ErrTier1CeilingViolation", badFact.Name, err)
			}
		}
		// reserved label rejected even with wildcard allowed_label_patterns "*".
		wildCert := &api.IntermediateIssuerCert{
			KeyId: tier1ID, Algorithm: api.HWKeyAlgEd25519, PublicKey: t1Pub,
			NotBeforeTime: timestamppb.New(now.Add(-time.Minute)), ExpireTime: timestamppb.New(now.Add(15 * time.Minute)),
			Scope: &api.IssuerScopeConstraints{AllowedRoles: []string{api.RoleNode}, MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE, AllowedLabelPatterns: []string{"*"}},
		}
		if err := api.SignIntermediateIssuerCert(wildCert, tier0ID, t0Priv); err != nil {
			t.Fatal(err)
		}
		wildOpts := baseOpts()
		wildOpts.IntermediateCerts = map[uint32]*api.IntermediateIssuerCert{tier1ID: wildCert}
		resLabelRaw := mintRawWithFacts(t, t1Priv, tier1ID, append(baseFacts(), biscuit.Fact{
			Predicate: biscuit.Predicate{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.String("hw_tier"), biscuit.String("tier_0")}},
		}), false)
		if _, _, _, _, err := VerifyBiscuitWithScope(resLabelRaw, "", time.Second, wildOpts); !errors.Is(err, ErrTier1CeilingViolation) {
			t.Fatalf("reserved label under wildcard: got %v, want ErrTier1CeilingViolation", err)
		}
		// AllowExpired accepts expired Tier-1 token (and expired Tier-1 cert) during refresh.
		expOpts := baseOpts()
		expOpts.AllowExpired = true
		expOpts.Now = now.Add(20 * time.Minute)
		if _, auth, _, _, _, _, err := VerifyBiscuitWithScopeAuthorizer(validRaw, pid, time.Second, expOpts); err != nil {
			t.Fatalf("AllowExpired on expired Tier-1 token/cert failed: %v", err)
		} else if gotPID, pErr := ExtractPeerIDFromAuthorizer(auth); pErr != nil || gotPID != pid {
			t.Fatalf("ExtractPeerIDFromAuthorizer = %v (err=%v), want %v", gotPID, pErr, pid)
		}
		// AttachTier1RoleCeilingCheck rejects derived role outside scope.AllowedRoles.
		bTok, err := biscuit.Unmarshal(validRaw)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := bTok.AuthorizerFrom(t1Pub)
		if err != nil {
			t.Fatal(err)
		}
		auth.AddRule(biscuit.Rule{
			Head: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleAdmin)}},
			Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
		})
		AttachTier1RoleCeilingCheck(auth, cert.Scope)
		auth.AddPolicy(api.AllowIfTruePolicy)
		if err := auth.Authorize(); err == nil {
			t.Fatal("AttachTier1RoleCeilingCheck failed to reject derived mesh:role:admin")
		}
		// 0x2 partition token expiry exceeding PartitionSubEpochCert.ExpireTime rejected.
		longPartitionRaw := mintRawWithFacts(t, partitionPriv, partitionID, []biscuit.Fact{
			{Predicate: biscuit.Predicate{Name: api.FactIssuedBy, IDs: []biscuit.Term{biscuit.Integer(int64(partitionID))}}},
			{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(now.Add(10 * time.Minute))}}},
			{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleNode)}}},
			{Predicate: biscuit.Predicate{Name: api.FactHWTier, IDs: []biscuit.Term{biscuit.Integer(api.HardwareRankSingleEnclave), biscuit.String(api.HardwareTierNameSingleEnclave)}}},
		}, false)
		shortSub := &api.PartitionSubEpochCert{
			BaseQuorumEpoch: 1, SubEpoch: 1, SubEpochSalt: nextSalt[:], VrfOutput: beta[:], VrfProof: proof,
			LeaderPeerId: r0PID.String(), PartitionStartTime: timestamppb.New(now), ExpireTime: timestamppb.New(now.Add(5 * time.Minute)),
		}
		if err := api.CosignPartitionSubEpochCert(shortSub, r0PID, r0Priv); err != nil {
			t.Fatal(err)
		}
		if err := api.CosignPartitionSubEpochCert(shortSub, r1PID, r1Priv); err != nil {
			t.Fatal(err)
		}
		shortOpts := partitionOpts
		shortOpts.PartitionCertChain = []*api.PartitionSubEpochCert{shortSub}
		wantLongErr := ErrTier1CeilingViolation
		if fips140.Enabled() {
			wantLongErr = api.ErrECVRFDisabledInFIPS
		}
		if _, _, _, _, err := VerifyBiscuitWithScope(longPartitionRaw, pid, time.Second, shortOpts); !errors.Is(err, wantLongErr) {
			t.Fatalf("Partition token past sub-epoch cert expiry: got %v, want %v", err, wantLongErr)
		}
		// InspectVerifiedBiscuitWithScope preserves Tier1Scope so
		// claims.NewAuthorizer rejects roles derived outside allowed_roles.
		claims, err := InspectVerifiedBiscuitWithScope(validRaw, time.Second, baseOpts())
		if err != nil {
			t.Fatalf("InspectVerifiedBiscuitWithScope: %v", err)
		}
		if claims.Tier1Scope == nil {
			t.Fatal("expected Tier1Scope populated on Tier-1 VerifiedBiscuitClaims")
		}
		cAuth, err := claims.NewAuthorizer(time.Second)
		if err != nil {
			t.Fatalf("claims.NewAuthorizer: %v", err)
		}
		cAuth.AddRule(biscuit.Rule{
			Head: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleAdmin)}},
			Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
		})
		cAuth.AddPolicy(api.AllowIfTruePolicy)
		if err := cAuth.Authorize(); err == nil {
			t.Fatal("claims.NewAuthorizer failed to reject derived mesh:role:admin on Tier-1 token")
		}
		// Returned Authorizer carries no shadowing allow-if-true policy.
		_, retAuth, _, _, _, _, err := VerifyBiscuitWithScopeAuthorizer(validRaw, pid, time.Second, baseOpts())
		if err != nil {
			t.Fatalf("VerifyBiscuitWithScopeAuthorizer: %v", err)
		}
		retAuth.AddPolicy(biscuit.Policy{
			Kind:    biscuit.PolicyKindDeny,
			Queries: []biscuit.Rule{{Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(pid.String())}}}}},
		})
		retAuth.AddPolicy(api.AllowIfTruePolicy)
		if err := retAuth.Authorize(); err == nil {
			t.Fatal("VerifyBiscuitWithScopeAuthorizer returned authorizer shadowed caller deny policy")
		}
		// claims.NewAuthorizer works for P-256 Tier-0 root keys too.
		p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p256KID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		p256Raw, err := MintBootstrapBiscuitTokenWithSigner(p256Priv, &p256KID, pid, api.RoleNode, now.Add(5*time.Minute), nil, nil, nil)
		if err != nil {
			t.Fatalf("mint P-256 biscuit: %v", err)
		}
		p256Claims, err := InspectVerifiedBiscuitWithScope(p256Raw, time.Second, ScopedVerifyOptions{
			TrustedTier0:           map[uint32]stdcrypto.PublicKey{p256KID: &p256Priv.PublicKey},
			RequireStrictRootKeyID: true,
			Now:                    now,
		})
		if err != nil {
			t.Fatalf("InspectVerifiedBiscuitWithScope(P-256): %v", err)
		}
		if p256Auth, err := p256Claims.NewAuthorizer(time.Second); err != nil {
			t.Fatalf("claims.NewAuthorizer(P-256): %v", err)
		} else {
			p256Auth.AddPolicy(api.AllowIfTruePolicy)
			if err := p256Auth.Authorize(); err != nil {
				t.Fatalf("Authorize(P-256): %v", err)
			}
		}
	})
}

func TestRequireIngressDocumentsWithKey(t *testing.T) {
	now := time.Now()
	exp := now.Add(time.Hour)
	pid := testPeer(t)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tier1ID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	roles := []*api.PolicyRole{
		{Name: "doc-publisher", AllowIngressDocuments: true},
		{Name: "plain-node"},
	}
	policyRules, _ := api.BuildPolicyRules(roles, nil)
	parsedRules := make([]biscuit.Rule, 0, len(policyRules))
	for _, r := range policyRules {
		parsedRules = append(parsedRules, r.Rule)
	}

	mint := func(t *testing.T, signer stdcrypto.Signer, kid *uint32, role string) *biscuit.Biscuit {
		t.Helper()
		raw, err := MintBootstrapBiscuitTokenWithSigner(signer, kid, pid, role, exp, roles, nil, nil)
		if err != nil {
			t.Fatalf("mint %s: %v", role, err)
		}
		tok, err := biscuit.Unmarshal(raw)
		if err != nil {
			t.Fatalf("unmarshal %s: %v", role, err)
		}
		return tok
	}

	tests := []struct {
		name       string
		tok        *biscuit.Biscuit
		key        stdcrypto.PublicKey
		rules      []biscuit.Rule
		tier1Scope *api.IssuerScopeConstraints
		wantErr    bool
	}{
		{
			name:    "ed25519 authority grant allowed without mesh rules",
			tok:     mint(t, edPriv, nil, "doc-publisher"),
			key:     edPub,
			wantErr: false,
		},
		{
			name:    "p256 tier0 role allowed via mesh rules",
			tok:     mint(t, p256Priv, &tier0ID, "doc-publisher"),
			key:     &p256Priv.PublicKey,
			rules:   parsedRules,
			wantErr: false,
		},
		{
			name:       "tier1 allowed role passes via mesh rules",
			tok:        mint(t, edPriv, &tier1ID, "doc-publisher"),
			key:        edPub,
			rules:      parsedRules,
			tier1Scope: &api.IssuerScopeConstraints{AllowedRoles: []string{"doc-publisher"}},
			wantErr:    false,
		},
		{
			name:       "tier1 role outside issuer ceiling denied",
			tok:        mint(t, edPriv, &tier1ID, "doc-publisher"),
			key:        edPub,
			rules:      parsedRules,
			tier1Scope: &api.IssuerScopeConstraints{AllowedRoles: []string{"plain-node"}},
			wantErr:    true,
		},
		{
			name:    "role without ingress documents grant denied",
			tok:     mint(t, edPriv, nil, "plain-node"),
			key:     edPub,
			rules:   parsedRules,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireIngressDocumentsWithKey(tc.tok, tc.key, tc.rules, 0, time.Second, tc.tier1Scope)
			if (err != nil) != tc.wantErr {
				t.Fatalf("RequireIngressDocumentsWithKey() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}

	t.Run("legacy Ed25519 wrapper RequireIngressDocuments", func(t *testing.T) {
		if err := RequireIngressDocuments(mint(t, edPriv, nil, "doc-publisher"), edPub, nil, time.Second); err != nil {
			t.Fatalf("RequireIngressDocuments(allowed) = %v, want nil", err)
		}
		if err := RequireIngressDocuments(mint(t, edPriv, nil, "plain-node"), edPub, parsedRules, time.Second); err == nil {
			t.Fatal("RequireIngressDocuments(denied) = nil, want error")
		}
	})
}
