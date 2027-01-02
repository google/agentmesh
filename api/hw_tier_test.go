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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
)

func TestHardwareTierLattice(t *testing.T) {
	cases := []struct {
		tier     HardwareTier
		wantRank int64
		wantName string
		wantErr  bool
	}{
		{HardwareTier_HARDWARE_TIER_UNSPECIFIED, 40, "tier_4_software_only", false},
		{HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, 0, "tier_0_silicon_interlock", false},
		{HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, 10, "tier_1_split_enclave", false},
		{HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE, 20, "tier_2_single_enclave", false},
		{HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, 30, "tier_3_hw_rooted_host", false},
		{HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, 40, "tier_4_software_only", false},
		{HardwareTier(99), 40, "tier_4_software_only", true},
	}
	for _, tc := range cases {
		if got := HardwareTierRank(tc.tier); got != tc.wantRank {
			t.Errorf("HardwareTierRank(%v) = %d, want %d", tc.tier, got, tc.wantRank)
		}
		if got := HardwareTierName(tc.tier); got != tc.wantName {
			t.Errorf("HardwareTierName(%v) = %q, want %q", tc.tier, got, tc.wantName)
		}
		err := ValidateHardwareTier(tc.tier)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateHardwareTier(%v) err = %v, wantErr %v", tc.tier, err, tc.wantErr)
		}
		if !tc.wantErr && tc.tier != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			roundTrip, err := HardwareTierFromRank(tc.wantRank)
			if err != nil || roundTrip != tc.tier {
				t.Errorf("HardwareTierFromRank(%d) = (%v, %v), want (%v, nil)", tc.wantRank, roundTrip, err, tc.tier)
			}
		}
	}

	if _, err := HardwareTierFromRank(15); err == nil {
		t.Fatal("expected error for unknown hardware tier rank 15")
	}

	// HardwareTierMeetsMin must fail closed on unknown minTier or unknown actualRank.
	if !HardwareTierMeetsMin(HardwareRankSiliconInterlock, HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE) {
		t.Fatal("future tier 0 (rank 0) must satisfy existing min tier 1 (rank 10)")
	}
	if HardwareTierMeetsMin(HardwareRankHWRootedHost, HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE) {
		t.Fatal("rank 30 must not satisfy min tier 1 (rank 10)")
	}
	if !HardwareTierMeetsMin(HardwareRankSoftwareOnly, HardwareTier_HARDWARE_TIER_UNSPECIFIED) {
		t.Fatal("UNSPECIFIED policy floor must permit valid rank 40")
	}
	if HardwareTierMeetsMin(HardwareRankSiliconInterlock, HardwareTier(99)) {
		t.Fatal("unknown policy min_hw_tier enum must fail closed")
	}
	if HardwareTierMeetsMin(15, HardwareTier_HARDWARE_TIER_UNSPECIFIED) {
		t.Fatal("unknown actual rank 15 must fail closed")
	}

	// Weakest-link delegation meet + Auditor floor edge cases.
	for _, tc := range []struct {
		name         string
		subj         HardwareTier
		actor        HardwareTier
		auditorFloor HardwareTier
		delegated    bool
		want         int64
	}{
		{"delegated (10,30)", HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, HardwareTier_HARDWARE_TIER_UNSPECIFIED, true, HardwareRankHWRootedHost},
		{"direct ignores actor", HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, HardwareTier_HARDWARE_TIER_UNSPECIFIED, false, HardwareRankSplitEnclave},
		{"delegated unset actor fails closed", HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, HardwareTier_HARDWARE_TIER_UNSPECIFIED, HardwareTier_HARDWARE_TIER_UNSPECIFIED, true, HardwareRankSoftwareOnly},
		{"unknown subject fails closed", HardwareTier(99), HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, HardwareTier_HARDWARE_TIER_UNSPECIFIED, true, HardwareRankSoftwareOnly},
		{"unknown auditorFloor fails closed", HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, HardwareTier(99), true, HardwareRankSoftwareOnly},
		{"auditor floor dominates", HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, true, HardwareRankSoftwareOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EffectiveHardwareRank(tc.subj, tc.actor, tc.auditorFloor, tc.delegated); got != tc.want {
				t.Fatalf("EffectiveHardwareRank = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestHardwareCapMask(t *testing.T) {
	mask := HWCapNICTaintInterlock | HWCapDDRopImmuneSRAM | HWCapUPUVHumanPresence
	names, err := HardwareCapNames(mask)
	if err != nil {
		t.Fatalf("HardwareCapNames: %v", err)
	}
	want := []string{"nic_taint_interlock", "ddrop_immune_sram", "up_uv_human_presence"}
	if !slices.Equal(names, want) {
		t.Fatalf("HardwareCapNames = %v, want %v", names, want)
	}
	for _, n := range want {
		bit, err := HardwareCapBitFromName(n)
		if err != nil || mask&bit == 0 {
			t.Fatalf("HardwareCapBitFromName(%q) = (0x%x, %v)", n, bit, err)
		}
	}
	if !HardwareCapMaskSatisfies(mask, HWCapNICTaintInterlock|HWCapDDRopImmuneSRAM) {
		t.Fatal("expected mask to satisfy subset")
	}
	if HardwareCapMaskSatisfies(mask, HWCapFLRASIDScrub) {
		t.Fatal("mask must not satisfy unset bit")
	}
	if HardwareCapMaskSatisfies(uint64(1)<<63, 0) {
		t.Fatal("reserved unknown bit in actual mask must fail closed")
	}
	if HardwareCapMaskSatisfies(mask, uint64(1)<<63) {
		t.Fatal("reserved unknown bit in required mask must fail closed")
	}
	if _, err := HardwareCapNames(uint64(1) << 63); err == nil {
		t.Fatal("expected error for reserved unknown capability bit")
	}
	if _, err := HardwareCapBitFromName("nonexistent"); err == nil {
		t.Fatal("expected error for unknown capability name")
	}
}

func TestComputeHardwareKeyHash(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}

	h1, alg1, canon1, err := ComputeHardwareKeyHashFromPublicKey(&p256Key.PublicKey)
	if err != nil || alg1 != HWKeyAlgSecp256r1 || len(canon1) != 33 {
		t.Fatalf("p256 hash failed: alg=%q len=%d err=%v", alg1, len(canon1), err)
	}
	h1Repeat, err := ComputeHardwareKeyHash(HWKeyAlgSecp256r1, canon1)
	if err != nil || h1 != h1Repeat {
		t.Fatalf("p256 hash determinism failed: %v", err)
	}

	h2, alg2, _, err := ComputeHardwareKeyHashFromPublicKey(edPub)
	if err != nil || alg2 != HWKeyAlgEd25519 {
		t.Fatalf("ed25519 hash failed: alg=%q err=%v", alg2, err)
	}
	if h1 == h2 {
		t.Fatal("distinct keys produced colliding hashes")
	}

	h3, alg3, rsaDER, err := ComputeHardwareKeyHashFromPublicKey(&rsaKey.PublicKey)
	if err != nil || alg3 != HWKeyAlgRSA || h3 == h1 {
		t.Fatalf("rsa hash failed: alg=%q err=%v", alg3, err)
	}
	h3Repeat, err := ComputeHardwareKeyHash(HWKeyAlgRSA, rsaDER)
	if err != nil || h3 != h3Repeat {
		t.Fatalf("rsa hash determinism failed: %v", err)
	}

	// Non-canonical RSA SPKI DER (trailing byte inside PKCS#1 BIT STRING)
	// passes x509.ParsePKIXPublicKey in Go stdlib but MUST be rejected to prevent
	// HW_KEY_REVOKED digest evasion.
	pkcs1, err := asn1.Marshal(struct {
		N *big.Int
		E int
	}{rsaKey.N, rsaKey.E})
	if err != nil {
		t.Fatalf("marshal pkcs1: %v", err)
	}
	nonCanonicalSPKI, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		BitString asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1},
			Parameters: asn1.NullRawValue,
		},
		BitString: asn1.BitString{
			Bytes:     append(slices.Clone(pkcs1), 0x00),
			BitLength: (len(pkcs1) + 1) * 8,
		},
	})
	if err != nil {
		t.Fatalf("marshal non-canonical spki: %v", err)
	}
	if _, err := x509.ParsePKIXPublicKey(nonCanonicalSPKI); err != nil {
		t.Fatalf("precondition failed: Go x509 did not accept non-canonical SPKI: %v", err)
	}
	if _, err := ComputeHardwareKeyHash(HWKeyAlgRSA, nonCanonicalSPKI); err == nil {
		t.Fatal("non-canonical RSA SPKI DER with trailing byte MUST be rejected")
	}

	// Weak/invalid RSA parameters (1024-bit, >8192-bit DoS, even modulus, E=1/2/4).
	odd2048 := new(big.Int).SetBit(new(big.Int).SetBit(big.NewInt(0), 2047, 1), 0, 1)
	even2048 := new(big.Int).SetBit(big.NewInt(0), 2047, 1)
	odd1024 := new(big.Int).SetBit(new(big.Int).SetBit(big.NewInt(0), 1023, 1), 0, 1)
	odd8193 := new(big.Int).SetBit(new(big.Int).SetBit(big.NewInt(0), 8192, 1), 0, 1)
	for _, tc := range []struct {
		name string
		pub  *rsa.PublicKey
	}{
		{"typed nil rsa", (*rsa.PublicKey)(nil)},
		{"1024-bit rsa", &rsa.PublicKey{N: odd1024, E: 65537}},
		{"8193-bit oversized rsa", &rsa.PublicKey{N: odd8193, E: 65537}},
		{"even modulus", &rsa.PublicKey{N: even2048, E: 65537}},
		{"E=1", &rsa.PublicKey{N: odd2048, E: 1}},
		{"E=2", &rsa.PublicKey{N: odd2048, E: 2}},
		{"E=4", &rsa.PublicKey{N: odd2048, E: 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := ComputeHardwareKeyHashFromPublicKey(tc.pub); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	if _, err := ComputeHardwareKeyHash(HWKeyAlgRSA, make([]byte, maxRSASPKIDERBytes+1)); err == nil {
		t.Fatal("expected oversized RSA SPKI DER to fail")
	}

	// Ed25519 small-order, off-curve, and non-canonical y >= 2^255-19 MUST be rejected.
	// Fixed known off-curve y = 2 (no sqrt for (4-1)/(4d+1) mod 2^255-19).
	offCurveEd := make([]byte, 32)
	offCurveEd[0] = 0x05 // verify off-curve below
	if validateEd25519PublicKey(offCurveEd) == nil {
		// Deterministic fallback search only if 0x05 happened to be on-curve.
		for b := byte(2); b < 100; b++ {
			offCurveEd[0] = b
			if validateEd25519PublicKey(offCurveEd) != nil && !isEd25519SmallOrder(offCurveEd) {
				break
			}
		}
	}
	nonCanonicalEd := bytes.Repeat([]byte{0xff}, 32)
	nonCanonicalEd[31] = 0x7f
	nonCanonicalEd[0] = 0xf0 // y = p + 3 (non-canonical >= p)
	smallOrderIdentity := [32]byte{0x01}
	smallOrder8 := [32]byte{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	}
	negZeroIdentity := [32]byte{0x01}
	negZeroIdentity[31] = 0x80
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"short ed25519", []byte{1, 2, 3}},
		{"small-order zero", make([]byte, 32)},
		{"small-order identity", slices.Clone(smallOrderIdentity[:])},
		{"small-order order 8", slices.Clone(smallOrder8[:])},
		{"negative zero x", slices.Clone(negZeroIdentity[:])},
		{"off-curve ed25519", offCurveEd},
		{"non-canonical y>=p", nonCanonicalEd},
	} {
		t.Run("ed25519/"+tc.name, func(t *testing.T) {
			if _, err := ComputeHardwareKeyHash(HWKeyAlgEd25519, tc.raw); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// P-256 & generic negative cases (uncompressed via non-deprecated Bytes(), off-curve, infinity, typed-nil, nil).
	uncompressed, err := p256Key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("p256 PublicKey.Bytes: %v", err)
	}
	if _, err := ComputeHardwareKeyHash(HWKeyAlgSecp256r1, uncompressed); err == nil {
		t.Fatal("expected error for 65-byte uncompressed P-256 key")
	}
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pub  crypto.PublicKey
	}{
		{"nil interface", nil},
		{"typed nil ecdsa", (*ecdsa.PublicKey)(nil)},
		{"uninitialized p256", &ecdsa.PublicKey{Curve: elliptic.P256()}},
		{"p384 curve", &p384Priv.PublicKey},
	} {
		t.Run("p256/"+tc.name, func(t *testing.T) {
			if _, _, _, err := ComputeHardwareKeyHashFromPublicKey(tc.pub); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	if _, err := ComputeHardwareKeyHash("md5", []byte("abc")); err == nil {
		t.Fatal("expected error for unsupported alg")
	}
}

func TestRootKeyIDBitPacking(t *testing.T) {
	if _, err := DecodeRootKeyID(0); err == nil {
		t.Fatal("DecodeRootKeyID(0) must fail closed")
	}
	if IsTier0RootKeyID(0) || IsWorkloadCellRootKeyID(0) || IsPartitionCellRootKeyID(0) || IsCanaryTrapRootKeyID(0) {
		t.Fatal("root key ID 0 must not match any class predicate")
	}
	if _, err := DecodeRootKeyID(0x10010000); err == nil {
		t.Fatal("non-zero class with slot_id 0 must fail closed")
	}
	if _, err := DecodeRootKeyID(0xF0010001); err == nil {
		t.Fatal("reserved class 0xF must fail closed")
	}

	for _, tc := range []struct {
		name      string
		class     RootKeyClass
		epoch     uint16
		slot      uint16
		tier0     bool
		work      bool
		partition bool
		canary    bool
	}{
		{"tier0 epoch 1 slot 1", RootKeyClassTier0BFTRoot, 1, 1, true, false, false, false},
		{"tier0 max epoch max slot", RootKeyClassTier0BFTRoot, 65535, 4095, true, false, false, false},
		{"tier1 workload cell", RootKeyClassTier1WorkloadCell, 42, 7, false, true, false, false},
		{"tier1 partition cell", RootKeyClassTier1PartitionCell, 42, 99, false, false, true, false},
		{"tier1 canary trap", RootKeyClassTier1CanaryTrap, 42, 5, false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := EncodeRootKeyID(tc.class, tc.epoch, tc.slot)
			if err != nil {
				t.Fatalf("EncodeRootKeyID: %v", err)
			}
			parts, err := DecodeRootKeyID(id)
			if err != nil {
				t.Fatalf("DecodeRootKeyID(0x%08x): %v", id, err)
			}
			if parts.Class != tc.class || parts.RootEpoch != tc.epoch || parts.SlotID != tc.slot {
				t.Fatalf("decoded %+v, want class=%d epoch=%d slot=%d", parts, tc.class, tc.epoch, tc.slot)
			}
			if IsTier0RootKeyID(id) != tc.tier0 ||
				IsWorkloadCellRootKeyID(id) != tc.work ||
				IsPartitionCellRootKeyID(id) != tc.partition ||
				IsCanaryTrapRootKeyID(id) != tc.canary {
				t.Fatalf("class predicates mismatch for 0x%08x", id)
			}
		})
	}

	if _, err := EncodeRootKeyID(RootKeyClass(0x4), 1, 1); err == nil {
		t.Fatal("expected error for reserved class 0x4")
	}
	if _, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 0); err == nil {
		t.Fatal("expected error for slot 0")
	}
	if _, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 4096); err == nil {
		t.Fatal("expected error for slot 4096")
	}
}

func TestValidateLabelKeyNotReserved(t *testing.T) {
	for _, bad := range []string{
		"hw", "HW", "hw.tier", "HW.family", "hw_tier", "hw-tier",
		".hw.tier", "_hw_tier", "-hw-tier",
		"mesh", "mesh.hw.key_hash", "MESH.HW.cap", "mesh_stratum", "mesh-taint",
		".mesh.quarantine",
	} {
		if err := ValidateLabelKeyNotReserved(bad); err == nil {
			t.Errorf("expected reserved label key %q to fail", bad)
		}
		if err := ValidateLabels(map[string]string{bad: "val"}); err == nil {
			t.Errorf("ValidateLabels(%q) must fail closed", bad)
		}
		if err := ValidateLabelPattern(bad + "=*"); err == nil {
			t.Errorf("ValidateLabelPattern(%q=*) must fail closed", bad)
		}
	}
	for _, good := range []string{"region", "env", "hardware", "zone"} {
		if err := ValidateLabelKeyNotReserved(good); err != nil {
			t.Errorf("expected valid label key %q to pass, got %v", good, err)
		}
	}
}
