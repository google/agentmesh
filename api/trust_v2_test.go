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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func makeHighSP256Sig(t *testing.T, lowSSig []byte) []byte {
	t.Helper()
	var parsed ecdsaDERSignature
	rest, err := asn1.Unmarshal(lowSSig, &parsed)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal low-S sig: %v", err)
	}
	parsed.S = new(big.Int).Sub(p256Order, parsed.S)
	highS, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatalf("marshal high-S sig: %v", err)
	}
	return highS
}

func TestKeysResponseV2DefeatsMITMInjection(t *testing.T) {
	tier0Pub, tier0Priv := genKey(t)
	tier1Pub, _ := genKey(t)
	attackerPub, attackerPriv := genKey(t)
	tpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate tp p256: %v", err)
	}
	_, _, tpCompressed, err := ComputeHardwareKeyHashFromPublicKey(&tpPriv.PublicKey)
	if err != nil {
		t.Fatalf("compress tp key: %v", err)
	}
	tier0ID, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatalf("encode tier0 id: %v", err)
	}
	tier1ID, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 1, 2)
	if err != nil {
		t.Fatalf("encode tier1 id: %v", err)
	}
	now := time.Now().UTC()

	makeSignedV2 := func() *KeysResponse {
		icert := &IntermediateIssuerCert{
			KeyId:         tier1ID,
			Algorithm:     HWKeyAlgEd25519,
			PublicKey:     tier1Pub,
			NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
			ExpireTime:    timestamppb.New(now.Add(24 * time.Hour)),
			Scope: &IssuerScopeConstraints{
				AllowedRoles:     []string{"mesh:role:node"},
				MaxTokenTtl:      durationpb.New(15 * time.Minute),
				MaxAssuredHwTier: HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			},
		}
		if err := SignIntermediateIssuerCert(icert, tier0ID, tier0Priv); err != nil {
			t.Fatalf("SignIntermediateIssuerCert: %v", err)
		}
		resp := &KeysResponse{
			PublicKeys:        [][]byte{tier0Pub},
			QuorumEpoch:       1,
			DomainAttestation: &MultiDomainAttestationProof{QuorumEpoch: 1},
			RootKeys: []*RootKeyEntry{{
				RootKeyId:     tier0ID,
				Algorithm:     HWKeyAlgEd25519,
				PublicKey:     tier0Pub,
				NotBeforeTime: timestamppb.New(now.Add(-time.Hour)),
				ExpireTime:    timestamppb.New(now.Add(48 * time.Hour)),
			}},
			IntermediateCerts: []*IntermediateIssuerCert{icert},
			TrustedThirdPartyKeys: []*ThirdPartyVerifierKey{{
				KeyId:          "declassifier-1",
				Algorithm:      HWKeyAlgSecp256r1,
				PublicKey:      tpCompressed,
				Purpose:        "declassify",
				ApproverHwTier: HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			}},
		}
		if err := SignKeysResponseBoth(resp, []ed25519.PrivateKey{tier0Priv}, tier0ID, tier0Priv, now); err != nil {
			t.Fatalf("SignKeysResponseBoth: %v", err)
		}
		return resp
	}

	trusted := map[uint32]crypto.PublicKey{tier0ID: tier0Pub}

	t.Run("valid v2 verifies and tolerates post-sign transparency receipt", func(t *testing.T) {
		resp := makeSignedV2()
		resp.TransparencyReceipt = &TransparencyReceipt{LogId: "worm-1", TreeSize: 42}
		if err := VerifyKeysResponseV2(resp, trusted, now); err != nil {
			t.Fatalf("VerifyKeysResponseV2: %v", err)
		}
		// Pointer *ed25519.PublicKey is also accepted.
		pubPtr := tier0Pub
		if err := VerifyKeysResponseV2(resp, map[uint32]crypto.PublicKey{tier0ID: &pubPtr}, now); err != nil {
			t.Fatalf("VerifyKeysResponseV2(*ed25519.PublicKey): %v", err)
		}
	})

	t.Run("MITM injecting rogue intermediate cert fails v2 verification", func(t *testing.T) {
		resp := makeSignedV2()
		rogueID, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 1, 99)
		if err != nil {
			t.Fatalf("encode rogue id: %v", err)
		}
		resp.IntermediateCerts = append(resp.IntermediateCerts, &IntermediateIssuerCert{
			KeyId:           rogueID,
			Algorithm:       HWKeyAlgEd25519,
			PublicKey:       attackerPub,
			ParentRootKeyId: tier0ID,
			ExpireTime:      timestamppb.New(now.Add(time.Hour)),
			Scope:           &IssuerScopeConstraints{AllowedRoles: []string{"mesh:role:router"}},
		})
		// Legacy VerifyKeysResponse still verifies {PublicKeys, SignTime} for old clients,
		// proving why v2 consumers MUST use VerifyKeysResponseV2.
		if _, err := VerifyKeysResponse(resp, []ed25519.PublicKey{tier0Pub}, now); err != nil {
			t.Fatalf("precondition failed: legacy VerifyKeysResponse did not ignore v2 field: %v", err)
		}
		if err := VerifyKeysResponseV2(resp, trusted, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject MITM-injected intermediate_certs")
		}
	})

	t.Run("intermediate cert parent_signature forgery or expiry is rejected", func(t *testing.T) {
		// Forged parent_signature signed by attacker key even if outer KeysResponse is signed.
		resp := makeSignedV2()
		forgedCert := proto.Clone(resp.IntermediateCerts[0]).(*IntermediateIssuerCert)
		if err := SignIntermediateIssuerCert(forgedCert, tier0ID, attackerPriv); err != nil {
			t.Fatalf("SignIntermediateIssuerCert(attacker): %v", err)
		}
		resp.IntermediateCerts[0] = forgedCert
		if err := SignKeysResponseV2(resp, tier0ID, tier0Priv, now); err != nil {
			t.Fatalf("SignKeysResponseV2: %v", err)
		}
		if err := VerifyKeysResponseV2(resp, trusted, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject intermediate_cert with invalid parent_signature")
		}

		// Expired intermediate_cert is rejected.
		expiredResp := makeSignedV2()
		expiredCert := proto.Clone(expiredResp.IntermediateCerts[0]).(*IntermediateIssuerCert)
		expiredCert.NotBeforeTime = timestamppb.New(now.Add(-2 * time.Hour))
		expiredCert.ExpireTime = timestamppb.New(now.Add(-time.Minute))
		if err := SignIntermediateIssuerCert(expiredCert, tier0ID, tier0Priv); err != nil {
			t.Fatalf("SignIntermediateIssuerCert(expired): %v", err)
		}
		expiredResp.IntermediateCerts[0] = expiredCert
		if err := SignKeysResponseV2(expiredResp, tier0ID, tier0Priv, now); err != nil {
			t.Fatalf("SignKeysResponseV2: %v", err)
		}
		if err := VerifyKeysResponseV2(expiredResp, trusted, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject expired intermediate_cert")
		}

		// Unsigned intermediate_cert rejected even at SignKeysResponseV2 time.
		unsignedCertResp := makeSignedV2()
		unsignedCertResp.IntermediateCerts[0].ParentSignature = nil
		if err := SignKeysResponseV2(unsignedCertResp, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject intermediate_cert without parent_signature")
		}
	})

	t.Run("MITM stripping revoked_intermediate_key_ids or tampering third_party_keys fails", func(t *testing.T) {
		resp := makeSignedV2()
		resp.RevokedIntermediateKeyIds = []uint32{tier1ID}
		if err := SignKeysResponseV2(resp, tier0ID, tier0Priv, now); err != nil {
			t.Fatalf("SignKeysResponseV2: %v", err)
		}
		tampered := proto.Clone(resp).(*KeysResponse)
		tampered.RevokedIntermediateKeyIds = nil
		if err := VerifyKeysResponseV2(tampered, trusted, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject stripped revoked_intermediate_key_ids")
		}

		tamperedTP := proto.Clone(resp).(*KeysResponse)
		tamperedTP.TrustedThirdPartyKeys[0].Purpose = "auditor_verdict"
		if err := VerifyKeysResponseV2(tamperedTP, trusted, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject tampered trusted_third_party_keys")
		}
	})

	t.Run("P-256 signing, low-S enforcement, and high-S malleability rejection", func(t *testing.T) {
		p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate p256: %v", err)
		}
		_, _, p256Compressed, err := ComputeHardwareKeyHashFromPublicKey(&p256Priv.PublicKey)
		if err != nil {
			t.Fatalf("compress p256: %v", err)
		}
		p256ID, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 2, 1)
		if err != nil {
			t.Fatalf("encode p256 id: %v", err)
		}
		resp := &KeysResponse{
			QuorumEpoch: 2,
			RootKeys: []*RootKeyEntry{{
				RootKeyId: p256ID,
				Algorithm: HWKeyAlgSecp256r1,
				PublicKey: p256Compressed,
			}},
		}
		if err := SignKeysResponseV2(resp, p256ID, p256Priv, now); err != nil {
			t.Fatalf("SignKeysResponseV2(P-256): %v", err)
		}
		trustedP256 := map[uint32]crypto.PublicKey{p256ID: &p256Priv.PublicKey}
		if err := VerifyKeysResponseV2(resp, trustedP256, now); err != nil {
			t.Fatalf("VerifyKeysResponseV2(P-256): %v", err)
		}
		// High-S malleable signature MUST be rejected.
		malleated := proto.Clone(resp).(*KeysResponse)
		malleated.ThresholdSignature = makeHighSP256Sig(t, resp.ThresholdSignature)
		if err := VerifyKeysResponseV2(malleated, trustedP256, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject high-S malleable secp256r1 signature")
		}
	})

	t.Run("RSA keys, invalid windows, duplicates, bad epoch, and typed-nil/short signers fail closed", func(t *testing.T) {
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate rsa: %v", err)
		}
		rsaSPKI, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
		if err != nil {
			t.Fatalf("marshal rsa: %v", err)
		}

		// RSA in root_keys rejected.
		rsaResp := makeSignedV2()
		rsaResp.RootKeys[0].Algorithm = HWKeyAlgRSA
		rsaResp.RootKeys[0].PublicKey = rsaSPKI
		if err := SignKeysResponseV2(rsaResp, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject RSA signing key in root_keys")
		}

		// Empty root_keys rejected.
		emptyRoot := makeSignedV2()
		emptyRoot.RootKeys = nil
		if err := SignKeysResponseV2(emptyRoot, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject empty root_keys")
		}

		// QuorumEpoch > 0xFFFF rejected.
		badEpoch := makeSignedV2()
		badEpoch.QuorumEpoch = 0x10000
		if err := SignKeysResponseV2(badEpoch, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject quorum_epoch > 0xFFFF")
		}

		// Mismatched DomainAttestation.QuorumEpoch rejected.
		mismatchDA := makeSignedV2()
		mismatchDA.DomainAttestation = &MultiDomainAttestationProof{QuorumEpoch: 99}
		if err := SignKeysResponseV2(mismatchDA, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject mismatched domain_attestation.quorum_epoch")
		}

		// Inverted validity window rejected.
		invWin := makeSignedV2()
		invWin.RootKeys[0].NotBeforeTime = timestamppb.New(now.Add(2 * time.Hour))
		invWin.RootKeys[0].ExpireTime = timestamppb.New(now.Add(time.Hour))
		if err := SignKeysResponseV2(invWin, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject inverted root_key validity window")
		}

		// Duplicate root_key_id rejected.
		dupRoot := makeSignedV2()
		dupRoot.RootKeys = append(dupRoot.RootKeys, proto.Clone(dupRoot.RootKeys[0]).(*RootKeyEntry))
		if err := SignKeysResponseV2(dupRoot, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject duplicate root_key_id")
		}

		// Unsupported third-party purpose rejected.
		badPurpose := makeSignedV2()
		badPurpose.TrustedThirdPartyKeys[0].Purpose = "evil_purpose"
		if err := SignKeysResponseV2(badPurpose, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject unknown third-party key purpose")
		}

		// Invalid MaxTokenTtl <= 0 rejected.
		badTTL := &IntermediateIssuerCert{
			KeyId:      tier1ID,
			Algorithm:  HWKeyAlgEd25519,
			PublicKey:  tier1Pub,
			ExpireTime: timestamppb.New(now.Add(time.Hour)),
			Scope:      &IssuerScopeConstraints{MaxTokenTtl: durationpb.New(0)},
		}
		if err := SignIntermediateIssuerCert(badTTL, tier0ID, tier0Priv); err == nil {
			t.Fatal("SignIntermediateIssuerCert MUST reject non-positive max_token_ttl")
		}

		// Typed-nil and malformed signers return errors without panicking.
		var nilECDSA *ecdsa.PrivateKey
		var nilEdPtr *ed25519.PrivateKey
		shortEd := ed25519.PrivateKey([]byte{1, 2, 3})
		corruptEd := slices.Clone(tier0Priv)
		corruptEd[ed25519.SeedSize] ^= 0xFF
		for _, badSigner := range []crypto.Signer{nil, nilECDSA, nilEdPtr, shortEd, corruptEd} {
			r := makeSignedV2()
			if err := SignKeysResponseV2(r, tier0ID, badSigner, now); err == nil {
				t.Fatalf("SignKeysResponseV2 accepted invalid signer %T", badSigner)
			}
		}

		// *ed25519.PrivateKey pointer succeeds.
		privPtr := tier0Priv
		ptrResp := makeSignedV2()
		if err := SignKeysResponseV2(ptrResp, tier0ID, &privPtr, now); err != nil {
			t.Fatalf("SignKeysResponseV2(*ed25519.PrivateKey): %v", err)
		}

		// SignKeysResponseBoth is atomic: leaves resp unchanged if v2 fails.
		atomicResp := &KeysResponse{
			PublicKeys: [][]byte{tier0Pub},
			// Empty RootKeys causes v2 to fail.
		}
		if err := SignKeysResponseBoth(atomicResp, []ed25519.PrivateKey{tier0Priv}, tier0ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseBoth expected error on empty root_keys")
		}
		if atomicResp.SignTime != nil || len(atomicResp.Signatures) != 0 || len(atomicResp.ThresholdSignature) != 0 {
			t.Fatal("SignKeysResponseBoth mutated response despite returning an error")
		}
	})

	t.Run("legacy VerifyKeysResponse rejects small-order key even if trusted key verifies", func(t *testing.T) {
		// Identity point on Ed25519 (small order).
		smallOrder := make([]byte, ed25519.PublicKeySize)
		smallOrder[0] = 1
		resp := &KeysResponse{
			PublicKeys: [][]byte{tier0Pub, smallOrder},
			SignTime:   timestamppb.New(now),
		}
		payload, err := KeysResponsePayload(resp)
		if err != nil {
			t.Fatalf("KeysResponsePayload: %v", err)
		}
		resp.Signatures = [][]byte{ed25519.Sign(tier0Priv, payload), make([]byte, ed25519.SignatureSize)}
		if _, err := VerifyKeysResponse(resp, []ed25519.PublicKey{tier0Pub}, now); err == nil {
			t.Fatal("VerifyKeysResponse MUST reject small-order Ed25519 key in PublicKeys")
		}
		// SignKeysResponse also rejects short private key without panicking.
		if err := SignKeysResponse(&KeysResponse{PublicKeys: [][]byte{tier0Pub}}, []ed25519.PrivateKey{ed25519.PrivateKey{1, 2, 3}}, now); err == nil {
			t.Fatal("SignKeysResponse MUST reject short ed25519.PrivateKey")
		}
	})

	t.Run("Tier-1 key ID cannot sign KeysResponseV2 and stale response fails", func(t *testing.T) {
		resp := makeSignedV2()
		if err := SignKeysResponseV2(resp, tier1ID, tier0Priv, now); err == nil {
			t.Fatal("SignKeysResponseV2 MUST reject non-Tier-0 signingKeyID")
		}
		if err := VerifyKeysResponseV2(resp, trusted, now.Add(KeysResponseFreshness+time.Minute)); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject stale sign_time")
		}
		if err := VerifyKeysResponseV2(resp, map[uint32]crypto.PublicKey{tier0ID: attackerPub}, now); err == nil {
			t.Fatal("VerifyKeysResponseV2 MUST reject untrusted key")
		}
	})
}

func TestRevocationsResponseSigningAndVerification(t *testing.T) {
	cpPub, cpPriv := genKey(t)
	otherPub, _ := genKey(t)
	tier0ID, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 3, 1)
	if err != nil {
		t.Fatalf("encode tier0 id: %v", err)
	}
	tier1ID, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 3, 7)
	if err != nil {
		t.Fatalf("encode tier1 id: %v", err)
	}
	now := time.Now().UTC()
	hwDigest := sha256.Sum256([]byte("hw-key-1"))
	subjDigest := sha256.Sum256([]byte("https://idp.example\x00alice"))
	headHash := sha256.Sum256([]byte("head-99"))

	t.Run("legacy mode (signing_key_id=0) round-trip, slice immutability, and tamper rejection", func(t *testing.T) {
		callerRevIDs := []string{"bbbb", "aaaa"}
		callerBanned := []string{"peer-z", "peer-a"}
		resp := &RevocationsResponse{
			RevocationIds: callerRevIDs,
			BannedPeerIds: callerBanned,
			RevokedHwKeyHashes: [][]byte{
				hwDigest[:],
			},
			RevokedSubjectDigests: [][]byte{
				subjDigest[:],
			},
			RevokedIntermediateKeyIds: []uint32{tier1ID},
			DowngradedPeerTiers: []*PeerTierDowngrade{
				{PeerId: "peer-b", DowngradedHwTier: HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY},
				{PeerId: "peer-a", DowngradedHwTier: HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST},
			},
			RevocationHeadHash: headHash[:],
		}
		if err := SignRevocationsResponse(resp, 0, cpPriv, now); err != nil {
			t.Fatalf("SignRevocationsResponse: %v", err)
		}
		// Must NOT mutate caller's original slice backing arrays.
		if callerRevIDs[0] != "bbbb" || callerBanned[0] != "peer-z" {
			t.Fatalf("SignRevocationsResponse mutated caller slice in place: rev=%v banned=%v", callerRevIDs, callerBanned)
		}
		// Must canonicalize order deterministically on resp.
		if resp.DowngradedPeerTiers[0].PeerId != "peer-a" || resp.BannedPeerIds[0] != "peer-a" {
			t.Fatalf("expected deterministic sorting, got peers=%v downgrades=%v", resp.BannedPeerIds, resp.DowngradedPeerTiers)
		}
		if err := VerifyRevocationsResponse(resp, []ed25519.PublicKey{cpPub}, nil, now); err != nil {
			t.Fatalf("VerifyRevocationsResponse: %v", err)
		}

		// Tampering any field must fail verification.
		tampered := proto.Clone(resp).(*RevocationsResponse)
		tampered.BannedPeerIds = nil
		if err := VerifyRevocationsResponse(tampered, []ed25519.PublicKey{cpPub}, nil, now); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject stripped banned_peer_ids")
		}

		// Stale replay must fail verification.
		if err := VerifyRevocationsResponse(resp, []ed25519.PublicKey{cpPub}, nil, now.Add(KeysResponseFreshness+time.Second)); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject stale sign_time")
		}

		// Wrong key must fail verification.
		if err := VerifyRevocationsResponse(resp, []ed25519.PublicKey{otherPub}, nil, now); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject untrusted key")
		}
	})

	t.Run("P-256 Tier-0 signing and high-S malleability rejection", func(t *testing.T) {
		p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate p256: %v", err)
		}
		resp := &RevocationsResponse{
			QuorumEpoch:       3,
			RevocationHeadSeq: 12,
			BannedPeerIds:     []string{"peer-1"},
		}
		if err := SignRevocationsResponse(resp, tier0ID, p256Priv, now); err != nil {
			t.Fatalf("SignRevocationsResponse(P-256): %v", err)
		}
		trusted := map[uint32]crypto.PublicKey{tier0ID: &p256Priv.PublicKey}
		if err := VerifyRevocationsResponse(resp, nil, trusted, now); err != nil {
			t.Fatalf("VerifyRevocationsResponse(P-256): %v", err)
		}
		malleated := proto.Clone(resp).(*RevocationsResponse)
		malleated.Signature = makeHighSP256Sig(t, resp.Signature)
		if err := VerifyRevocationsResponse(malleated, nil, trusted, now); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject high-S malleable secp256r1 signature")
		}
	})

	t.Run("Tier-0 mode, unsorted/duplicate/malformed rejections, and atomic failure", func(t *testing.T) {
		resp := &RevocationsResponse{
			QuorumEpoch:       3,
			RevocationHeadSeq: 99,
			BannedPeerIds:     []string{"peer-1"},
		}
		if err := SignRevocationsResponse(resp, tier0ID, cpPriv, now); err != nil {
			t.Fatalf("SignRevocationsResponse(Tier-0): %v", err)
		}
		trustedTier0 := map[uint32]crypto.PublicKey{tier0ID: cpPub}
		if err := VerifyRevocationsResponse(resp, nil, trustedTier0, now); err != nil {
			t.Fatalf("VerifyRevocationsResponse(Tier-0): %v", err)
		}
		// Unsorted manually signed response rejected by VerifyRevocationsResponse.
		unsorted := &RevocationsResponse{
			BannedPeerIds: []string{"peer-z", "peer-a"},
			SignTime:      timestamppb.New(now),
		}
		unsortedPayload, err := RevocationsResponsePayload(unsorted)
		if err != nil {
			t.Fatalf("RevocationsResponsePayload: %v", err)
		}
		unsorted.Signature = ed25519.Sign(cpPriv, unsortedPayload)
		if err := VerifyRevocationsResponse(unsorted, []ed25519.PublicKey{cpPub}, nil, now); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject non-canonical unsorted banned_peer_ids")
		}
		// Non-32-byte revocation_head_hash rejected.
		badHead := &RevocationsResponse{RevocationHeadHash: []byte{1, 2, 3}}
		if err := SignRevocationsResponse(badHead, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject non-32-byte revocation_head_hash")
		}
		// Duplicate or empty banned_peer_ids rejected.
		dupBanned := &RevocationsResponse{BannedPeerIds: []string{"peer-1", "peer-1"}}
		if err := SignRevocationsResponse(dupBanned, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject duplicate banned_peer_ids")
		}
		paddedBanned := &RevocationsResponse{BannedPeerIds: []string{" peer-1 "}}
		if err := SignRevocationsResponse(paddedBanned, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject padded banned_peer_ids")
		}
		// Failed signing does NOT mutate resp.
		var nilECDSA *ecdsa.PrivateKey
		atomicRev := &RevocationsResponse{BannedPeerIds: []string{"z", "a"}}
		if err := SignRevocationsResponse(atomicRev, 0, nilECDSA, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST fail with typed-nil signer")
		}
		if atomicRev.SignTime != nil || len(atomicRev.Signature) != 0 || atomicRev.BannedPeerIds[0] != "z" {
			t.Fatal("SignRevocationsResponse mutated resp on signing failure")
		}
		// Non-Tier-0 signing_key_id rejected.
		if err := SignRevocationsResponse(resp, tier1ID, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject Tier-1 signing_key_id")
		}
		// UNSPECIFIED downgrade tier rejected.
		badDowngrade := &RevocationsResponse{
			DowngradedPeerTiers: []*PeerTierDowngrade{{PeerId: "p1", DowngradedHwTier: HardwareTier_HARDWARE_TIER_UNSPECIFIED}},
		}
		if err := SignRevocationsResponse(badDowngrade, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject HARDWARE_TIER_UNSPECIFIED downgrade")
		}
		// Duplicate peer downgrade rejected.
		dupDowngrade := &RevocationsResponse{
			DowngradedPeerTiers: []*PeerTierDowngrade{
				{PeerId: "p1", DowngradedHwTier: HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST},
				{PeerId: "p1", DowngradedHwTier: HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY},
			},
		}
		if err := SignRevocationsResponse(dupDowngrade, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject duplicate peer_id in downgraded_peer_tiers")
		}
		// Short digest rejected.
		badDigest := &RevocationsResponse{RevokedHwKeyHashes: [][]byte{{1, 2, 3}}}
		if err := SignRevocationsResponse(badDigest, 0, cpPriv, now); err == nil {
			t.Fatal("SignRevocationsResponse MUST reject non-32-byte hw_key_hash")
		}
		// Unsigned response rejected.
		unsigned := &RevocationsResponse{SignTime: timestamppb.New(now)}
		if err := VerifyRevocationsResponse(unsigned, []ed25519.PublicKey{cpPub}, nil, now); err == nil {
			t.Fatal("VerifyRevocationsResponse MUST reject unsigned response")
		}
	})
}

func TestMeshEventSigningVerificationAndSubjectDigest(t *testing.T) {
	cpPub, cpPriv := genKey(t)
	_, attackerPriv := genKey(t)
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0ID, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 5, 1)
	if err != nil {
		t.Fatal(err)
	}
	tier1ID, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 5, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// SubjectRevocationDigest rejects empty or NUL-containing inputs.
	if _, err := SubjectRevocationDigest("", "alice"); err == nil {
		t.Fatal("expected error for empty issuer")
	}
	if _, err := SubjectRevocationDigest("https://idp.example", ""); err == nil {
		t.Fatal("expected error for empty subject")
	}
	if _, err := SubjectRevocationDigest("https://idp\x00.example", "alice"); err == nil {
		t.Fatal("expected error for NUL in issuer")
	}
	if _, err := SubjectRevocationDigest("https://idp.example", "al\x00ice"); err == nil {
		t.Fatal("expected error for NUL in subject")
	}
	aliceDigest, err := SubjectRevocationDigest("https://idp.example", "alice")
	if err != nil {
		t.Fatal(err)
	}

	// Tier-0 P-256 event signing, low-S enforcement, transparency receipt exclusion, and hash determinism.
	ev := &MeshEvent{
		Type:                 MeshEvent_SUBJECT_REVOKED,
		QuorumEpoch:          5,
		SeqNo:                42,
		RevocationDigest:     aliceDigest[:],
		RevocationExpireTime: timestamppb.New(now.Add(time.Hour)),
	}
	if err := SignMeshEvent(ev, tier0ID, p256Priv, now); err != nil {
		t.Fatalf("SignMeshEvent(P-256): %v", err)
	}
	h1, err := MeshEventHash(ev)
	if err != nil {
		t.Fatal(err)
	}
	ev.TransparencyReceipt = &TransparencyReceipt{LogId: "worm-1", TreeSize: 99}
	h2, err := MeshEventHash(ev)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("MeshEventHash must exclude post-sign transparency_receipt")
	}
	trustedTier0 := map[uint32]crypto.PublicKey{tier0ID: &p256Priv.PublicKey}
	if err := VerifyMeshEvent(ev, nil, trustedTier0, now, KeysResponseFreshness); err != nil {
		t.Fatalf("VerifyMeshEvent(P-256): %v", err)
	}
	// High-S malleable signature must be rejected.
	malleated := proto.Clone(ev).(*MeshEvent)
	malleated.Signature = makeHighSP256Sig(t, ev.Signature)
	if err := VerifyMeshEvent(malleated, nil, trustedTier0, now, KeysResponseFreshness); err == nil {
		t.Fatal("VerifyMeshEvent MUST reject high-S malleable secp256r1 signature")
	}
	// Oversized P-256 DER signature rejected early before ASN.1 unmarshal.
	oversized := proto.Clone(ev).(*MeshEvent)
	oversized.Signature = make([]byte, 1024)
	if err := VerifyMeshEvent(oversized, nil, trustedTier0, now, KeysResponseFreshness); err == nil {
		t.Fatal("VerifyMeshEvent MUST reject oversized secp256r1 signature")
	}

	// Stale valid event returns ErrStaleMeshEvent; stale forged event does NOT return ErrStaleMeshEvent.
	staleErr := VerifyMeshEvent(ev, nil, trustedTier0, now.Add(KeysResponseFreshness+time.Minute), KeysResponseFreshness)
	if staleErr == nil || !errors.Is(staleErr, ErrStaleMeshEvent) {
		t.Fatalf("stale valid event got %v, want ErrStaleMeshEvent", staleErr)
	}
	forgedStale := &MeshEvent{
		Type:             MeshEvent_SUBJECT_REVOKED,
		RevocationDigest: aliceDigest[:],
		EventTime:        timestamppb.New(now.Add(-2 * KeysResponseFreshness)),
	}
	if err := SignMeshEvent(forgedStale, 0, attackerPriv, now); err != nil {
		t.Fatal(err)
	}
	forgedErr := VerifyMeshEvent(forgedStale, []ed25519.PublicKey{cpPub}, nil, now, KeysResponseFreshness)
	if forgedErr == nil || errors.Is(forgedErr, ErrStaleMeshEvent) {
		t.Fatalf("stale forged event got %v, want non-stale signature error", forgedErr)
	}

	// Non-Tier-0 signing key and malformed event payloads rejected.
	if err := SignMeshEvent(ev, tier1ID, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject Tier-1 signing_key_id")
	}
	badDowngrade := &MeshEvent{Type: MeshEvent_HW_TIER_DOWNGRADED, PeerId: "peer-1", DowngradedHwTier: HardwareTier_HARDWARE_TIER_UNSPECIFIED}
	if err := SignMeshEvent(badDowngrade, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject UNSPECIFIED HW_TIER_DOWNGRADED")
	}
	badInter := &MeshEvent{Type: MeshEvent_INTERMEDIATE_REVOKED, RevokedIntermediateKeyId: tier0ID}
	if err := SignMeshEvent(badInter, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject Tier-0 ID in INTERMEDIATE_REVOKED")
	}
	badHW := &MeshEvent{Type: MeshEvent_HW_KEY_REVOKED, RevokedHwKeyHash: []byte{1, 2, 3}}
	if err := SignMeshEvent(badHW, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject short HW_KEY_REVOKED hash")
	}
	// QUARANTINE_COMMIT requires peer_id or 32-byte revoked_hw_key_hash, and rejects bad lengths/whitespace.
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_QUARANTINE_COMMIT}, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject empty QUARANTINE_COMMIT")
	}
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_QUARANTINE_COMMIT, PeerId: " padded "}, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject untrimmed QUARANTINE_COMMIT peer_id")
	}
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_QUARANTINE_COMMIT, PeerId: "peer-1", RevokedHwKeyHash: []byte{1, 2}}, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject short QUARANTINE_COMMIT revoked_hw_key_hash")
	}
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_QUARANTINE_COMMIT, PeerId: "peer-1"}, 0, cpPriv, now); err != nil {
		t.Fatalf("valid QUARANTINE_COMMIT failed: %v", err)
	}
	// unknown MeshEvent_Type must be rejected.
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_Type(999)}, 0, cpPriv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject unknown MeshEvent_Type")
	}
	// legacy signing_key_id == 0 must reject non-Ed25519 signers.
	if err := SignMeshEvent(&MeshEvent{Type: MeshEvent_BANNED, PeerId: "peer-1"}, 0, p256Priv, now); err == nil {
		t.Fatal("SignMeshEvent MUST reject P-256 signer when signing_key_id == 0")
	}
	// Unknown signing key returns ErrUnknownMeshEventKey sentinel.
	unknownKeyErr := VerifyMeshEvent(ev, nil, map[uint32]crypto.PublicKey{}, now, KeysResponseFreshness)
	if !errors.Is(unknownKeyErr, ErrUnknownMeshEventKey) {
		t.Fatalf("unknown Tier-0 signing key got %v, want ErrUnknownMeshEventKey", unknownKeyErr)
	}
	// Empty, truncated, or non-canonical legacy signatures MUST NOT return ErrUnknownMeshEventKey.
	for _, tc := range []struct {
		name string
		sig  []byte
	}{
		{"empty legacy sig", nil},
		{"short legacy sig", []byte{1, 2, 3}},
		{"small-order R legacy sig", make([]byte, ed25519.SignatureSize)},
	} {
		unsigned := &MeshEvent{
			Type:             MeshEvent_SUBJECT_REVOKED,
			RevocationDigest: aliceDigest[:],
			EventTime:        timestamppb.New(now),
			Signature:        tc.sig,
		}
		err := VerifyMeshEvent(unsigned, []ed25519.PublicKey{cpPub}, nil, now, KeysResponseFreshness)
		if err == nil || errors.Is(err, ErrUnknownMeshEventKey) {
			t.Fatalf("%s: got %v, want non-ErrUnknownMeshEventKey structural signature error", tc.name, err)
		}
	}
	unsignedTier0 := proto.Clone(ev).(*MeshEvent)
	unsignedTier0.Signature = nil
	if err := VerifyMeshEvent(unsignedTier0, nil, map[uint32]crypto.PublicKey{}, now, KeysResponseFreshness); err == nil || errors.Is(err, ErrUnknownMeshEventKey) {
		t.Fatalf("unsigned Tier-0 event got %v, want hard empty-signature error", err)
	}
}

func TestPolicyConfigDigestCoversGatewayPolicy(t *testing.T) {
	rules := []string{`allow if role("mesh:role:node")`}
	dNil, err := PolicyConfigDigest(rules, nil)
	if err != nil {
		t.Fatalf("PolicyConfigDigest(nil): %v", err)
	}
	dLocked, err := PolicyConfigDigest(rules, &GatewayPolicy{LockedMode: GatewayMode_GATEWAY_MODE_MESH})
	if err != nil {
		t.Fatalf("PolicyConfigDigest(mesh): %v", err)
	}
	dUnlocked, err := PolicyConfigDigest(rules, &GatewayPolicy{LockedMode: GatewayMode_GATEWAY_MODE_BOTH})
	if err != nil {
		t.Fatalf("PolicyConfigDigest(both): %v", err)
	}
	if dNil == dLocked || dLocked == dUnlocked {
		t.Fatal("PolicyConfigDigest must distinguish GatewayPolicy changes")
	}
}

func TestTier0PinnedRejectsLegacyKeyIDZero(t *testing.T) {
	legacyPub, legacyPriv := genKey(t)
	tier0Pub, _ := genKey(t)
	tier0ID, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	trustedLegacy := []ed25519.PublicKey{legacyPub}
	trustedTier0 := map[uint32]crypto.PublicKey{tier0ID: tier0Pub}

	t.Run("policy_response", func(t *testing.T) {
		resp := &PolicyConfigGetResponse{DatalogRules: []string{`allow if role("mesh:role:node")`}}
		if err := SignPolicyResponse(resp, 1, 0, legacyPriv, now); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPolicyResponse(resp, trustedLegacy, nil, now); err != nil {
			t.Fatalf("legacy-only verify failed: %v", err)
		}
		if err := VerifyPolicyResponse(resp, trustedLegacy, trustedTier0, now); err == nil {
			t.Fatal("VerifyPolicyResponse accepted signing_key_id==0 while Tier-0 keys are pinned")
		}
	})

	t.Run("revocations_response", func(t *testing.T) {
		resp := &RevocationsResponse{QuorumEpoch: 1}
		if err := SignRevocationsResponse(resp, 0, legacyPriv, now); err != nil {
			t.Fatal(err)
		}
		if err := VerifyRevocationsResponse(resp, trustedLegacy, nil, now); err != nil {
			t.Fatalf("legacy-only verify failed: %v", err)
		}
		if err := VerifyRevocationsResponse(resp, trustedLegacy, trustedTier0, now); err == nil {
			t.Fatal("VerifyRevocationsResponse accepted signing_key_id==0 while Tier-0 keys are pinned")
		}
	})

	t.Run("control_plane_info", func(t *testing.T) {
		resp := &ControlPlaneInfoResponse{QuorumEpoch: 1}
		if err := SignControlPlaneInfo(resp, 0, legacyPriv, now); err != nil {
			t.Fatal(err)
		}
		if err := VerifyControlPlaneInfo(resp, trustedLegacy, nil, now); err != nil {
			t.Fatalf("legacy-only verify failed: %v", err)
		}
		if err := VerifyControlPlaneInfo(resp, trustedLegacy, trustedTier0, now); err == nil {
			t.Fatal("VerifyControlPlaneInfo accepted signing_key_id==0 while Tier-0 keys are pinned")
		}
	})

	t.Run("mesh_event", func(t *testing.T) {
		ev := &MeshEvent{Type: MeshEvent_POLICY_UPDATE}
		if err := SignMeshEvent(ev, 0, legacyPriv, now); err != nil {
			t.Fatal(err)
		}
		if err := VerifyMeshEvent(ev, trustedLegacy, nil, now, KeysResponseFreshness); err != nil {
			t.Fatalf("legacy-only verify failed: %v", err)
		}
		err := VerifyMeshEvent(ev, trustedLegacy, trustedTier0, now, KeysResponseFreshness)
		if err == nil || errors.Is(err, ErrUnknownMeshEventKey) {
			t.Fatalf("VerifyMeshEvent(kid=0, tier0 pinned) = %v, want hard downgrade rejection", err)
		}
	})
}
