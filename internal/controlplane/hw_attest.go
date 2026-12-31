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

package controlplane

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
)

// HardwareAttestationConfig holds the trust roots for verifying cryptographic
// HardwareEvidence presented at enrollment, refresh, and /token/exchange.
// Any evidence type whose trust roots are nil fails closed.
type HardwareAttestationConfig struct {
	TrustedFIDO2Roots    *x509.CertPool
	TrustedPIVRoots      *x509.CertPool
	TrustedMobileRoots   *x509.CertPool
	TrustedTPMRoots      *x509.CertPool
	TrustedSEVSNPRoots   *x509.CertPool
	TrustedTDXRoots      *x509.CertPool
	TrustedNitroRoots    *x509.CertPool
	TrustedOpenDICERoots *x509.CertPool

	// Optional WebAuthn Relying Party ID and Origin pinning for FIDO2 evidence.
	ExpectedFIDO2RPID   string
	ExpectedFIDO2Origin string

	// Optional operator allowlists of 32-byte measured tuple digests authorized
	// for hardware-tier promotion:
	//   - TrustedTPM2MeasuredTuples: TPM2MeasuredTupleDigest(selectedPCRs, pcrDigest)
	//     digests permitted to promote TPM 2.0 hosts from TIER_3_HW_ROOTED_HOST
	//     to TIER_2_SINGLE_ENCLAVE.
	//   - TrustedSEVSNPSplitEnclaveTuples: SEVSNPMeasuredTupleDigest(MEASUREMENT)
	//     digests permitted to promote VMPL 0 SEV-SNP guests from
	//     TIER_2_SINGLE_ENCLAVE to TIER_1_SPLIT_ENCLAVE.
	TrustedTPM2MeasuredTuples       [][]byte
	TrustedSEVSNPSplitEnclaveTuples [][]byte

	// CustomVerifier optionally overrides default verification for specialized
	// silicon verification services while preserving fail-closed semantics.
	CustomVerifier func(ctx context.Context, ev *api.HardwareEvidence, expectedNonce []byte, now time.Time) (*identity.HardwarePosture, error)
}

func digestInAllowlist(allowlist [][]byte, digest []byte) bool {
	if len(digest) != sha256.Size {
		return false
	}
	for _, want := range allowlist {
		if len(want) == sha256.Size && subtle.ConstantTimeCompare(want, digest) == 1 {
			return true
		}
	}
	return false
}

// HardwareBindingNonce derives the canonical 32-byte hardware attestation
// binding nonce from an endpoint's signed peer challenge payload so hardware
// quotes cannot be replayed across peers or sessions.
func HardwareBindingNonce(challengePayload []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:hw-bind:v1:"))
	h.Write(challengePayload)
	return h.Sum(nil)
}

// HardwareBindingNonceActor derives a domain-separated 32-byte binding nonce
// for ActorHardwareEvidence on /token/exchange so actor quotes cannot be
// reflected as subject quotes.
func HardwareBindingNonceActor(challengePayload []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:hw-bind-actor:v1:"))
	h.Write(challengePayload)
	return h.Sum(nil)
}

// HardwareBindingNonceSubject derives a domain-separated 32-byte binding nonce
// for SubjectHardwareEvidence on /token/exchange committing to BOTH the
// endpoint challenge and the subject token digest (SHA-256 of SubjectToken).
func HardwareBindingNonceSubject(challengePayload, subjectTokenDigest []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:hw-bind-subject:v1:"))
	h.Write(challengePayload)
	h.Write([]byte{0x00})
	h.Write(subjectTokenDigest)
	return h.Sum(nil)
}

// SoftwareOnlyPosture returns the fail-closed Tier-4 posture assigned when no
// cryptographic HardwareEvidence is presented.
func SoftwareOnlyPosture(attestedAt time.Time) *identity.HardwarePosture {
	if attestedAt.IsZero() {
		attestedAt = time.Now().UTC()
	}
	return &identity.HardwarePosture{
		Tier:       api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
		AttestedAt: attestedAt.UTC(),
	}
}

// PostureFromEnrolledNode reconstructs a verified HardwarePosture from a
// persisted storage.EnrolledNode, applying any monotonic AuditorTierFloor.
func PostureFromEnrolledNode(node *storage.EnrolledNode) *identity.HardwarePosture {
	if node == nil {
		return SoftwareOnlyPosture(time.Now().UTC())
	}
	tier := node.HWTier
	if tier == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		tier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
	}
	if node.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED &&
		api.HardwareTierRank(node.AuditorTierFloor) > api.HardwareTierRank(tier) {
		tier = node.AuditorTierFloor
	}
	attestedAt := node.HWAttestedAt
	if attestedAt.IsZero() {
		attestedAt = node.EnrolledAt
	}
	if attestedAt.IsZero() {
		attestedAt = time.Now().UTC()
	}
	return &identity.HardwarePosture{
		Tier:        tier,
		Family:      node.HWFamily,
		CapMask:     node.HWCapMask,
		HWKeyHash:   slices.Clone(node.HWKeyHash),
		TupleDigest: slices.Clone(node.TupleDigest),
		AttestedAt:  attestedAt.UTC(),
	}
}

// PostureFromEnrollmentRequest reconstructs a verified HardwarePosture from a
// persisted storage.EnrollmentRequest for manual bootstrap approval.
func PostureFromEnrollmentRequest(req *storage.EnrollmentRequest) *identity.HardwarePosture {
	if req == nil {
		return SoftwareOnlyPosture(time.Now().UTC())
	}
	tier := req.HWTier
	if tier == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		tier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
	}
	attestedAt := req.HWAttestedAt
	if attestedAt.IsZero() {
		attestedAt = req.CreatedAt
	}
	if attestedAt.IsZero() {
		attestedAt = time.Now().UTC()
	}
	return &identity.HardwarePosture{
		Tier:        tier,
		Family:      req.HWFamily,
		CapMask:     req.HWCapMask,
		HWKeyHash:   slices.Clone(req.HWKeyHash),
		TupleDigest: slices.Clone(req.TupleDigest),
		AttestedAt:  attestedAt.UTC(),
	}
}

// fido2AttestationASN1 is the deterministic DER attestation container carrying
// the WebAuthn authenticatorData, factory batch X.509 certificate chain, and
// attestation signature.
type fido2AttestationASN1 struct {
	AuthData  []byte
	CertChain [][]byte
	Sig       []byte
}

// fido2ClientData is the WebAuthn clientDataJSON subset verified on enrollment.
type fido2ClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin,omitempty"`
}

const (
	fido2FlagUP byte = 1 << 0
	fido2FlagUV byte = 1 << 2
	fido2FlagAT byte = 1 << 6

	// AMD SEV-SNP ABI Specification (ATTESTATION_REPORT, Table 21 & Table 23):
	//   0x00..0x03: VERSION (uint32, >= 2)
	//   0x08..0x0F: POLICY (uint64, bit 18 = MIGRATE_MA, bit 19 = DEBUG)
	//   0x30..0x33: VMPL (uint32, 0..3)
	//   0x34..0x37: SIGNATURE_ALGO (uint32, 1 = ECDSA P-384 with SHA-384)
	//   0x50..0x8F: REPORT_DATA (64 bytes)
	//   0x90..0xBF: MEASUREMENT (48 bytes SHA-384 launch digest)
	//   0x2A0..0x49F: SIGNATURE (512 bytes: R[72 LE] || S[72 LE] || reserved[368])
	sevSNPVersionOffset      = 0x00
	sevSNPPolicyOffset       = 0x08
	sevSNPVMPLOffset         = 0x30
	sevSNPSigAlgoOffset      = 0x34
	sevSNPReportDataStart    = 0x50
	sevSNPReportDataEnd      = 0x90
	sevSNPMeasurementStart   = 0x90
	sevSNPMeasurementEnd     = 0xC0
	sevSNPMeasurementLen     = 48
	sevSNPReportBodyLen      = 0x2A0 // 672 bytes signed body
	sevSNPRawSigLen          = 0x200 // 512 bytes ABI signature struct
	sevSNPSigAlgoECDSAP384   = uint32(1)
	sevSNPPolicyMigrateMABit = uint64(1) << 18
	sevSNPPolicyDebugBit     = uint64(1) << 19

	// Intel TDX 1.0/1.5 TD Report Body signed offsets (584 bytes = 0x248):
	//   0x00..0x0F: TEE_TCB_SVN (16B)
	//   0x10..0x3F: MR_SEAM (48B)
	//   0x40..0x6F: MR_SIGNER_SEAM (48B)
	//   0x70..0x77: SEAM_ATTRIBUTES (uint64, MUST be 0 in production TDX modules)
	//   0x78..0x7F: TD_ATTRIBUTES (uint64, bit 0 = DEBUG)
	//   0x88..0xB7: MRTD (48B SHA-384 initial TD launch measurement)
	//   0x148..0x207: RTMR[0..3] (4 * 48B runtime measurement registers)
	//   0x208..0x247: REPORT_DATA (64B)
	tdxSeamAttributesOffset = 0x70
	tdxAttributesOffset     = 0x78
	tdxMRTDStart            = 0x88
	tdxMRTDEnd              = 0xB8
	tdxMRTDLen              = 48
	tdxRTMRStart            = 0x148
	tdxRTMREnd              = 0x208
	tdxRTMRLen              = 4 * 48
	tdxReportDataStart      = 0x208
	tdxReportDataEnd        = 0x248
	tdxReportBodyMinLen     = 0x248
	tdxAttributesDebug      = uint64(1) << 0

	// TPM 2.0 TPMS_ATTEST magic, attest types, algorithms, and key attributes (TCG TPM 2.0 Part 2).
	tpm2GeneratedMagic                uint32 = 0xff544347
	tpm2STAttestCertify               uint16 = 0x8017
	tpm2STAttestQuote                 uint16 = 0x8018
	tpm2AlgRSA                        uint16 = 0x0001
	tpm2AlgAES                        uint16 = 0x0006
	tpm2AlgSHA256                     uint16 = 0x000b
	tpm2AlgNull                       uint16 = 0x0010
	tpm2AlgRSASSA                     uint16 = 0x0014
	tpm2AlgRSAPSS                     uint16 = 0x0016
	tpm2AlgECDSA                      uint16 = 0x0018
	tpm2AlgKDF1SP80056A               uint16 = 0x0020
	tpm2AlgKDF2                       uint16 = 0x0021
	tpm2AlgKDF1SP800108               uint16 = 0x0022
	tpm2AlgECC                        uint16 = 0x0023
	tpm2ECCCurveNISTP256              uint16 = 0x0003
	tpm2ECCCurveNISTP384              uint16 = 0x0004
	tpm2ECCCurveNISTP521              uint16 = 0x0005
	tpm2ObjectAttrFixedTPM            uint32 = 1 << 1
	tpm2ObjectAttrFixedParent         uint32 = 1 << 4
	tpm2ObjectAttrSensitiveDataOrigin uint32 = 1 << 5
	tpm2RequiredNonExportableAttrs           = tpm2ObjectAttrFixedTPM | tpm2ObjectAttrFixedParent | tpm2ObjectAttrSensitiveDataOrigin
)

// SEVSNPMeasuredTupleDigest derives the canonical 32-byte execution tuple
// digest directly from the PSP-measured 48-byte SEV-SNP launch MEASUREMENT.
func SEVSNPMeasuredTupleDigest(measurement48 []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:sev-snp-measurement:v1\x00"))
	h.Write(measurement48)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// TDXMeasuredTupleDigest derives the canonical 32-byte execution tuple digest
// directly from the TDX-measured 48-byte MRTD and 192-byte RTMR[0..3].
func TDXMeasuredTupleDigest(mrtd48, rtmrs192 []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:tdx-measurement:v1\x00"))
	h.Write(mrtd48)
	h.Write(rtmrs192)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// TPMKeyCertifyPoPPayload returns the domain-separated payload signed by a
// TPM-certified hardware key to prove possession during enrollment.
func TPMKeyCertifyPoPPayload(bindingNonce, hwKeyHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:tpm2-key-pop:v1:"))
	h.Write(bindingNonce)
	h.Write(hwKeyHash)
	return h.Sum(nil)
}

// TPM2CertifyExtraData returns the 32-byte qualifyingData digest bound into
// TPM2_Certify TPMS_ATTEST.extraData so key certification cannot be replayed
// across enrollment challenges or hardware keys.
func TPM2CertifyExtraData(bindingNonce, hwKeyHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:tpm2-certify:v1:"))
	h.Write(bindingNonce)
	h.Write(hwKeyHash)
	return h.Sum(nil)
}

type tpm2PCREntryASN1 struct {
	Index  int
	Digest []byte
}

type tpm2KeyCertifyASN1 struct {
	CertifyAttest []byte
	CertifySig    []byte
	KeyPoPSig     []byte
	PublicArea    []byte
}

// ExecTupleReportData computes the 64-byte SEV-SNP / TDX REPORT_DATA digest
// binding the attestation quote to bindingNonce, tupleDigest, and hwKeyHash.
func ExecTupleReportData(bindingNonce, tupleDigest, hwKeyHash []byte) [sha512.Size]byte {
	h := sha512.New()
	h.Write([]byte("agentmesh:exec-tuple:v1:"))
	h.Write(bindingNonce)
	h.Write([]byte{0x00})
	h.Write(tupleDigest)
	h.Write([]byte{0x00})
	h.Write(hwKeyHash)
	var out [sha512.Size]byte
	h.Sum(out[:0])
	return out
}

// PIVPopPayload returns the domain-separated payload signed by a PIV key.
func PIVPopPayload(bindingNonce, hwKeyHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:piv-pop:v1:"))
	h.Write(bindingNonce)
	h.Write(hwKeyHash)
	return h.Sum(nil)
}

// MobilePopPayload returns the domain-separated payload signed by an Apple SE
// or Android StrongBox key.
func MobilePopPayload(platform string, bindingNonce, hwKeyHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:mobile-pop:v1:"))
	h.Write([]byte(platform))
	h.Write([]byte{':'})
	h.Write(bindingNonce)
	h.Write(hwKeyHash)
	return h.Sum(nil)
}

// TPMQuoteBindingDigest computes the domain-separated TPM2 quote binding digest.
func TPMQuoteBindingDigest(bindingNonce, hwKeyHash, tupleDigest []byte) []byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:tpm2-quote:v1:"))
	h.Write(bindingNonce)
	h.Write(hwKeyHash)
	h.Write(tupleDigest)
	return h.Sum(nil)
}

// VerifyHardwareEvidence cryptographically verifies HardwareEvidence against
// configured trust roots and expectedNonce. A nil evidence fails closed to
// HARDWARE_TIER_4_SOFTWARE_ONLY; any non-nil invalid or unrooted evidence
// returns an error (never silently downgrading spoofed hardware claims).
func (s *Server) VerifyHardwareEvidence(ctx context.Context, ev *api.HardwareEvidence, expectedNonce []byte, now time.Time) (*identity.HardwarePosture, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ev == nil {
		return SoftwareOnlyPosture(now), nil
	}
	cfg := s.config.HardwareAttestation
	if cfg.CustomVerifier != nil {
		return cfg.CustomVerifier(ctx, ev, expectedNonce, now)
	}
	return VerifyHardwareEvidenceWithConfig(cfg, ev, expectedNonce, now)
}

// VerifyHardwareEvidenceWithConfig verifies ev strictly against cfg's trust roots.
func VerifyHardwareEvidenceWithConfig(cfg HardwareAttestationConfig, ev *api.HardwareEvidence, expectedNonce []byte, now time.Time) (*identity.HardwarePosture, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ev == nil {
		return SoftwareOnlyPosture(now), nil
	}
	if len(expectedNonce) != sha256.Size || subtle.ConstantTimeCompare(ev.GetBindingNonce(), expectedNonce) != 1 {
		return nil, errors.New("hardware evidence binding_nonce mismatch")
	}
	hwKeyHash, err := api.ComputeHardwareKeyHash(ev.GetHwKeyAlgorithm(), ev.GetHwPublicKey())
	if err != nil {
		return nil, fmt.Errorf("invalid hardware public key: %w", err)
	}
	var tupleDigest []byte
	if len(ev.GetTupleDigest()) > 0 {
		if err := api.ValidateTupleDigest(ev.GetTupleDigest()); err != nil {
			return nil, err
		}
		tupleDigest = slices.Clone(ev.GetTupleDigest())
	}

	switch kind := ev.GetEvidence().(type) {
	case *api.HardwareEvidence_Fido2:
		return verifyFIDO2Evidence(cfg, kind.Fido2, expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_Piv:
		return verifyPIVEB(cfg.TrustedPIVRoots, kind.Piv, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_MobileKey:
		return verifyMobileEvidence(cfg.TrustedMobileRoots, kind.MobileKey, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_Tpm2:
		return verifyTPM2Evidence(cfg, kind.Tpm2, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_SevSnp:
		return verifySEVSNPEvidence(cfg.TrustedSEVSNPRoots, cfg.TrustedSEVSNPSplitEnclaveTuples, kind.SevSnp, expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_Tdx:
		// Unsigned TDXEvidence.split_l1_mode is intentionally ignored; tier is
		// derived strictly from verified signed quote fields.
		return verifyTDXEvidence(cfg.TrustedTDXRoots, kind.Tdx, expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_Nitro:
		return verifyStructuredEnclaveEvidence(cfg.TrustedNitroRoots, "nitro", kind.Nitro.GetCoseSign1Doc(), expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_OpenDice:
		return verifyStructuredEnclaveEvidence(cfg.TrustedOpenDICERoots, "open_dice", kind.OpenDice.GetBccCbor(), expectedNonce, hwKeyHash, tupleDigest, now)
	default:
		return nil, errors.New("hardware evidence missing concrete attestation payload")
	}
}

func verifyCertChain(roots *x509.CertPool, chainDER [][]byte, now time.Time) (*x509.Certificate, error) {
	if roots == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	if len(chainDER) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chainDER[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	if leaf.IsCA {
		return nil, errors.New("attestation leaf certificate must not be a CA")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("attestation leaf certificate lacks digitalSignature key usage")
	}
	inters := x509.NewCertPool()
	for i := 1; i < len(chainDER); i++ {
		c, err := x509.ParseCertificate(chainDER[i])
		if err != nil {
			return nil, fmt.Errorf("parse intermediate certificate %d: %w", i, err)
		}
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}
	return leaf, nil
}

func ecdsaHashForCurve(c elliptic.Curve) (stdcrypto.Hash, func([]byte) []byte, error) {
	switch c {
	case elliptic.P256():
		return stdcrypto.SHA256, func(m []byte) []byte { d := sha256.Sum256(m); return d[:] }, nil
	case elliptic.P384():
		return stdcrypto.SHA384, func(m []byte) []byte { d := sha512.Sum384(m); return d[:] }, nil
	case elliptic.P521():
		return stdcrypto.SHA512, func(m []byte) []byte { d := sha512.Sum512(m); return d[:] }, nil
	default:
		return 0, nil, fmt.Errorf("unsupported ecdsa curve %v", c)
	}
}

type ecdsaDERSig struct {
	R, S *big.Int
}

func normalizeECDSADERSigLowS(curve elliptic.Curve, derSig []byte) ([]byte, error) {
	if curve == elliptic.P256() {
		return api.NormalizeP256LowS(derSig)
	}
	var parsed ecdsaDERSig
	rest, err := asn1.Unmarshal(derSig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, errors.New("malformed ASN.1 DER ecdsa signature")
	}
	order := curve.Params().N
	halfOrder := new(big.Int).Rsh(order, 1)
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(order) >= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(order) >= 0 {
		return nil, errors.New("ecdsa signature scalar out of range")
	}
	if parsed.S.Cmp(halfOrder) > 0 {
		parsed.S = new(big.Int).Sub(order, parsed.S)
		return asn1.Marshal(parsed)
	}
	return slices.Clone(derSig), nil
}

func verifyECDSADERStrictLowS(pub *ecdsa.PublicKey, msg, sig []byte) error {
	if pub.Curve == elliptic.P256() {
		return api.VerifyP256StrictLowS(pub, msg, sig)
	}
	_, hashFn, err := ecdsaHashForCurve(pub.Curve)
	if err != nil {
		return err
	}
	var parsed ecdsaDERSig
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return errors.New("malformed ASN.1 DER ecdsa hardware signature")
	}
	order := pub.Curve.Params().N
	halfOrder := new(big.Int).Rsh(order, 1)
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(order) >= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(halfOrder) > 0 {
		return errors.New("non-canonical or high-S ecdsa hardware signature")
	}
	canonicalDER, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(canonicalDER, sig) {
		return errors.New("non-canonical ASN.1 DER ecdsa hardware signature")
	}
	digest := hashFn(msg)
	if !ecdsa.Verify(pub, digest, parsed.R, parsed.S) {
		return errors.New("ecdsa hardware signature verification failed")
	}
	return nil
}

func verifyHardwareSignature(pub stdcrypto.PublicKey, msg, sig []byte) error {
	if len(sig) == 0 {
		return errors.New("empty hardware signature")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return verifyECDSADERStrictLowS(k, msg, sig)
	case ed25519.PublicKey:
		return api.VerifyEd25519Strict(k, msg, sig)
	case *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		if err := rsa.VerifyPSS(k, stdcrypto.SHA256, digest[:], sig, nil); err != nil {
			return fmt.Errorf("rsa-pss hardware signature verification failed: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported hardware attestation public key type %T", pub)
	}
}

func signHardwarePayload(signer stdcrypto.Signer, msg []byte) ([]byte, error) {
	switch k := signer.Public().(type) {
	case *ecdsa.PublicKey:
		hashAlg, hashFn, err := ecdsaHashForCurve(k.Curve)
		if err != nil {
			return nil, err
		}
		sig, err := signer.Sign(rand.Reader, hashFn(msg), hashAlg)
		if err != nil {
			return nil, err
		}
		return normalizeECDSADERSigLowS(k.Curve, sig)
	case ed25519.PublicKey:
		return signer.Sign(rand.Reader, msg, stdcrypto.Hash(0))
	case *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		return signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{Hash: stdcrypto.SHA256})
	default:
		return nil, fmt.Errorf("unsupported hardware signer key type %T", k)
	}
}

func verifyFIDO2Evidence(cfg HardwareAttestationConfig, f *api.FIDO2Evidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, now time.Time) (*identity.HardwarePosture, error) {
	if f == nil {
		return nil, errors.New("missing fido2 evidence")
	}
	if len(f.GetCredentialId()) == 0 {
		return nil, errors.New("fido2 credential_id is required")
	}
	var att fido2AttestationASN1
	rest, err := asn1.Unmarshal(f.GetAttestationObject(), &att)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed fido2 attestation_object: %w", err)
	}
	batchLeaf, err := verifyCertChain(cfg.TrustedFIDO2Roots, att.CertChain, now)
	if err != nil {
		return nil, fmt.Errorf("fido2 batch certificate chain: %w", err)
	}
	cdType, cdChallenge, cdOrigin, err := parseStrictWebAuthnClientData(f.GetClientDataJson())
	if err != nil {
		return nil, fmt.Errorf("malformed fido2 client_data_json: %w", err)
	}
	if cdType != "webauthn.create" {
		return nil, fmt.Errorf("fido2 clientData.type = %q, want webauthn.create", cdType)
	}
	if cfg.ExpectedFIDO2Origin != "" && cdOrigin != cfg.ExpectedFIDO2Origin {
		return nil, fmt.Errorf("fido2 clientData.origin = %q, want %q", cdOrigin, cfg.ExpectedFIDO2Origin)
	}
	wantChallenge := base64.RawURLEncoding.EncodeToString(expectedNonce)
	if subtle.ConstantTimeCompare([]byte(cdChallenge), []byte(wantChallenge)) != 1 {
		return nil, errors.New("fido2 clientData.challenge mismatch")
	}

	// AuthData layout: rpIdHash[32] || flags[1] || signCount[4] || credIdLen[2] || credId || hwKeyHash[32]
	if len(att.AuthData) < 32+1+4+2+sha256.Size {
		return nil, errors.New("fido2 authData truncated")
	}
	rpIDHash := att.AuthData[:32]
	var zeroHash [32]byte
	if subtle.ConstantTimeCompare(rpIDHash, zeroHash[:]) == 1 {
		return nil, errors.New("fido2 authData rpIdHash is zero")
	}
	if cfg.ExpectedFIDO2RPID != "" {
		wantRPID := sha256.Sum256([]byte(cfg.ExpectedFIDO2RPID))
		if subtle.ConstantTimeCompare(rpIDHash, wantRPID[:]) != 1 {
			return nil, errors.New("fido2 authData rpIdHash mismatch")
		}
	}
	flags := att.AuthData[32]
	if flags&fido2FlagUP == 0 {
		return nil, errors.New("fido2 user-present (UP) flag not set")
	}
	if flags&fido2FlagAT == 0 {
		return nil, errors.New("fido2 attested-credential-data (AT) flag not set")
	}
	if f.GetUserVerified() && flags&fido2FlagUV == 0 {
		return nil, errors.New("fido2 user_verified claimed without UV flag in authData")
	}
	credLen := int(binary.BigEndian.Uint16(att.AuthData[37:39]))
	if len(att.AuthData) != 39+credLen+sha256.Size {
		return nil, errors.New("fido2 authData length mismatch")
	}
	credID := att.AuthData[39 : 39+credLen]
	attestedKeyHash := att.AuthData[39+credLen:]
	if !bytes.Equal(credID, f.GetCredentialId()) {
		return nil, errors.New("fido2 authData credential_id mismatch")
	}
	if subtle.ConstantTimeCompare(attestedKeyHash, hwKeyHash[:]) != 1 {
		return nil, errors.New("fido2 authData does not bind unique hw_public_key")
	}

	clientDataHash := sha256.Sum256(f.GetClientDataJson())
	signedData := append(slices.Clone(att.AuthData), clientDataHash[:]...)
	if err := verifyHardwareSignature(batchLeaf.PublicKey, signedData, att.Sig); err != nil {
		return nil, fmt.Errorf("fido2 attestation signature: %w", err)
	}

	caps := api.HWCapHWKeyNonExportable
	if flags&fido2FlagUV != 0 {
		caps |= api.HWCapUPUVHumanPresence
	}
	// Batch certificate chain is intentionally discarded: Block 0 binds ONLY
	// the unique 32-byte H(PK_hw) so revoking one lost key never revokes the
	// 100,000+ other devices sharing batchLeaf.
	return &identity.HardwarePosture{
		Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		Family:     "fido2",
		CapMask:    caps,
		HWKeyHash:  slices.Clone(hwKeyHash[:]),
		AttestedAt: now.UTC(),
	}, nil
}

func verifyPIVEB(roots *x509.CertPool, p *api.PIVEvidence, alg string, expectedNonce []byte, hwKeyHash [sha256.Size]byte, now time.Time) (*identity.HardwarePosture, error) {
	if p == nil {
		return nil, errors.New("missing piv evidence")
	}
	leaf, err := verifyCertChain(roots, p.GetCertChainDer(), now)
	if err != nil {
		return nil, fmt.Errorf("piv certificate chain: %w", err)
	}
	leafHash, leafAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("piv leaf public key: %w", err)
	}
	if leafAlg != alg || leafHash != hwKeyHash {
		return nil, errors.New("piv leaf certificate public key does not match hw_public_key")
	}
	if err := verifyHardwareSignature(leaf.PublicKey, PIVPopPayload(expectedNonce, hwKeyHash[:]), p.GetPopSignature()); err != nil {
		return nil, fmt.Errorf("piv proof-of-possession signature: %w", err)
	}
	return &identity.HardwarePosture{
		Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		Family:     "piv",
		CapMask:    api.HWCapHWKeyNonExportable,
		HWKeyHash:  slices.Clone(hwKeyHash[:]),
		AttestedAt: now.UTC(),
	}, nil
}

func verifyMobileEvidence(roots *x509.CertPool, m *api.MobileKeyAttestation, alg string, expectedNonce []byte, hwKeyHash [sha256.Size]byte, now time.Time) (*identity.HardwarePosture, error) {
	if m == nil {
		return nil, errors.New("missing mobile key attestation")
	}
	platform := strings.TrimSpace(m.GetPlatform())
	if platform != "apple_se" && platform != "android_strongbox" {
		return nil, fmt.Errorf("unsupported mobile attestation platform %q", platform)
	}
	leaf, err := verifyCertChain(roots, m.GetCertChainDer(), now)
	if err != nil {
		return nil, fmt.Errorf("%s certificate chain: %w", platform, err)
	}
	leafHash, leafAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%s leaf public key: %w", platform, err)
	}
	if leafAlg != alg || leafHash != hwKeyHash {
		return nil, fmt.Errorf("%s leaf certificate key does not match hw_public_key", platform)
	}
	if err := verifyHardwareSignature(leaf.PublicKey, MobilePopPayload(platform, expectedNonce, hwKeyHash[:]), m.GetPopSignature()); err != nil {
		return nil, fmt.Errorf("%s proof-of-possession signature: %w", platform, err)
	}
	return &identity.HardwarePosture{
		Tier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		Family:     platform,
		CapMask:    api.HWCapHWKeyNonExportable,
		HWKeyHash:  slices.Clone(hwKeyHash[:]),
		AttestedAt: now.UTC(),
	}, nil
}

// parseTPM2QuoteAttest parses a TCG TPM 2.0 TPMS_ATTEST structure for
// TPMI_ST_ATTEST_QUOTE (0x8018), requiring at least one non-resettable SHA-256
// PCR (0..15) and rejecting empty selections or resettable debug PCRs (>= 16).
func parseTPM2QuoteAttest(raw []byte) (extraData []byte, pcrDigest []byte, selectedPCRs []int, err error) {
	if len(raw) < 4+2+2 {
		return nil, nil, nil, errors.New("tpm2 TPMS_ATTEST truncated")
	}
	magic := binary.BigEndian.Uint32(raw[0:4])
	if magic != tpm2GeneratedMagic {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_ATTEST invalid magic 0x%08x", magic)
	}
	attestType := binary.BigEndian.Uint16(raw[4:6])
	if attestType != tpm2STAttestQuote {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_ATTEST type 0x%04x is not TPM_ST_ATTEST_QUOTE", attestType)
	}
	off := 6
	// qualifiedSigner (TPM2B_NAME)
	if off+2 > len(raw) {
		return nil, nil, nil, errors.New("tpm2 TPMS_ATTEST truncated at qualifiedSigner length")
	}
	qsLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2 + qsLen
	// extraData (TPM2B_DATA)
	if off+2 > len(raw) {
		return nil, nil, nil, errors.New("tpm2 TPMS_ATTEST truncated at extraData length")
	}
	edLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if off+edLen > len(raw) {
		return nil, nil, nil, errors.New("tpm2 TPMS_ATTEST truncated in extraData")
	}
	extraData = raw[off : off+edLen]
	off += edLen
	// clockInfo (17 bytes) + firmwareVersion (8 bytes)
	if off+17+8+4 > len(raw) {
		return nil, nil, nil, errors.New("tpm2 TPMS_ATTEST truncated in clockInfo/firmwareVersion/pcrSelect")
	}
	off += 17 + 8
	// TPML_PCR_SELECTION
	pcrCount := binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	if pcrCount == 0 || pcrCount > 16 {
		return nil, nil, nil, fmt.Errorf("tpm2 TPML_PCR_SELECTION count %d must be in [1, 16]", pcrCount)
	}
	seenPCR := make(map[int]bool)
	for i := uint32(0); i < pcrCount; i++ {
		if off+3 > len(raw) {
			return nil, nil, nil, errors.New("tpm2 TPMS_PCR_SELECTION truncated")
		}
		hashAlg := binary.BigEndian.Uint16(raw[off : off+2])
		if hashAlg != tpm2AlgSHA256 {
			return nil, nil, nil, fmt.Errorf("tpm2 TPMS_PCR_SELECTION hash algorithm 0x%04x != SHA-256 (0x%04x)", hashAlg, tpm2AlgSHA256)
		}
		selSize := int(raw[off+2])
		if selSize < 3 || selSize > 4 {
			return nil, nil, nil, fmt.Errorf("tpm2 TPMS_PCR_SELECTION sizeOfSelect %d must be 3 or 4", selSize)
		}
		off += 3
		if off+selSize > len(raw) {
			return nil, nil, nil, errors.New("tpm2 TPMS_PCR_SELECTION bitmap truncated")
		}
		bitmap := raw[off : off+selSize]
		off += selSize
		// Reject resettable debug / DRTM / locality PCRs (16..31).
		for bIdx := 2; bIdx < len(bitmap); bIdx++ {
			if bitmap[bIdx] != 0 {
				return nil, nil, nil, errors.New("tpm2 quote selects resettable debug/locality PCRs (>= 16)")
			}
		}
		for bIdx := 0; bIdx < 2; bIdx++ {
			for bit := 0; bit < 8; bit++ {
				if bitmap[bIdx]&(1<<bit) != 0 {
					pcrIdx := bIdx*8 + bit
					if seenPCR[pcrIdx] {
						return nil, nil, nil, fmt.Errorf("tpm2 quote duplicates PCR %d across selections", pcrIdx)
					}
					seenPCR[pcrIdx] = true
					selectedPCRs = append(selectedPCRs, pcrIdx)
				}
			}
		}
	}
	if len(selectedPCRs) == 0 {
		return nil, nil, nil, errors.New("tpm2 quote selects zero non-resettable SHA-256 PCRs (0..15)")
	}
	slices.Sort(selectedPCRs)
	// pcrDigest (TPM2B_DIGEST)
	if off+2 > len(raw) {
		return nil, nil, nil, errors.New("tpm2 TPMS_QUOTE_INFO truncated at pcrDigest length")
	}
	pdLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if pdLen != sha256.Size {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_QUOTE_INFO pcrDigest length %d != %d", pdLen, sha256.Size)
	}
	if off+pdLen != len(raw) {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_ATTEST trailing or truncated pcrDigest bytes (got %d, want %d)", len(raw)-off, pdLen)
	}
	pcrDigest = raw[off : off+pdLen]
	return extraData, pcrDigest, selectedPCRs, nil
}

// parseTPM2CertifyAttest parses a TCG TPM 2.0 TPMS_ATTEST structure for
// TPMI_ST_ATTEST_CERTIFY (0x8017), returning (extraData, certifiedNameHash, err).
// Per TCG TPM 2.0 Part 2 §10.12.8 and Part 3 §18.2, TPMS_CERTIFY_INFO.name
// carries nameAlg (SHA-256 = 0x000b) || SHA-256(TPMT_PUBLIC), while extraData
// carries the caller qualifyingData bound to expectedNonce and hwKeyHash.
func parseTPM2CertifyAttest(raw []byte) (extraData []byte, certifiedNameHash []byte, err error) {
	if len(raw) < 4+2+2 {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST truncated")
	}
	if binary.BigEndian.Uint32(raw[0:4]) != tpm2GeneratedMagic {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST invalid magic")
	}
	if binary.BigEndian.Uint16(raw[4:6]) != tpm2STAttestCertify {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST is not TPM_ST_ATTEST_CERTIFY")
	}
	off := 6
	// qualifiedSigner (TPM2B_NAME)
	if off+2 > len(raw) {
		return nil, nil, errors.New("tpm2 certify truncated at qualifiedSigner")
	}
	qsLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2 + qsLen
	// extraData (TPM2B_DATA) carrying 32-byte TPM2CertifyExtraData digest
	if off+2 > len(raw) {
		return nil, nil, errors.New("tpm2 certify truncated at extraData")
	}
	edLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if edLen != sha256.Size || off+edLen > len(raw) {
		return nil, nil, errors.New("tpm2 certify extraData must be 32 bytes")
	}
	extraData = raw[off : off+edLen]
	off += edLen
	// clockInfo (17B) + firmwareVersion (8B)
	if off+17+8+2 > len(raw) {
		return nil, nil, errors.New("tpm2 certify truncated in clockInfo/firmwareVersion")
	}
	off += 17 + 8
	// certified name (TPM2B_NAME): 2-byte SHA-256 alg ID (0x000b) || 32-byte SHA-256(TPMT_PUBLIC)
	nameLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if nameLen != 2+sha256.Size || off+nameLen > len(raw) {
		return nil, nil, errors.New("tpm2 certify invalid certified name length")
	}
	if binary.BigEndian.Uint16(raw[off:off+2]) != tpm2AlgSHA256 {
		return nil, nil, errors.New("tpm2 certify name hash algorithm must be SHA-256")
	}
	certifiedNameHash = raw[off+2 : off+2+sha256.Size]
	off += nameLen
	// qualifiedName (TPM2B_NAME)
	if off+2 > len(raw) {
		return nil, nil, errors.New("tpm2 certify truncated at qualifiedName")
	}
	qnLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if off+qnLen != len(raw) {
		return nil, nil, errors.New("tpm2 certify trailing bytes")
	}
	return extraData, certifiedNameHash, nil
}

// marshalTPM2PublicArea encodes pub and objectAttributes into a TCG TPM 2.0
// TPMT_PUBLIC byte stream (Part 2 §12.2.4) with nameAlg = TPM_ALG_SHA256.
func marshalTPM2PublicArea(pub stdcrypto.PublicKey, objectAttributes uint32) ([]byte, error) {
	var buf bytes.Buffer
	var u16 [2]byte
	var u32 [4]byte
	writeU16 := func(v uint16) {
		binary.BigEndian.PutUint16(u16[:], v)
		buf.Write(u16[:])
	}
	writeU32 := func(v uint32) {
		binary.BigEndian.PutUint32(u32[:], v)
		buf.Write(u32[:])
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var curveID uint16
		var coordLen int
		switch k.Curve {
		case elliptic.P256():
			curveID = tpm2ECCCurveNISTP256
			coordLen = 32
		case elliptic.P384():
			curveID = tpm2ECCCurveNISTP384
			coordLen = 48
		case elliptic.P521():
			curveID = tpm2ECCCurveNISTP521
			coordLen = 66
		default:
			return nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported ECDSA curve")
		}
		ecdhKey, err := k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("tpm2 TPMT_PUBLIC invalid ECDSA public key: %w", err)
		}
		uncomp := ecdhKey.Bytes()
		if len(uncomp) != 1+2*coordLen || uncomp[0] != 0x04 {
			return nil, errors.New("tpm2 TPMT_PUBLIC unexpected uncompressed ECDSA encoding")
		}
		writeU16(tpm2AlgECC)
		writeU16(tpm2AlgSHA256)
		writeU32(objectAttributes)
		writeU16(0)             // authPolicy (empty)
		writeU16(tpm2AlgNull)   // symmetric = TPM_ALG_NULL
		writeU16(tpm2AlgECDSA)  // scheme = TPM_ALG_ECDSA
		writeU16(tpm2AlgSHA256) // scheme.hashAlg = SHA256
		writeU16(curveID)       // curveID
		writeU16(tpm2AlgNull)   // kdf = TPM_ALG_NULL
		writeU16(uint16(coordLen))
		buf.Write(uncomp[1 : 1+coordLen])
		writeU16(uint16(coordLen))
		buf.Write(uncomp[1+coordLen : 1+2*coordLen])
		return buf.Bytes(), nil
	case *rsa.PublicKey:
		keyBits := k.N.BitLen()
		if keyBits < 2048 || keyBits > 4096 || keyBits%8 != 0 {
			return nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported RSA key size %d", keyBits)
		}
		nBytes := make([]byte, keyBits/8)
		k.N.FillBytes(nBytes)
		exp := uint32(k.E)
		if exp == 65537 {
			exp = 0 // TCG TPM 2.0 encodes default exponent 65537 as 0.
		}
		writeU16(tpm2AlgRSA)
		writeU16(tpm2AlgSHA256)
		writeU32(objectAttributes)
		writeU16(0)             // authPolicy (empty)
		writeU16(tpm2AlgNull)   // symmetric = TPM_ALG_NULL
		writeU16(tpm2AlgRSAPSS) // scheme = TPM_ALG_RSAPSS
		writeU16(tpm2AlgSHA256) // scheme.hashAlg = SHA256
		writeU16(uint16(keyBits))
		writeU32(exp)
		writeU16(uint16(len(nBytes)))
		buf.Write(nBytes)
		return buf.Bytes(), nil
	default:
		return nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported key type %T (only NIST ECDSA and RSA are supported)", pub)
	}
}

// parseTPM2PublicArea parses a TCG TPM 2.0 TPMT_PUBLIC byte stream (Part 2
// §12.2.4), extracting the TPM-enforced TPMA_OBJECT attributes and reconstructing
// the certified public key from unique.
func parseTPM2PublicArea(raw []byte) (stdcrypto.PublicKey, uint32, error) {
	if len(raw) < 2+2+4+2 {
		return nil, 0, errors.New("tpm2 TPMT_PUBLIC truncated")
	}
	off := 0
	readU16 := func() (uint16, error) {
		if off+2 > len(raw) {
			return 0, errors.New("tpm2 TPMT_PUBLIC truncated")
		}
		v := binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
		return v, nil
	}
	readU32 := func() (uint32, error) {
		if off+4 > len(raw) {
			return 0, errors.New("tpm2 TPMT_PUBLIC truncated")
		}
		v := binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		return v, nil
	}
	readTPM2B := func() ([]byte, error) {
		n, err := readU16()
		if err != nil {
			return nil, err
		}
		if off+int(n) > len(raw) {
			return nil, errors.New("tpm2 TPMT_PUBLIC buffer truncated")
		}
		b := raw[off : off+int(n)]
		off += int(n)
		return b, nil
	}
	skipSymDef := func() error {
		alg, err := readU16()
		if err != nil {
			return err
		}
		switch alg {
		case tpm2AlgNull:
			return nil
		case tpm2AlgAES:
			if _, err := readU16(); err != nil { // keyBits
				return err
			}
			if _, err := readU16(); err != nil { // mode
				return err
			}
			return nil
		default:
			return fmt.Errorf("tpm2 TPMT_PUBLIC unsupported symmetric algorithm 0x%04x", alg)
		}
	}

	keyType, err := readU16()
	if err != nil {
		return nil, 0, err
	}
	nameAlg, err := readU16()
	if err != nil {
		return nil, 0, err
	}
	if nameAlg != tpm2AlgSHA256 {
		return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC nameAlg 0x%04x must be SHA-256 (0x000b)", nameAlg)
	}
	attrs, err := readU32()
	if err != nil {
		return nil, 0, err
	}
	if _, err := readTPM2B(); err != nil { // authPolicy
		return nil, 0, err
	}

	switch keyType {
	case tpm2AlgECC:
		if err := skipSymDef(); err != nil {
			return nil, 0, err
		}
		scheme, err := readU16()
		if err != nil {
			return nil, 0, err
		}
		switch scheme {
		case tpm2AlgNull:
		case tpm2AlgECDSA:
			if _, err := readU16(); err != nil { // hashAlg
				return nil, 0, err
			}
		default:
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported ECC scheme 0x%04x", scheme)
		}
		curveID, err := readU16()
		if err != nil {
			return nil, 0, err
		}
		var curve elliptic.Curve
		var coordLen int
		switch curveID {
		case tpm2ECCCurveNISTP256:
			curve = elliptic.P256()
			coordLen = 32
		case tpm2ECCCurveNISTP384:
			curve = elliptic.P384()
			coordLen = 48
		case tpm2ECCCurveNISTP521:
			curve = elliptic.P521()
			coordLen = 66
		default:
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported ECC curve 0x%04x", curveID)
		}
		kdf, err := readU16()
		if err != nil {
			return nil, 0, err
		}
		switch kdf {
		case tpm2AlgNull:
		case tpm2AlgKDF1SP80056A, tpm2AlgKDF2, tpm2AlgKDF1SP800108:
			if _, err := readU16(); err != nil { // hashAlg
				return nil, 0, err
			}
		default:
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported ECC KDF 0x%04x", kdf)
		}
		xRaw, err := readTPM2B()
		if err != nil {
			return nil, 0, err
		}
		yRaw, err := readTPM2B()
		if err != nil {
			return nil, 0, err
		}
		if off != len(raw) {
			return nil, 0, errors.New("tpm2 TPMT_PUBLIC has trailing bytes")
		}
		if len(xRaw) == 0 || len(xRaw) > coordLen || len(yRaw) == 0 || len(yRaw) > coordLen {
			return nil, 0, errors.New("tpm2 TPMT_PUBLIC ECC point coordinate length invalid")
		}
		uncomp := make([]byte, 1+2*coordLen)
		uncomp[0] = 0x04
		copy(uncomp[1+coordLen-len(xRaw):1+coordLen], xRaw)
		copy(uncomp[1+2*coordLen-len(yRaw):1+2*coordLen], yRaw)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncomp)
		if err != nil {
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC invalid ECC point: %w", err)
		}
		return pub, attrs, nil

	case tpm2AlgRSA:
		if err := skipSymDef(); err != nil {
			return nil, 0, err
		}
		scheme, err := readU16()
		if err != nil {
			return nil, 0, err
		}
		switch scheme {
		case tpm2AlgNull:
		case tpm2AlgRSASSA, tpm2AlgRSAPSS:
			if _, err := readU16(); err != nil { // hashAlg
				return nil, 0, err
			}
		default:
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported RSA scheme 0x%04x", scheme)
		}
		keyBits, err := readU16()
		if err != nil {
			return nil, 0, err
		}
		if keyBits < 2048 || keyBits > 4096 {
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC RSA keyBits %d out of range [2048,4096]", keyBits)
		}
		exp32, err := readU32()
		if err != nil {
			return nil, 0, err
		}
		exp := int(exp32)
		if exp == 0 {
			exp = 65537
		}
		if exp < 65537 || exp%2 == 0 {
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC invalid RSA exponent %d", exp)
		}
		nRaw, err := readTPM2B()
		if err != nil {
			return nil, 0, err
		}
		if off != len(raw) {
			return nil, 0, errors.New("tpm2 TPMT_PUBLIC has trailing bytes")
		}
		n := new(big.Int).SetBytes(nRaw)
		if n.BitLen() != int(keyBits) {
			return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC RSA modulus bit length %d != keyBits %d", n.BitLen(), keyBits)
		}
		return &rsa.PublicKey{N: n, E: exp}, attrs, nil

	default:
		return nil, 0, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported key type 0x%04x", keyType)
	}
}

func verifyTPM2PCRValues(pcrsRaw []byte, selectedPCRs []int, wantPCRDigest []byte) error {
	if len(pcrsRaw) == 0 {
		return errors.New("tpm2 pcrs_cbor is required to verify quoted PCR values")
	}
	var entries []tpm2PCREntryASN1
	rest, err := asn1.Unmarshal(pcrsRaw, &entries)
	if err != nil || len(rest) != 0 {
		return fmt.Errorf("malformed tpm2 pcrs_cbor: %w", err)
	}
	if len(entries) != len(selectedPCRs) {
		return fmt.Errorf("tpm2 pcrs_cbor entry count %d != quoted PCR count %d", len(entries), len(selectedPCRs))
	}
	h := sha256.New()
	nonZero := false
	for i, e := range entries {
		if e.Index != selectedPCRs[i] {
			return fmt.Errorf("tpm2 pcrs_cbor[%d] index %d != quoted PCR %d", i, e.Index, selectedPCRs[i])
		}
		if len(e.Digest) != sha256.Size {
			return fmt.Errorf("tpm2 pcrs_cbor PCR %d digest length %d != %d", e.Index, len(e.Digest), sha256.Size)
		}
		if !api.IsAllZeroBytes(e.Digest) {
			nonZero = true
		}
		h.Write(e.Digest)
	}
	if !nonZero {
		return errors.New("tpm2 quoted PCR values are all zero")
	}
	gotDigest := h.Sum(nil)
	if subtle.ConstantTimeCompare(gotDigest, wantPCRDigest) != 1 {
		return errors.New("tpm2 pcrs_cbor digest does not match TPMS_QUOTE_INFO.pcrDigest")
	}
	return nil
}

// TPM2MeasuredTupleDigest computes the domain-separated 32-byte measured tuple
// digest binding both the sorted quoted PCR indices and TPMS_QUOTE_INFO.pcrDigest.
// Binding selectedPCRs prevents replaying public firmware PCR 0..7 event logs
// into OS-writable PCRs 8..15 to match an allowlisted pcrDigest.
func TPM2MeasuredTupleDigest(selectedPCRs []int, pcrDigest []byte) [sha256.Size]byte {
	sorted := slices.Clone(selectedPCRs)
	slices.Sort(sorted)
	h := sha256.New()
	h.Write([]byte("agentmesh:tpm2-measured-tuple:v1:"))
	var countBuf [2]byte
	binary.BigEndian.PutUint16(countBuf[:], uint16(len(sorted)))
	h.Write(countBuf[:])
	for _, idx := range sorted {
		h.Write([]byte{byte(idx)})
	}
	h.Write(pcrDigest)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func verifyTPM2Evidence(cfg HardwareAttestationConfig, t *api.TPM2Evidence, hwKeyAlg string, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if t == nil {
		return nil, errors.New("missing tpm2 evidence")
	}
	leaf, err := verifyCertChain(cfg.TrustedTPMRoots, t.GetEkCertChain(), now)
	if err != nil {
		return nil, fmt.Errorf("tpm2 certificate chain: %w", err)
	}
	extraData, pcrDigest, selectedPCRs, err := parseTPM2QuoteAttest(t.GetQuoteAttest())
	if err != nil {
		return nil, err
	}
	wantBinding := TPMQuoteBindingDigest(expectedNonce, hwKeyHash[:], tupleDigest)
	if subtle.ConstantTimeCompare(extraData, wantBinding) != 1 {
		return nil, errors.New("tpm2 TPMS_ATTEST.extraData does not match expected nonce and hw_key_hash")
	}
	if err := verifyHardwareSignature(leaf.PublicKey, t.GetQuoteAttest(), t.GetQuoteSignature()); err != nil {
		return nil, fmt.Errorf("tpm2 quote_signature: %w", err)
	}
	if err := verifyTPM2PCRValues(t.GetPcrsCbor(), selectedPCRs, pcrDigest); err != nil {
		return nil, err
	}

	// Verify that hw_public_key is non-exportable and owned by this TPM:
	// either the certified TPM leaf key IS hw_public_key itself (with
	// quote_signature proving possession), OR ak_pub carries a TPM2_Certify
	// attestation signed by leaf.PublicKey whose TPMS_CERTIFY_INFO.name binds
	// SHA-256(TPMT_PUBLIC), where TPMT_PUBLIC asserts FIXEDTPM|FIXEDPARENT|
	// SENSITIVEDATAORIGIN and reconstructs hw_public_key, plus a PoP signature
	// from hw_public_key. Treat an unsupported leaf key algorithm (e.g. P-384
	// EK/AK certifying a P-256 hw_public_key) as non-matching so verification
	// proceeds through the TPM2_Certify path.
	leafHash, leafAlg, _, leafErr := api.ComputeHardwareKeyHashFromPublicKey(leaf.PublicKey)
	if leafErr != nil || leafHash != hwKeyHash || leafAlg != hwKeyAlg {
		if len(t.GetAkPub()) == 0 {
			return nil, errors.New("tpm2 hw_public_key differs from certified TPM leaf key and lacks TPM2_Certify attestation")
		}
		var certBundle tpm2KeyCertifyASN1
		rest, cErr := asn1.Unmarshal(t.GetAkPub(), &certBundle)
		if cErr != nil || len(rest) != 0 {
			return nil, fmt.Errorf("malformed tpm2 key certification bundle: %w", cErr)
		}
		if len(certBundle.PublicArea) == 0 {
			return nil, errors.New("tpm2 key certification bundle missing TPMT_PUBLIC public_area")
		}
		if err := verifyHardwareSignature(leaf.PublicKey, certBundle.CertifyAttest, certBundle.CertifySig); err != nil {
			return nil, fmt.Errorf("tpm2 key certification signature: %w", err)
		}
		certExtraData, certifiedNameHash, cErr := parseTPM2CertifyAttest(certBundle.CertifyAttest)
		if cErr != nil {
			return nil, cErr
		}
		wantCertExtra := TPM2CertifyExtraData(expectedNonce, hwKeyHash[:])
		if subtle.ConstantTimeCompare(certExtraData, wantCertExtra) != 1 {
			return nil, errors.New("tpm2 TPM2_Certify extraData does not bind expected nonce and hw_key_hash")
		}
		pubAreaHash := sha256.Sum256(certBundle.PublicArea)
		if subtle.ConstantTimeCompare(pubAreaHash[:], certifiedNameHash) != 1 {
			return nil, errors.New("tpm2 TPM2_Certify name does not match SHA-256(TPMT_PUBLIC)")
		}
		hwPub, attrs, pErr := parseTPM2PublicArea(certBundle.PublicArea)
		if pErr != nil {
			return nil, pErr
		}
		if attrs&tpm2RequiredNonExportableAttrs != tpm2RequiredNonExportableAttrs {
			return nil, fmt.Errorf("tpm2 certified TPMT_PUBLIC lacks FIXEDTPM|FIXEDPARENT|SENSITIVEDATAORIGIN attributes (0x%08x)", attrs)
		}
		pubHash, pubAlg, _, hErr := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
		if hErr != nil {
			return nil, fmt.Errorf("tpm2 certified TPMT_PUBLIC public key: %w", hErr)
		}
		if pubHash != hwKeyHash || pubAlg != hwKeyAlg {
			return nil, errors.New("tpm2 certified TPMT_PUBLIC public key does not match declared hw_public_key")
		}
		if err := verifyHardwareSignature(hwPub, TPMKeyCertifyPoPPayload(expectedNonce, hwKeyHash[:]), certBundle.KeyPoPSig); err != nil {
			return nil, fmt.Errorf("tpm2 certified key proof-of-possession: %w", err)
		}
	}

	measuredTuple := TPM2MeasuredTupleDigest(selectedPCRs, pcrDigest)
	tier := api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST
	caps := api.HWCapHWKeyNonExportable
	if len(tupleDigest) == sha256.Size {
		if subtle.ConstantTimeCompare(measuredTuple[:], tupleDigest) != 1 {
			return nil, errors.New("tpm2 measured PCR tuple digest does not match declared tuple_digest")
		}
		// Only promote a TPM 2.0 host to TIER_2_SINGLE_ENCLAVE when the
		// index-bound measured PCR tuple digest matches an explicit operator allowlist.
		if digestInAllowlist(cfg.TrustedTPM2MeasuredTuples, measuredTuple[:]) {
			tier = api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE
			caps |= api.HWCapMeasuredVsockVerity
		}
	}
	return &identity.HardwarePosture{
		Tier:        tier,
		Family:      "tpm2",
		CapMask:     caps,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: slices.Clone(measuredTuple[:]),
		AttestedAt:  now.UTC(),
	}, nil
}

// verifySEVSNPRawSignature verifies the AMD SEV-SNP ABI Table 23 512-byte
// signature structure: R (72 bytes little-endian) || S (72 bytes little-endian)
// || reserved (368 bytes), using ECDSA P-384 with SHA-384.
func verifySEVSNPRawSignature(pub stdcrypto.PublicKey, body, rawSig []byte) error {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P384() {
		return errors.New("sev_snp raw 512-byte ABI signature requires ECDSA P-384 VCEK public key")
	}
	if len(rawSig) != sevSNPRawSigLen {
		return fmt.Errorf("sev_snp raw signature length %d != %d", len(rawSig), sevSNPRawSigLen)
	}
	rBE := reverseBytes(rawSig[0:72])
	sBE := reverseBytes(rawSig[72:144])
	rInt := new(big.Int).SetBytes(rBE)
	sInt := new(big.Int).SetBytes(sBE)
	if rInt.Sign() <= 0 || sInt.Sign() <= 0 {
		return errors.New("sev_snp raw signature has non-positive r or s")
	}
	digest := sha512.Sum384(body)
	if !ecdsa.Verify(ecPub, digest[:], rInt, sInt) {
		return errors.New("sev_snp ECDSA P-384 SHA-384 raw signature verification failed")
	}
	return nil
}

func reverseBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	return out
}

func verifySEVSNPEvidence(roots *x509.CertPool, splitAllowlist [][]byte, sev *api.SEVSNPEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if sev == nil {
		return nil, errors.New("missing sev_snp evidence")
	}
	vcek, err := verifyCertChain(roots, sev.GetVcekCertChain(), now)
	if err != nil {
		return nil, fmt.Errorf("sev_snp VCEK chain: %w", err)
	}
	report := sev.GetAttestationReport()
	if len(report) <= sevSNPReportBodyLen {
		return nil, fmt.Errorf("sev_snp attestation_report too short (%d bytes)", len(report))
	}
	reportBody := report[:sevSNPReportBodyLen]
	reportSig := report[sevSNPReportBodyLen:]

	version := binary.LittleEndian.Uint32(reportBody[sevSNPVersionOffset : sevSNPVersionOffset+4])
	if version < 2 {
		return nil, fmt.Errorf("sev_snp report version %d < 2", version)
	}
	sigAlgo := binary.LittleEndian.Uint32(reportBody[sevSNPSigAlgoOffset : sevSNPSigAlgoOffset+4])
	if len(reportSig) == sevSNPRawSigLen {
		if sigAlgo != sevSNPSigAlgoECDSAP384 {
			return nil, fmt.Errorf("sev_snp report signature_algo %d != %d (ECDSA P-384)", sigAlgo, sevSNPSigAlgoECDSAP384)
		}
		if err := verifySEVSNPRawSignature(vcek.PublicKey, reportBody, reportSig); err != nil {
			return nil, fmt.Errorf("sev_snp report signature: %w", err)
		}
	} else {
		if err := verifyHardwareSignature(vcek.PublicKey, reportBody, reportSig); err != nil {
			return nil, fmt.Errorf("sev_snp report signature: %w", err)
		}
	}

	policy := binary.LittleEndian.Uint64(reportBody[sevSNPPolicyOffset : sevSNPPolicyOffset+8])
	if policy&sevSNPPolicyDebugBit != 0 {
		return nil, errors.New("sev_snp report has DEBUG=1 bit set")
	}
	if policy&sevSNPPolicyMigrateMABit != 0 {
		return nil, errors.New("sev_snp report has MIGRATE_MA=1 bit set")
	}
	reportVMPL := binary.LittleEndian.Uint32(reportBody[sevSNPVMPLOffset : sevSNPVMPLOffset+4])
	if reportVMPL > 3 {
		return nil, fmt.Errorf("sev_snp report vmpl %d out of range 0..3", reportVMPL)
	}
	if sev.Vmpl != nil && *sev.Vmpl != reportVMPL {
		return nil, fmt.Errorf("sev_snp declared vmpl %d disagrees with signed report vmpl %d", *sev.Vmpl, reportVMPL)
	}
	measurement := reportBody[sevSNPMeasurementStart:sevSNPMeasurementEnd]
	if api.IsAllZeroBytes(measurement) {
		return nil, errors.New("sev_snp report has zero MEASUREMENT")
	}
	measuredTuple := SEVSNPMeasuredTupleDigest(measurement)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("sev_snp tuple_digest does not match hardware-measured MEASUREMENT")
	}
	wantReportData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(reportBody[sevSNPReportDataStart:sevSNPReportDataEnd], wantReportData[:]) != 1 {
		return nil, errors.New("sev_snp REPORT_DATA does not bind nonce, tuple_digest, and hw_key_hash")
	}

	tier := api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE
	caps := api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable
	// Standard single-VM SEV-SNP guests boot at VMPL 0 by default, so cap
	// SEV-SNP at TIER_2_SINGLE_ENCLAVE unless the PSP-measured launch digest
	// matches an explicit operator allowlist of split-enclave VMPL 0 images.
	if reportVMPL == 0 && len(tupleDigest) == sha256.Size && digestInAllowlist(splitAllowlist, measuredTuple[:]) {
		tier = api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE
		caps |= api.HWCapSplitRingEnclave
	}
	return &identity.HardwarePosture{
		Tier:        tier,
		Family:      "sev_snp",
		CapMask:     caps,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: slices.Clone(measuredTuple[:]),
		AttestedAt:  now.UTC(),
	}, nil
}

type enclaveQuoteEnvelopeASN1 struct {
	Body      []byte
	CertChain [][]byte
	Sig       []byte
}

type enclaveQuoteBodyASN1 struct {
	Family        string
	DebugDisabled bool
	ReportData    []byte
	TupleDigest   []byte
}

// verifyTDXEvidence parses and verifies a signed Intel TDX quote envelope
// against the fixed TD Report Body layout (SEAM_ATTRIBUTES at 0x70,
// TD_ATTRIBUTES at 0x78, REPORT_DATA at 0x208..0x248). Unsigned client fields
// (TDXEvidence.split_l1_mode) are ignored and TDX is capped at
// HARDWARE_TIER_2_SINGLE_ENCLAVE until signed L1/L2 split-enclave attributes
// are standardized and verified.
func verifyTDXEvidence(roots *x509.CertPool, tdx *api.TDXEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if tdx == nil {
		return nil, errors.New("missing tdx evidence")
	}
	var env enclaveQuoteEnvelopeASN1
	rest, err := asn1.Unmarshal(tdx.GetQuote(), &env)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed tdx attestation envelope: %w", err)
	}
	leaf, err := verifyCertChain(roots, env.CertChain, now)
	if err != nil {
		return nil, fmt.Errorf("tdx certificate chain: %w", err)
	}
	if len(env.Body) < tdxReportBodyMinLen {
		return nil, fmt.Errorf("tdx report body too short (%d bytes, need >= %d)", len(env.Body), tdxReportBodyMinLen)
	}
	if err := verifyHardwareSignature(leaf.PublicKey, env.Body, env.Sig); err != nil {
		return nil, fmt.Errorf("tdx quote signature: %w", err)
	}
	seamAttrs := binary.LittleEndian.Uint64(env.Body[tdxSeamAttributesOffset : tdxSeamAttributesOffset+8])
	if seamAttrs != 0 {
		return nil, fmt.Errorf("tdx quote has non-zero SEAM_ATTRIBUTES 0x%x", seamAttrs)
	}
	tdAttrs := binary.LittleEndian.Uint64(env.Body[tdxAttributesOffset : tdxAttributesOffset+8])
	if tdAttrs&tdxAttributesDebug != 0 {
		return nil, errors.New("tdx quote has TDATTRIBUTES.DEBUG=1 bit set")
	}
	mrtd := env.Body[tdxMRTDStart:tdxMRTDEnd]
	if api.IsAllZeroBytes(mrtd) {
		return nil, errors.New("tdx quote has zero MRTD measurement")
	}
	rtmrs := env.Body[tdxRTMRStart:tdxRTMREnd]
	measuredTuple := TDXMeasuredTupleDigest(mrtd, rtmrs)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("tdx tuple_digest does not match hardware-measured MRTD/RTMR")
	}
	wantData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(env.Body[tdxReportDataStart:tdxReportDataEnd], wantData[:]) != 1 {
		return nil, errors.New("tdx REPORT_DATA does not bind nonce, tuple_digest, and hw_key_hash")
	}
	return &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:      "tdx",
		CapMask:     api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: slices.Clone(measuredTuple[:]),
		AttestedAt:  now.UTC(),
	}, nil
}

func verifyStructuredEnclaveEvidence(roots *x509.CertPool, family string, blob []byte, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	var env enclaveQuoteEnvelopeASN1
	rest, err := asn1.Unmarshal(blob, &env)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed %s attestation envelope: %w", family, err)
	}
	leaf, err := verifyCertChain(roots, env.CertChain, now)
	if err != nil {
		return nil, fmt.Errorf("%s certificate chain: %w", family, err)
	}
	if err := verifyHardwareSignature(leaf.PublicKey, env.Body, env.Sig); err != nil {
		return nil, fmt.Errorf("%s quote signature: %w", family, err)
	}
	var body enclaveQuoteBodyASN1
	bodyRest, err := asn1.Unmarshal(env.Body, &body)
	if err != nil || len(bodyRest) != 0 {
		return nil, fmt.Errorf("malformed %s structured quote body: %w", family, err)
	}
	if body.Family != family {
		return nil, fmt.Errorf("%s quote body family %q mismatch", family, body.Family)
	}
	if !body.DebugDisabled {
		return nil, fmt.Errorf("%s quote does not assert debug disabled", family)
	}
	wantData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(body.ReportData, wantData[:]) != 1 {
		return nil, fmt.Errorf("%s quote REPORT_DATA does not bind nonce, tuple_digest, and hw_key_hash", family)
	}
	if len(tupleDigest) > 0 && subtle.ConstantTimeCompare(body.TupleDigest, tupleDigest) != 1 {
		return nil, fmt.Errorf("%s quote tuple_digest mismatch", family)
	}
	return &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:      family,
		CapMask:     api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: tupleDigest,
		AttestedAt:  now.UTC(),
	}, nil
}

// BuildFIDO2HardwareEvidence creates a genuine X.509-signed FIDO2/WebAuthn
// HardwareEvidence message where batchSigner (representing a shared 100k-device
// factory batch cert) attests the unique per-credential public key hwPub.
func BuildFIDO2HardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	credID []byte,
	userVerified bool,
	batchCertChainDER [][]byte,
	batchSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	clientData, err := json.Marshal(fido2ClientData{
		Type:      "webauthn.create",
		Challenge: base64.RawURLEncoding.EncodeToString(bindingNonce),
		Origin:    "https://agentmesh.local",
	})
	if err != nil {
		return nil, zero, err
	}
	rpIDHash := sha256.Sum256([]byte("agentmesh.local"))
	flags := fido2FlagUP | fido2FlagAT
	if userVerified {
		flags |= fido2FlagUV
	}
	authData := make([]byte, 0, 39+len(credID)+sha256.Size)
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, 0, 0, 0, 1) // signCount=1
	var credLen [2]byte
	binary.BigEndian.PutUint16(credLen[:], uint16(len(credID)))
	authData = append(authData, credLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, hwKeyHash[:]...)

	cdHash := sha256.Sum256(clientData)
	signed := append(slices.Clone(authData), cdHash[:]...)
	sig, err := signHardwarePayload(batchSigner, signed)
	if err != nil {
		return nil, zero, err
	}
	attObj, err := asn1.Marshal(fido2AttestationASN1{
		AuthData:  authData,
		CertChain: batchCertChainDER,
		Sig:       sig,
	})
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		Evidence: &api.HardwareEvidence_Fido2{
			Fido2: &api.FIDO2Evidence{
				AttestationObject: attObj,
				ClientDataJson:    clientData,
				CredentialId:      slices.Clone(credID),
				UserVerified:      userVerified,
			},
		},
	}, hwKeyHash, nil
}

// BuildPIVHardwareEvidence creates a genuine X.509-signed PIV HardwareEvidence.
func BuildPIVHardwareEvidence(
	bindingNonce []byte,
	pivSigner stdcrypto.Signer,
	certChainDER [][]byte,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(pivSigner.Public())
	if err != nil {
		return nil, zero, err
	}
	sig, err := signHardwarePayload(pivSigner, PIVPopPayload(bindingNonce, hwKeyHash[:]))
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		Evidence: &api.HardwareEvidence_Piv{
			Piv: &api.PIVEvidence{
				CertChainDer:        certChainDER,
				PopSignature:        sig,
				PerDeviceUniqueCert: true,
			},
		},
	}, hwKeyHash, nil
}

// BuildTPM2HardwareEvidence creates a genuine TCG TPM 2.0 TPMS_ATTEST quote
// evidence bound to bindingNonce, hwSigner (certified by akSigner via
// TPM_ST_ATTEST_CERTIFY whenever distinct from akSigner), and non-resettable
// SHA-256 PCR values (0..15).
func BuildTPM2HardwareEvidence(
	bindingNonce []byte,
	hwSigner stdcrypto.Signer,
	pcrs map[uint8][sha256.Size]byte,
	ekCertChainDER [][]byte,
	akSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if hwSigner == nil || akSigner == nil {
		return nil, zero, errors.New("tpm2 hardware and attestation signers are required")
	}
	if len(pcrs) == 0 {
		return nil, zero, errors.New("tpm2 evidence requires at least one non-resettable PCR (0..15)")
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwSigner.Public())
	if err != nil {
		return nil, zero, err
	}
	indices := make([]int, 0, len(pcrs))
	for idx := range pcrs {
		if idx > 15 {
			return nil, zero, fmt.Errorf("tpm2 PCR index %d must be in non-resettable range 0..15", idx)
		}
		indices = append(indices, int(idx))
	}
	slices.Sort(indices)
	var bitmap [3]byte
	pcrHash := sha256.New()
	pcrEntries := make([]tpm2PCREntryASN1, 0, len(indices))
	for _, idx := range indices {
		bitmap[idx/8] |= 1 << (idx % 8)
		val := pcrs[uint8(idx)]
		pcrHash.Write(val[:])
		pcrEntries = append(pcrEntries, tpm2PCREntryASN1{Index: idx, Digest: slices.Clone(val[:])})
	}
	pcrDigest := pcrHash.Sum(nil)
	measuredTuple := TPM2MeasuredTupleDigest(indices, pcrDigest)
	pcrsCBOR, err := asn1.Marshal(pcrEntries)
	if err != nil {
		return nil, zero, err
	}

	extraData := TPMQuoteBindingDigest(bindingNonce, hwKeyHash[:], measuredTuple[:])
	var buf bytes.Buffer
	var u32 [4]byte
	var u16 [2]byte
	binary.BigEndian.PutUint32(u32[:], tpm2GeneratedMagic)
	buf.Write(u32[:])
	binary.BigEndian.PutUint16(u16[:], tpm2STAttestQuote)
	buf.Write(u16[:])
	// qualifiedSigner (empty)
	binary.BigEndian.PutUint16(u16[:], 0)
	buf.Write(u16[:])
	// extraData
	binary.BigEndian.PutUint16(u16[:], uint16(len(extraData)))
	buf.Write(u16[:])
	buf.Write(extraData)
	// clockInfo (17B) + firmwareVersion (8B)
	buf.Write(make([]byte, 17+8))
	// TPML_PCR_SELECTION: count=1, SHA256 (0x000b), sizeOfSelect=3, bitmap
	binary.BigEndian.PutUint32(u32[:], 1)
	buf.Write(u32[:])
	binary.BigEndian.PutUint16(u16[:], tpm2AlgSHA256)
	buf.Write(u16[:])
	buf.WriteByte(3)
	buf.Write(bitmap[:])
	// pcrDigest
	binary.BigEndian.PutUint16(u16[:], uint16(len(pcrDigest)))
	buf.Write(u16[:])
	buf.Write(pcrDigest)

	attestBytes := buf.Bytes()
	sig, err := signHardwarePayload(akSigner, attestBytes)
	if err != nil {
		return nil, zero, err
	}

	var akPubCertify []byte
	akHash, akAlg, _, akErr := api.ComputeHardwareKeyHashFromPublicKey(akSigner.Public())
	if akErr != nil || akHash != hwKeyHash || akAlg != alg {
		publicArea, err := marshalTPM2PublicArea(hwSigner.Public(), tpm2RequiredNonExportableAttrs)
		if err != nil {
			return nil, zero, err
		}
		pubAreaHash := sha256.Sum256(publicArea)
		certExtraData := TPM2CertifyExtraData(bindingNonce, hwKeyHash[:])
		var cbuf bytes.Buffer
		binary.BigEndian.PutUint32(u32[:], tpm2GeneratedMagic)
		cbuf.Write(u32[:])
		binary.BigEndian.PutUint16(u16[:], tpm2STAttestCertify)
		cbuf.Write(u16[:])
		binary.BigEndian.PutUint16(u16[:], 0) // qualifiedSigner
		cbuf.Write(u16[:])
		binary.BigEndian.PutUint16(u16[:], uint16(len(certExtraData)))
		cbuf.Write(u16[:])
		cbuf.Write(certExtraData)
		cbuf.Write(make([]byte, 17+8)) // clockInfo + firmwareVersion
		binary.BigEndian.PutUint16(u16[:], uint16(2+sha256.Size))
		cbuf.Write(u16[:])
		binary.BigEndian.PutUint16(u16[:], tpm2AlgSHA256)
		cbuf.Write(u16[:])
		cbuf.Write(pubAreaHash[:])
		binary.BigEndian.PutUint16(u16[:], 0) // qualifiedName
		cbuf.Write(u16[:])
		certifyAttest := cbuf.Bytes()
		certifySig, err := signHardwarePayload(akSigner, certifyAttest)
		if err != nil {
			return nil, zero, err
		}
		popSig, err := signHardwarePayload(hwSigner, TPMKeyCertifyPoPPayload(bindingNonce, hwKeyHash[:]))
		if err != nil {
			return nil, zero, err
		}
		akPubCertify, err = asn1.Marshal(tpm2KeyCertifyASN1{
			CertifyAttest: certifyAttest,
			CertifySig:    certifySig,
			KeyPoPSig:     popSig,
			PublicArea:    publicArea,
		})
		if err != nil {
			return nil, zero, err
		}
	}

	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(measuredTuple[:]),
		Evidence: &api.HardwareEvidence_Tpm2{
			Tpm2: &api.TPM2Evidence{
				AkPub:          akPubCertify,
				QuoteAttest:    attestBytes,
				QuoteSignature: sig,
				EkCertChain:    ekCertChainDER,
				PcrsCbor:       pcrsCBOR,
			},
		},
	}, hwKeyHash, nil
}

// BuildSEVSNPHardwareEvidence creates a signed AMD SEV-SNP ABI ATTESTATION_REPORT
// (VERSION=2 at 0x00, POLICY at 0x08, VMPL at 0x30, SIGNATURE_ALGO=1 at 0x34,
// REPORT_DATA at 0x50..0x90, MEASUREMENT at 0x90..0xC0). When vcekSigner is an
// ECDSA P-384 key it emits the genuine 512-byte little-endian raw (R,S) ABI
// signature (1184B total).
func BuildSEVSNPHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	measurement48 []byte,
	vmpl uint32,
	debugBit bool,
	vcekChainDER [][]byte,
	vcekSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(measurement48) != sevSNPMeasurementLen || api.IsAllZeroBytes(measurement48) {
		return nil, zero, fmt.Errorf("sev_snp measurement must be %d non-zero bytes", sevSNPMeasurementLen)
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := SEVSNPMeasuredTupleDigest(measurement48)
	body := make([]byte, sevSNPReportBodyLen)
	binary.LittleEndian.PutUint32(body[sevSNPVersionOffset:sevSNPVersionOffset+4], 2)
	var policy uint64
	if debugBit {
		policy |= sevSNPPolicyDebugBit
	}
	binary.LittleEndian.PutUint64(body[sevSNPPolicyOffset:sevSNPPolicyOffset+8], policy)
	binary.LittleEndian.PutUint32(body[sevSNPVMPLOffset:sevSNPVMPLOffset+4], vmpl)
	binary.LittleEndian.PutUint32(body[sevSNPSigAlgoOffset:sevSNPSigAlgoOffset+4], sevSNPSigAlgoECDSAP384)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	copy(body[sevSNPReportDataStart:sevSNPReportDataEnd], reportData[:])
	copy(body[sevSNPMeasurementStart:sevSNPMeasurementEnd], measurement48)

	var sig []byte
	if ecKey, ok := vcekSigner.(*ecdsa.PrivateKey); ok && ecKey.Curve == elliptic.P384() {
		digest := sha512.Sum384(body)
		rInt, sInt, err := ecdsa.Sign(rand.Reader, ecKey, digest[:])
		if err != nil {
			return nil, zero, err
		}
		rawSig := make([]byte, sevSNPRawSigLen)
		var rBE, sBE [72]byte
		rInt.FillBytes(rBE[:])
		sInt.FillBytes(sBE[:])
		copy(rawSig[0:72], reverseBytes(rBE[:]))
		copy(rawSig[72:144], reverseBytes(sBE[:]))
		sig = rawSig
	} else {
		sig, err = signHardwarePayload(vcekSigner, body)
		if err != nil {
			return nil, zero, err
		}
	}
	report := append(body, sig...)
	vmplCopy := vmpl
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence: &api.HardwareEvidence_SevSnp{
			SevSnp: &api.SEVSNPEvidence{
				AttestationReport: report,
				VcekCertChain:     vcekChainDER,
				Vmpl:              &vmplCopy,
			},
		},
	}, hwKeyHash, nil
}

// BuildTDXHardwareEvidence creates a signed Intel TDX HardwareEvidence quote
// using the fixed TD Report Body layout (SEAM_ATTRIBUTES=0 at 0x70,
// TD_ATTRIBUTES at 0x78, MRTD at 0x88..0xB8, RTMR[0..3] at 0x148..0x208,
// REPORT_DATA at 0x208..0x248).
func BuildTDXHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	mrtd48 []byte,
	rtmrs192 []byte,
	debugBit bool,
	splitL1Claim bool,
	certChainDER [][]byte,
	quoteSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(mrtd48) != tdxMRTDLen || api.IsAllZeroBytes(mrtd48) {
		return nil, zero, fmt.Errorf("tdx MRTD must be %d non-zero bytes", tdxMRTDLen)
	}
	rtmrBuf := make([]byte, tdxRTMRLen)
	if len(rtmrs192) != 0 {
		if len(rtmrs192) != tdxRTMRLen {
			return nil, zero, fmt.Errorf("tdx RTMR[0..3] must be empty or %d bytes", tdxRTMRLen)
		}
		copy(rtmrBuf, rtmrs192)
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := TDXMeasuredTupleDigest(mrtd48, rtmrBuf)
	body := make([]byte, tdxReportBodyMinLen)
	if debugBit {
		binary.LittleEndian.PutUint64(body[tdxAttributesOffset:tdxAttributesOffset+8], tdxAttributesDebug)
	}
	copy(body[tdxMRTDStart:tdxMRTDEnd], mrtd48)
	copy(body[tdxRTMRStart:tdxRTMREnd], rtmrBuf)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	copy(body[tdxReportDataStart:tdxReportDataEnd], reportData[:])
	sig, err := signHardwarePayload(quoteSigner, body)
	if err != nil {
		return nil, zero, err
	}
	envBytes, err := asn1.Marshal(enclaveQuoteEnvelopeASN1{
		Body:      body,
		CertChain: certChainDER,
		Sig:       sig,
	})
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence: &api.HardwareEvidence_Tdx{
			Tdx: &api.TDXEvidence{
				Quote:       envBytes,
				SplitL1Mode: splitL1Claim,
			},
		},
	}, hwKeyHash, nil
}

func bindingMatchesHardware(b *api.PolicyBinding, delegated bool, subjectHW, actorHW *identity.HardwarePosture) bool {
	if b == nil {
		return false
	}
	if b.MinHwTier == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED &&
		len(b.AllowedHwFamilies) == 0 &&
		len(b.AllowedTupleDigests) == 0 &&
		b.RequiredHwCaps == 0 {
		return true
	}
	if subjectHW == nil {
		return false
	}
	if delegated && actorHW == nil {
		return false
	}
	var actorTier api.HardwareTier
	effCaps := subjectHW.CapMask
	if delegated {
		actorTier = actorHW.Tier
		effCaps = subjectHW.CapMask & actorHW.CapMask
	}
	effRank := api.EffectiveHardwareRank(subjectHW.Tier, actorTier, api.HardwareTier_HARDWARE_TIER_UNSPECIFIED, delegated)
	if b.MinHwTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		if !api.HardwareTierMeetsMin(effRank, b.MinHwTier) {
			return false
		}
	}
	if len(b.AllowedHwFamilies) > 0 {
		if !slices.Contains(b.AllowedHwFamilies, subjectHW.Family) {
			return false
		}
	}
	if len(b.AllowedTupleDigests) > 0 {
		matched := false
		for _, allowed := range b.AllowedTupleDigests {
			if len(allowed) == sha256.Size && bytes.Equal(allowed, subjectHW.TupleDigest) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if b.RequiredHwCaps != 0 && !api.HardwareCapMaskSatisfies(effCaps, b.RequiredHwCaps) {
		return false
	}
	return true
}
