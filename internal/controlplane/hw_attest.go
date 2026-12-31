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
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	sevsnpabi "github.com/google/go-sev-guest/abi"
	sevsnppb "github.com/google/go-sev-guest/proto/sevsnp"
	sevsnpverify "github.com/google/go-sev-guest/verify"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/go-cose"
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

	// Optional 32-byte Intel TDX Quoting Enclave (TD_QE) MRSIGNER override for
	// offline verification. When empty, defaults to Intel's production TD_QE
	// MRSIGNER from Intel PCS Enclave Identity v2.
	ExpectedTDXQEMRSigner []byte

	// Optional go-sev-guest / go-tdx-guest verification overrides for full
	// AMD KDS (VCEK/VLEK OIDs + CRL) and Intel PCS (collateral + TCB + CRL)
	// verification. When nil, offline X.509 verification against
	// TrustedSEVSNPRoots / TrustedTDXRoots is enforced with zero network calls.
	// Callers providing SEVSNPVerifyOptions must explicitly populate TrustedRoots
	// (empty TrustedRoots fails closed rather than falling back to embedded roots).
	SEVSNPVerifyOptions *sevsnpverify.Options
	TDXVerifyOptions    *tdxverify.Options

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

var (
	hwCBOREncMode      cbor.EncMode
	hwCBORDecMode      cbor.DecMode
	hwCBOROuterDecMode cbor.DecMode

	// Official Intel production TDX Quoting Enclave (TD_QE) identity constants
	// from Intel PCS Enclave Identity v2 (id="TD_QE", isvprodid=2):
	//   MRSIGNER:       DC9E2A7C6F948F17474E34A7FC43ED030F7C1563F1BABDDF6340C82E0E54A8C5
	//   ATTRIBUTES:     11000000000000000000000000000000 (INITTED | PROVISIONKEY, DEBUG=0)
	//   ATTRIBUTESMASK: FBFFFFFFFFFFFFFF0000000000000000 (allows MODE64BIT=0/1; enforces DEBUG=0)
	intelTDQEMRSigner = [32]byte{
		0xdc, 0x9e, 0x2a, 0x7c, 0x6f, 0x94, 0x8f, 0x17,
		0x47, 0x4e, 0x34, 0xa7, 0xfc, 0x43, 0xed, 0x03,
		0x0f, 0x7c, 0x15, 0x63, 0xf1, 0xba, 0xbd, 0xdf,
		0x63, 0x40, 0xc8, 0x2e, 0x0e, 0x54, 0xa8, 0xc5,
	}
	intelTDQEAttributes     = [16]byte{0x11}
	intelTDQEAttributesMask = [16]byte{0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

func init() {
	var err error
	hwCBOREncMode, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("controlplane: init CBOR enc mode: %v", err))
	}
	hwCBORDecMode, err = cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		MaxNestedLevels:   16,
		MaxArrayElements:  1024,
		MaxMapPairs:       1024,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("controlplane: init CBOR dec mode: %v", err))
	}
	// Outer COSE_Sign1 pre-validation mode: enforces tight element/map/depth
	// caps before handing untrusted CBOR to veraison/go-cose (which uses
	// fxamacker/cbor defaults of 131,072 elements).
	hwCBOROuterDecMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxNestedLevels:  16,
		MaxArrayElements: 64,
		MaxMapPairs:      64,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("controlplane: init CBOR outer dec mode: %v", err))
	}
}

const (
	maxHardwareCertChainLen = 8
	maxHardwareCOSEBytes    = 64 * 1024
	maxHardwareTDXQuoteSize = 64 * 1024

	fido2FlagUP byte = 1 << 0
	fido2FlagUV byte = 1 << 2
	fido2FlagAT byte = 1 << 6
	fido2FlagED byte = 1 << 7

	// Intel TDX TD_ATTRIBUTES bits (Intel TDX Module v1.5 ABI Table 3.9):
	//   bit 0:  DEBUG (MUST be 0)
	//   bit 28: SEPT_VE_DISABLE (safe production TD setting)
	//   bit 29: MIGRATABLE (MUST be 0; prevents state export via Migration TD)
	//   bit 63: PERFMON (MUST be 0; prevents host performance-counter side channels)
	tdxAttributesDebug       uint64 = 1 << 0
	tdxAttributesSEPTVEDis   uint64 = 1 << 28
	tdxAttributesMigratable  uint64 = 1 << 29
	tdxAttributesPerfmon     uint64 = 1 << 63
	tdxAttributesAllowedMask        = tdxAttributesSEPTVEDis
	tdxRTMRLen                      = 4 * tdxabi.RtmrSize
	intelTDQEISVProdID       uint32 = 2

	nitroPCRDigestLen = 48
	nitroMaxClockSkew = 15 * time.Minute

	// Open Profile for DICE Mode values (1-byte bstr in claim -4670551).
	openDICEModeNormal byte = 1

	// COSE_Key key types & algorithms (RFC 9052 / RFC 8230).
	coseKeyTypeOKP int64 = 1
	coseKeyTypeEC2 int64 = 2
	coseKeyTypeRSA int64 = 3
)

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

// NitroMeasuredTupleDigest derives the canonical 32-byte execution tuple digest
// from AWS Nitro Enclave PCR0 (enclave image), PCR1 (kernel), and PCR2 (app).
func NitroMeasuredTupleDigest(pcr0, pcr1, pcr2 []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:nitro-measurement:v1\x00"))
	h.Write(pcr0)
	h.Write(pcr1)
	h.Write(pcr2)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// OpenDICEMeasuredTupleDigest derives the canonical 32-byte execution tuple
// digest from an Open Profile for DICE measured Code Hash claim (-4670545).
func OpenDICEMeasuredTupleDigest(codeHash []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("agentmesh:open-dice-measurement:v1\x00"))
	h.Write(codeHash)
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

// ExecTupleReportData computes the 64-byte SEV-SNP / TDX / Nitro / OpenDICE
// REPORT_DATA digest binding the quote to bindingNonce, tupleDigest, and hwKeyHash.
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
	return VerifyHardwareEvidenceWithConfigContext(ctx, cfg, ev, expectedNonce, now)
}

// VerifyHardwareEvidenceWithConfig verifies ev strictly against cfg's trust roots.
func VerifyHardwareEvidenceWithConfig(cfg HardwareAttestationConfig, ev *api.HardwareEvidence, expectedNonce []byte, now time.Time) (*identity.HardwarePosture, error) {
	return VerifyHardwareEvidenceWithConfigContext(context.Background(), cfg, ev, expectedNonce, now)
}

// VerifyHardwareEvidenceWithConfigContext verifies ev strictly against cfg's
// trust roots while propagating ctx to any configured collateral fetchers.
func VerifyHardwareEvidenceWithConfigContext(ctx context.Context, cfg HardwareAttestationConfig, ev *api.HardwareEvidence, expectedNonce []byte, now time.Time) (*identity.HardwarePosture, error) {
	if ctx == nil {
		ctx = context.Background()
	}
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
		return verifyFIDO2Evidence(cfg, kind.Fido2, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_Piv:
		return verifyPIVEB(cfg.TrustedPIVRoots, kind.Piv, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_MobileKey:
		return verifyMobileEvidence(cfg.TrustedMobileRoots, kind.MobileKey, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, now)
	case *api.HardwareEvidence_Tpm2:
		return verifyTPM2Evidence(cfg, kind.Tpm2, ev.GetHwKeyAlgorithm(), expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_SevSnp:
		return verifySEVSNPEvidence(ctx, cfg, kind.SevSnp, expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_Tdx:
		// Unsigned TDXEvidence.split_l1_mode is intentionally ignored; tier is
		// derived strictly from verified signed quote fields.
		return verifyTDXEvidence(ctx, cfg, kind.Tdx, expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_Nitro:
		return verifyNitroEvidence(cfg.TrustedNitroRoots, kind.Nitro, expectedNonce, hwKeyHash, tupleDigest, now)
	case *api.HardwareEvidence_OpenDice:
		return verifyOpenDICEEvidence(cfg.TrustedOpenDICERoots, kind.OpenDice, expectedNonce, hwKeyHash, tupleDigest, now)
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
	if len(chainDER) > maxHardwareCertChainLen {
		return nil, fmt.Errorf("certificate chain length %d exceeds maximum %d", len(chainDER), maxHardwareCertChainLen)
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

func validateHardwareRSAKey(k *rsa.PublicKey) error {
	if k == nil || k.N == nil {
		return errors.New("rsa public key is nil")
	}
	bits := k.N.BitLen()
	if bits < 2048 || bits > 4096 {
		return fmt.Errorf("rsa key size %d out of range [2048, 4096]", bits)
	}
	if k.E < 65537 || k.E%2 == 0 {
		return fmt.Errorf("rsa public exponent %d invalid", k.E)
	}
	return nil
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
		if err := validateHardwareRSAKey(k); err != nil {
			return fmt.Errorf("rsa hardware attestation key: %w", err)
		}
		digest := sha256.Sum256(msg)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: stdcrypto.SHA256}
		if err := rsa.VerifyPSS(k, stdcrypto.SHA256, digest[:], sig, opts); err != nil {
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
		if err := validateHardwareRSAKey(k); err != nil {
			return nil, err
		}
		digest := sha256.Sum256(msg)
		return signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       stdcrypto.SHA256,
		})
	default:
		return nil, fmt.Errorf("unsupported hardware signer key type %T", k)
	}
}

// --- COSE / CBOR helpers (veraison/go-cose + fxamacker/cbor/v2) ---

type coseEC2Key struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint,omitempty"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type coseOKPKey struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint,omitempty"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
}

type coseRSAKey struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint,omitempty"`
	N   []byte `cbor:"-1,keyasint"`
	E   []byte `cbor:"-2,keyasint"`
}

func coseAlgorithmForPublicKey(pub stdcrypto.PublicKey) (cose.Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return cose.AlgorithmES256, nil
		case elliptic.P384():
			return cose.AlgorithmES384, nil
		case elliptic.P521():
			return cose.AlgorithmES512, nil
		default:
			return 0, fmt.Errorf("unsupported COSE ECDSA curve %v", k.Curve)
		}
	case ed25519.PublicKey:
		return cose.AlgorithmEdDSA, nil
	case *rsa.PublicKey:
		if err := validateHardwareRSAKey(k); err != nil {
			return 0, fmt.Errorf("COSE RSA key: %w", err)
		}
		return cose.AlgorithmPS256, nil
	default:
		return 0, fmt.Errorf("unsupported COSE public key type %T", pub)
	}
}

func encodeCOSEPublicKey(pub stdcrypto.PublicKey) ([]byte, error) {
	if k, ok := pub.(*rsa.PublicKey); ok {
		if err := validateHardwareRSAKey(k); err != nil {
			return nil, fmt.Errorf("encode COSE_Key RSA: %w", err)
		}
		nBytes := make([]byte, (k.N.BitLen()+7)/8)
		k.N.FillBytes(nBytes)
		return hwCBOREncMode.Marshal(coseRSAKey{
			Kty: coseKeyTypeRSA,
			Alg: int64(cose.AlgorithmPS256),
			N:   nBytes,
			E:   big.NewInt(int64(k.E)).Bytes(),
		})
	}
	ck, err := cose.NewKeyFromPublic(pub)
	if err != nil {
		return nil, fmt.Errorf("encode COSE_Key: %w", err)
	}
	return ck.MarshalCBOR()
}

// decodeCOSEPublicKey decodes a COSE_Key CBOR map directly into strict typed
// structs via hwCBORDecMode (avoiding unchecked type assertions on untrusted
// inputs) and validates curve parameters, coordinate widths, on-curve point
// membership, and algorithm-to-key consistency.
func decodeCOSEPublicKey(raw []byte) (stdcrypto.PublicKey, error) {
	var hdr struct {
		Kty int64 `cbor:"1,keyasint"`
	}
	if err := hwCBORDecMode.Unmarshal(raw, &hdr); err != nil {
		return nil, fmt.Errorf("decode COSE_Key CBOR: %w", err)
	}
	switch hdr.Kty {
	case coseKeyTypeEC2:
		var ek coseEC2Key
		if err := hwCBORDecMode.Unmarshal(raw, &ek); err != nil {
			return nil, fmt.Errorf("decode COSE_Key EC2: %w", err)
		}
		var curve elliptic.Curve
		var coordLen int
		var wantAlg cose.Algorithm
		switch cose.Curve(ek.Crv) {
		case cose.CurveP256:
			curve, coordLen, wantAlg = elliptic.P256(), 32, cose.AlgorithmES256
		case cose.CurveP384:
			curve, coordLen, wantAlg = elliptic.P384(), 48, cose.AlgorithmES384
		case cose.CurveP521:
			curve, coordLen, wantAlg = elliptic.P521(), 66, cose.AlgorithmES512
		default:
			return nil, fmt.Errorf("COSE_Key EC2 unsupported curve %d", ek.Crv)
		}
		if ek.Alg != 0 && cose.Algorithm(ek.Alg) != wantAlg {
			return nil, fmt.Errorf("COSE_Key EC2 alg %d does not match curve %d", ek.Alg, ek.Crv)
		}
		if len(ek.X) != coordLen || len(ek.Y) != coordLen {
			return nil, fmt.Errorf("COSE_Key EC2 coordinate lengths (%d, %d) != %d", len(ek.X), len(ek.Y), coordLen)
		}
		uncomp := make([]byte, 1+2*coordLen)
		uncomp[0] = 0x04
		copy(uncomp[1:1+coordLen], ek.X)
		copy(uncomp[1+coordLen:], ek.Y)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncomp)
		if err != nil {
			return nil, fmt.Errorf("COSE_Key EC2 invalid point: %w", err)
		}
		if _, err := pub.ECDH(); err != nil {
			return nil, fmt.Errorf("COSE_Key EC2 point validation failed: %w", err)
		}
		return pub, nil

	case coseKeyTypeOKP:
		var okp coseOKPKey
		if err := hwCBORDecMode.Unmarshal(raw, &okp); err != nil {
			return nil, fmt.Errorf("decode COSE_Key OKP: %w", err)
		}
		if cose.Curve(okp.Crv) != cose.CurveEd25519 {
			return nil, fmt.Errorf("COSE_Key OKP unsupported curve %d", okp.Crv)
		}
		if okp.Alg != 0 && cose.Algorithm(okp.Alg) != cose.AlgorithmEdDSA {
			return nil, fmt.Errorf("COSE_Key OKP alg %d != EdDSA", okp.Alg)
		}
		if len(okp.X) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("COSE_Key OKP key length %d != %d", len(okp.X), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(slices.Clone(okp.X)), nil

	case coseKeyTypeRSA:
		var rk coseRSAKey
		if err := hwCBORDecMode.Unmarshal(raw, &rk); err != nil {
			return nil, fmt.Errorf("decode COSE_Key RSA: %w", err)
		}
		if rk.Alg != 0 && cose.Algorithm(rk.Alg) != cose.AlgorithmPS256 && cose.Algorithm(rk.Alg) != cose.AlgorithmRS256 {
			return nil, fmt.Errorf("COSE_Key RSA unsupported alg %d", rk.Alg)
		}
		if len(rk.N) == 0 || rk.N[0] == 0 || len(rk.E) == 0 || len(rk.E) > 4 || rk.E[0] == 0 {
			return nil, errors.New("COSE_Key RSA non-canonical modulus or exponent")
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(rk.N),
			E: int(new(big.Int).SetBytes(rk.E).Int64()),
		}
		if err := validateHardwareRSAKey(pub); err != nil {
			return nil, fmt.Errorf("COSE_Key RSA: %w", err)
		}
		return pub, nil

	default:
		return nil, fmt.Errorf("unsupported COSE_Key kty %d", hdr.Kty)
	}
}

// unmarshalCOSESign1 decodes either an RFC 9052 tagged COSE_Sign1 (#6.18) or
// an untagged 4-element COSE_Sign1 array (emitted by AWS Nitro NSM) after
// enforcing tight size and CBOR structure bounds.
func unmarshalCOSESign1(raw []byte) (*cose.Sign1Message, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty COSE_Sign1 document")
	}
	if len(raw) > maxHardwareCOSEBytes {
		return nil, fmt.Errorf("COSE_Sign1 document size %d exceeds maximum %d", len(raw), maxHardwareCOSEBytes)
	}
	if err := hwCBOROuterDecMode.Wellformed(raw); err != nil {
		return nil, fmt.Errorf("malformed COSE_Sign1 CBOR: %w", err)
	}
	// Pre-decode outer structure under tight element/map/depth limits before
	// invoking veraison/go-cose so an untrusted message cannot trigger large
	// allocations in protected/unprotected headers.
	var outer any
	if err := hwCBOROuterDecMode.Unmarshal(raw, &outer); err != nil {
		return nil, fmt.Errorf("COSE_Sign1 CBOR bounds check failed: %w", err)
	}
	if raw[0] == 0xd2 {
		var msg cose.Sign1Message
		if err := msg.UnmarshalCBOR(raw); err != nil {
			return nil, fmt.Errorf("decode tagged COSE_Sign1: %w", err)
		}
		return &msg, nil
	}
	if raw[0] == 0x84 {
		var u cose.UntaggedSign1Message
		if err := u.UnmarshalCBOR(raw); err != nil {
			return nil, fmt.Errorf("decode untagged COSE_Sign1: %w", err)
		}
		msg := cose.Sign1Message(u)
		return &msg, nil
	}
	return nil, errors.New("invalid COSE_Sign1 CBOR prefix")
}

// verifyCOSESign1 enforces strict protected-header algorithm pinning against
// leaf.PublicKey, rejects critical headers outside allowedCrit, and verifies
// the COSE_Sign1 signature via veraison/go-cose.
func verifyCOSESign1(msg *cose.Sign1Message, leaf *x509.Certificate, allowedCrit ...int64) error {
	if _, hasUnprotAlg := msg.Headers.Unprotected[cose.HeaderLabelAlgorithm]; hasUnprotAlg {
		return errors.New("COSE_Sign1 algorithm header must be protected")
	}
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return fmt.Errorf("COSE_Sign1 protected algorithm header: %w", err)
	}
	crit, err := msg.Headers.Protected.Critical()
	if err != nil {
		return fmt.Errorf("COSE_Sign1 critical headers: %w", err)
	}
	for _, label := range crit {
		lblInt, ok := label.(int64)
		if !ok || !slices.Contains(allowedCrit, lblInt) {
			return fmt.Errorf("COSE_Sign1 contains unsupported critical header %v", label)
		}
	}
	wantAlg, err := coseAlgorithmForPublicKey(leaf.PublicKey)
	if err != nil {
		return err
	}
	if alg != wantAlg {
		return fmt.Errorf("COSE_Sign1 protected alg %v does not match leaf certificate key algorithm %v", alg, wantAlg)
	}
	verifier, err := cose.NewVerifier(alg, leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("create COSE verifier: %w", err)
	}
	if err := msg.Verify(nil, verifier); err != nil {
		return fmt.Errorf("COSE_Sign1 signature verification failed: %w", err)
	}
	return nil
}

// extractCOSEX5Chain extracts DER X.509 certificates from COSE header parameter
// 33 (x5chain, RFC 9360), rejecting ambiguous placement in both header buckets
// and capping chain length to maxHardwareCertChainLen.
func extractCOSEX5Chain(headers cose.Headers) ([][]byte, error) {
	protVal, inProt := headers.Protected[cose.HeaderLabelX5Chain]
	unprotVal, inUnprot := headers.Unprotected[cose.HeaderLabelX5Chain]
	if inProt && inUnprot {
		return nil, errors.New("COSE x5chain present in both protected and unprotected headers")
	}
	var raw any
	switch {
	case inProt:
		raw = protVal
	case inUnprot:
		raw = unprotVal
	default:
		return nil, errors.New("COSE x5chain header missing")
	}
	switch v := raw.(type) {
	case []byte:
		if len(v) == 0 {
			return nil, errors.New("COSE x5chain contains empty certificate")
		}
		return [][]byte{v}, nil
	case []any:
		if len(v) == 0 {
			return nil, errors.New("COSE x5chain array is empty")
		}
		if len(v) > maxHardwareCertChainLen {
			return nil, fmt.Errorf("COSE x5chain length %d exceeds maximum %d", len(v), maxHardwareCertChainLen)
		}
		chain := make([][]byte, 0, len(v))
		for i, elem := range v {
			der, ok := elem.([]byte)
			if !ok || len(der) == 0 {
				return nil, fmt.Errorf("COSE x5chain[%d] is not a non-empty DER byte string", i)
			}
			chain = append(chain, der)
		}
		return chain, nil
	default:
		return nil, fmt.Errorf("COSE x5chain has unexpected type %T", raw)
	}
}

// --- FIDO2 / WebAuthn packed CBOR attestation ---

type webAuthnAttestationObject struct {
	Fmt      string                `cbor:"fmt"`
	AuthData []byte                `cbor:"authData"`
	AttStmt  webAuthnPackedAttStmt `cbor:"attStmt"`
}

type webAuthnPackedAttStmt struct {
	Alg int64    `cbor:"alg"`
	Sig []byte   `cbor:"sig"`
	X5C [][]byte `cbor:"x5c"`
}

type fido2ClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin,omitempty"`
}

func verifyFIDO2Evidence(cfg HardwareAttestationConfig, f *api.FIDO2Evidence, hwKeyAlg string, expectedNonce []byte, hwKeyHash [sha256.Size]byte, now time.Time) (*identity.HardwarePosture, error) {
	if f == nil {
		return nil, errors.New("missing fido2 evidence")
	}
	if cfg.TrustedFIDO2Roots == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	if len(f.GetCredentialId()) == 0 {
		return nil, errors.New("fido2 credential_id is required")
	}
	var att webAuthnAttestationObject
	if err := hwCBORDecMode.Unmarshal(f.GetAttestationObject(), &att); err != nil {
		return nil, fmt.Errorf("malformed fido2 CBOR attestation_object: %w", err)
	}
	if att.Fmt != "packed" {
		return nil, fmt.Errorf("unsupported fido2 attestation format %q (want packed)", att.Fmt)
	}
	batchLeaf, err := verifyCertChain(cfg.TrustedFIDO2Roots, att.AttStmt.X5C, now)
	if err != nil {
		return nil, fmt.Errorf("fido2 batch certificate chain: %w", err)
	}
	wantAlg, err := coseAlgorithmForPublicKey(batchLeaf.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("fido2 batch key algorithm: %w", err)
	}
	if cose.Algorithm(att.AttStmt.Alg) != wantAlg {
		return nil, fmt.Errorf("fido2 attStmt.alg %d does not match batch certificate key algorithm %d", att.AttStmt.Alg, wantAlg)
	}

	// Verify the hardware attestation signature BEFORE parsing clientDataJSON
	// and authData/COSE_Key so unauthenticated inputs cannot reach inner parsers.
	clientDataHash := sha256.Sum256(f.GetClientDataJson())
	signedData := append(slices.Clone(att.AuthData), clientDataHash[:]...)
	if err := verifyHardwareSignature(batchLeaf.PublicKey, signedData, att.AttStmt.Sig); err != nil {
		return nil, fmt.Errorf("fido2 attestation signature: %w", err)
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

	// W3C WebAuthn authData layout:
	//   rpIdHash[32] || flags[1] || signCount[4] || aaguid[16] || credIdLen[2] || credId || credentialPublicKey(COSE_Key)
	const fixedAuthDataHeader = 32 + 1 + 4 + 16 + 2
	if len(att.AuthData) <= fixedAuthDataHeader {
		return nil, errors.New("fido2 authData truncated")
	}
	rpIDHash := att.AuthData[:32]
	if api.IsAllZeroBytes(rpIDHash) {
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
	if flags&fido2FlagED != 0 {
		return nil, errors.New("fido2 unsupported authenticator extension data (ED) flag set")
	}
	if f.GetUserVerified() && flags&fido2FlagUV == 0 {
		return nil, errors.New("fido2 user_verified claimed without UV flag in authData")
	}
	credLen := int(binary.BigEndian.Uint16(att.AuthData[53:55]))
	if credLen == 0 || fixedAuthDataHeader+credLen >= len(att.AuthData) {
		return nil, errors.New("fido2 authData credential_id length invalid")
	}
	if !bytes.Equal(att.AuthData[55:55+credLen], f.GetCredentialId()) {
		return nil, errors.New("fido2 authData credential_id mismatch")
	}
	credPub, err := decodeCOSEPublicKey(att.AuthData[55+credLen:])
	if err != nil {
		return nil, fmt.Errorf("fido2 authData credentialPublicKey: %w", err)
	}
	attestedKeyHash, attestedAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(credPub)
	if err != nil {
		return nil, fmt.Errorf("fido2 credentialPublicKey hash: %w", err)
	}
	if attestedAlg != hwKeyAlg || subtle.ConstantTimeCompare(attestedKeyHash[:], hwKeyHash[:]) != 1 {
		return nil, errors.New("fido2 authData does not bind unique hw_public_key")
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

// --- PIV & Mobile Hardware Key Attestation ---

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

// --- TPM 2.0 (google/go-tpm/tpm2 + fxamacker/cbor/v2) ---

type tpm2KeyCertifyBundle struct {
	CertifyAttest []byte `cbor:"certify_attest"`
	CertifySig    []byte `cbor:"certify_sig"`
	KeyPoPSig     []byte `cbor:"key_pop_sig"`
	PublicArea    []byte `cbor:"public_area"`
}

// tpm2MarshalSafe calls tpm2.Marshal with panic recovery so untrusted
// partially-unmarshaled TPM structs can never crash the control plane.
func tpm2MarshalSafe(v tpm2.Marshallable) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = fmt.Errorf("tpm2 marshal panic: %v", r)
		}
	}()
	return tpm2.Marshal(v), nil
}

// parseTPM2QuoteAttest parses a TCG TPM 2.0 TPMS_ATTEST structure for
// TPM_ST_ATTEST_QUOTE via google/go-tpm/tpm2, requiring a single canonical
// SHA-256 TPMS_PCR_SELECTION over non-resettable PCRs (0..15) so the TPM
// hashes PCRs in strictly ascending numeric order (preventing multi-selection
// permutation attacks), and rejecting trailing bytes or resettable PCRs (>= 16).
func parseTPM2QuoteAttest(raw []byte) (extraData []byte, pcrDigest []byte, selectedPCRs []int, err error) {
	att, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tpm2 unmarshal quote TPMS_ATTEST: %w", err)
	}
	if att.Magic != tpm2.TPMGeneratedValue {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_ATTEST invalid magic 0x%08x", att.Magic)
	}
	if att.Type != tpm2.TPMSTAttestQuote {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_ATTEST type 0x%04x is not TPM_ST_ATTEST_QUOTE", att.Type)
	}
	quote, err := att.Attested.Quote()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tpm2 extract TPMS_QUOTE_INFO: %w", err)
	}
	canonical, err := tpm2MarshalSafe(att)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, nil, errors.New("tpm2 quote TPMS_ATTEST has non-canonical encoding or trailing bytes")
	}
	sels := quote.PCRSelect.PCRSelections
	// Per TCG TPM 2.0 Part 3 §18.4, TPM2_Quote hashes PCRs in TPML_PCR_SELECTION
	// list order. Requiring exactly one SHA-256 selection guarantees strictly
	// ascending bit order (0..15) and prevents index-permutation collisions.
	if len(sels) != 1 {
		return nil, nil, nil, fmt.Errorf("tpm2 TPML_PCR_SELECTION count %d must be exactly 1", len(sels))
	}
	sel := sels[0]
	if sel.Hash != tpm2.TPMAlgSHA256 {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_PCR_SELECTION hash algorithm 0x%04x != SHA-256", sel.Hash)
	}
	if len(sel.PCRSelect) < 3 || len(sel.PCRSelect) > 4 {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_PCR_SELECTION sizeOfSelect %d must be 3 or 4", len(sel.PCRSelect))
	}
	for bIdx := 2; bIdx < len(sel.PCRSelect); bIdx++ {
		if sel.PCRSelect[bIdx] != 0 {
			return nil, nil, nil, errors.New("tpm2 quote selects resettable debug/locality PCRs (>= 16)")
		}
	}
	for bIdx := 0; bIdx < 2; bIdx++ {
		for bit := 0; bit < 8; bit++ {
			if sel.PCRSelect[bIdx]&(1<<bit) != 0 {
				selectedPCRs = append(selectedPCRs, bIdx*8+bit)
			}
		}
	}
	if len(selectedPCRs) == 0 {
		return nil, nil, nil, errors.New("tpm2 quote selects zero non-resettable SHA-256 PCRs (0..15)")
	}
	if len(quote.PCRDigest.Buffer) != sha256.Size {
		return nil, nil, nil, fmt.Errorf("tpm2 TPMS_QUOTE_INFO pcrDigest length %d != %d", len(quote.PCRDigest.Buffer), sha256.Size)
	}
	return att.ExtraData.Buffer, quote.PCRDigest.Buffer, selectedPCRs, nil
}

// parseTPM2CertifyAttest parses a TCG TPM 2.0 TPMS_ATTEST structure for
// TPM_ST_ATTEST_CERTIFY via google/go-tpm/tpm2, returning (extraData, name, err).
func parseTPM2CertifyAttest(raw []byte) (extraData []byte, certifiedName []byte, err error) {
	att, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil {
		return nil, nil, fmt.Errorf("tpm2 unmarshal certify TPMS_ATTEST: %w", err)
	}
	if att.Magic != tpm2.TPMGeneratedValue {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST invalid magic")
	}
	if att.Type != tpm2.TPMSTAttestCertify {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST is not TPM_ST_ATTEST_CERTIFY")
	}
	certInfo, err := att.Attested.Certify()
	if err != nil {
		return nil, nil, fmt.Errorf("tpm2 extract TPMS_CERTIFY_INFO: %w", err)
	}
	canonical, err := tpm2MarshalSafe(att)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, errors.New("tpm2 certify TPMS_ATTEST has non-canonical encoding or trailing bytes")
	}
	if len(att.ExtraData.Buffer) != sha256.Size {
		return nil, nil, errors.New("tpm2 certify extraData must be 32 bytes")
	}
	if len(certInfo.Name.Buffer) != 2+sha256.Size ||
		tpm2.TPMAlgID(binary.BigEndian.Uint16(certInfo.Name.Buffer[:2])) != tpm2.TPMAlgSHA256 {
		return nil, nil, errors.New("tpm2 certify name must be SHA-256 TPM2B_NAME")
	}
	return att.ExtraData.Buffer, certInfo.Name.Buffer, nil
}

// parseTPM2PublicArea parses a TCG TPM 2.0 TPMT_PUBLIC area via
// google/go-tpm/tpm2, enforces zero trailing bytes, validates cryptographic
// parameters (ECC point on curve, RSA key size/exponent), and returns the
// parsed public key, TPMA_OBJECT attributes, and computed SHA-256 TPM2B_NAME.
func parseTPM2PublicArea(raw []byte) (stdcrypto.PublicKey, tpm2.TPMAObject, []byte, error) {
	pubArea, err := tpm2.Unmarshal[tpm2.TPMTPublic](raw)
	if err != nil {
		return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 unmarshal TPMT_PUBLIC: %w", err)
	}
	if pubArea.NameAlg != tpm2.TPMAlgSHA256 {
		return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC nameAlg 0x%04x must be SHA-256", pubArea.NameAlg)
	}
	pub, err := tpm2.Pub(*pubArea)
	if err != nil {
		return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC key: %w", err)
	}
	canonical, err := tpm2MarshalSafe(pubArea)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, tpm2.TPMAObject{}, nil, errors.New("tpm2 TPMT_PUBLIC has non-canonical encoding or trailing bytes")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		pt, err := pubArea.Unique.ECC()
		if err != nil {
			return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC ECC point: %w", err)
		}
		coordLen := (k.Curve.Params().BitSize + 7) / 8
		if len(pt.X.Buffer) == 0 || len(pt.X.Buffer) > coordLen || len(pt.Y.Buffer) == 0 || len(pt.Y.Buffer) > coordLen {
			return nil, tpm2.TPMAObject{}, nil, errors.New("tpm2 TPMT_PUBLIC ECC coordinate length invalid")
		}
		if _, err := k.ECDH(); err != nil {
			return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC ECC point not on curve: %w", err)
		}
	case *rsa.PublicKey:
		parms, err := pubArea.Parameters.RSADetail()
		if err != nil {
			return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC RSA parms: %w", err)
		}
		if err := validateHardwareRSAKey(k); err != nil || k.N.BitLen() != int(parms.KeyBits) {
			return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC RSA key invalid (bits=%d, keyBits=%d)", k.N.BitLen(), parms.KeyBits)
		}
	default:
		return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported key type %T", pub)
	}
	objName, err := tpm2.ObjectName(pubArea)
	if err != nil {
		return nil, tpm2.TPMAObject{}, nil, fmt.Errorf("tpm2 compute ObjectName: %w", err)
	}
	return pub, pubArea.ObjectAttributes, objName.Buffer, nil
}

func verifyTPM2PCRValues(pcrsRaw []byte, selectedPCRs []int, wantPCRDigest []byte) error {
	if len(pcrsRaw) == 0 {
		return errors.New("tpm2 pcrs_cbor is required to verify quoted PCR values")
	}
	var pcrMap map[uint8][]byte
	if err := hwCBORDecMode.Unmarshal(pcrsRaw, &pcrMap); err != nil {
		return fmt.Errorf("malformed tpm2 pcrs_cbor: %w", err)
	}
	if len(pcrMap) != len(selectedPCRs) {
		return fmt.Errorf("tpm2 pcrs_cbor entry count %d != quoted PCR count %d", len(pcrMap), len(selectedPCRs))
	}
	h := sha256.New()
	nonZero := false
	for _, idx := range selectedPCRs {
		digest, ok := pcrMap[uint8(idx)]
		if !ok {
			return fmt.Errorf("tpm2 pcrs_cbor missing quoted PCR %d", idx)
		}
		if len(digest) != sha256.Size {
			return fmt.Errorf("tpm2 pcrs_cbor PCR %d digest length %d != %d", idx, len(digest), sha256.Size)
		}
		if !api.IsAllZeroBytes(digest) {
			nonZero = true
		}
		h.Write(digest)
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

func verifyTPM2Evidence(cfg HardwareAttestationConfig, t *api.TPM2Evidence, hwKeyAlg string, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if t == nil {
		return nil, errors.New("missing tpm2 evidence")
	}
	leaf, err := verifyCertChain(cfg.TrustedTPMRoots, t.GetEkCertChain(), now)
	if err != nil {
		return nil, fmt.Errorf("tpm2 certificate chain: %w", err)
	}
	if err := verifyHardwareSignature(leaf.PublicKey, t.GetQuoteAttest(), t.GetQuoteSignature()); err != nil {
		return nil, fmt.Errorf("tpm2 quote_signature: %w", err)
	}
	extraData, pcrDigest, selectedPCRs, err := parseTPM2QuoteAttest(t.GetQuoteAttest())
	if err != nil {
		return nil, err
	}
	wantBinding := TPMQuoteBindingDigest(expectedNonce, hwKeyHash[:], tupleDigest)
	if subtle.ConstantTimeCompare(extraData, wantBinding) != 1 {
		return nil, errors.New("tpm2 TPMS_ATTEST.extraData does not match expected nonce and hw_key_hash")
	}
	if err := verifyTPM2PCRValues(t.GetPcrsCbor(), selectedPCRs, pcrDigest); err != nil {
		return nil, err
	}

	// Verify hw_public_key is non-exportable and owned by this TPM: either the
	// certified TPM leaf key IS hw_public_key, or ak_pub carries a CBOR-encoded
	// TPM2_Certify bundle signed by leaf.PublicKey whose TPMS_CERTIFY_INFO.name
	// matches tpm2.ObjectName(TPMT_PUBLIC) with FixedTPM|FixedParent|SensitiveDataOrigin.
	leafHash, leafAlg, _, leafErr := api.ComputeHardwareKeyHashFromPublicKey(leaf.PublicKey)
	if leafErr != nil || leafHash != hwKeyHash || leafAlg != hwKeyAlg {
		if len(t.GetAkPub()) == 0 {
			return nil, errors.New("tpm2 hw_public_key differs from certified TPM leaf key and lacks TPM2_Certify attestation")
		}
		var certBundle tpm2KeyCertifyBundle
		if err := hwCBORDecMode.Unmarshal(t.GetAkPub(), &certBundle); err != nil {
			return nil, fmt.Errorf("malformed tpm2 CBOR key certification bundle: %w", err)
		}
		if len(certBundle.PublicArea) == 0 {
			return nil, errors.New("tpm2 key certification bundle missing TPMT_PUBLIC public_area")
		}
		if err := verifyHardwareSignature(leaf.PublicKey, certBundle.CertifyAttest, certBundle.CertifySig); err != nil {
			return nil, fmt.Errorf("tpm2 key certification signature: %w", err)
		}
		certExtraData, certifiedName, err := parseTPM2CertifyAttest(certBundle.CertifyAttest)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(certExtraData, TPM2CertifyExtraData(expectedNonce, hwKeyHash[:])) != 1 {
			return nil, errors.New("tpm2 TPM2_Certify extraData does not bind expected nonce and hw_key_hash")
		}
		hwPub, attrs, computedName, err := parseTPM2PublicArea(certBundle.PublicArea)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(computedName, certifiedName) != 1 {
			return nil, errors.New("tpm2 TPM2_Certify name does not match ObjectName(TPMT_PUBLIC)")
		}
		if !attrs.FixedTPM || !attrs.FixedParent || !attrs.SensitiveDataOrigin {
			return nil, errors.New("tpm2 certified TPMT_PUBLIC lacks FixedTPM|FixedParent|SensitiveDataOrigin attributes")
		}
		pubHash, pubAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
		if err != nil {
			return nil, fmt.Errorf("tpm2 certified TPMT_PUBLIC public key: %w", err)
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

// --- AMD SEV-SNP (google/go-sev-guest) ---

func verifySEVSNPEvidence(ctx context.Context, cfg HardwareAttestationConfig, sev *api.SEVSNPEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if sev == nil {
		return nil, errors.New("missing sev_snp evidence")
	}
	if cfg.TrustedSEVSNPRoots == nil && cfg.SEVSNPVerifyOptions == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	report := sev.GetAttestationReport()
	if len(report) != sevsnpabi.ReportSize {
		return nil, fmt.Errorf("sev_snp attestation_report length %d != %d", len(report), sevsnpabi.ReportSize)
	}
	parsed, err := sevsnpabi.ReportToProto(report)
	if err != nil {
		return nil, fmt.Errorf("malformed sev_snp attestation_report: %w", err)
	}
	if parsed.GetVersion() < sevsnpabi.MinSupportedReportVersion {
		return nil, fmt.Errorf("sev_snp report version %d < %d", parsed.GetVersion(), sevsnpabi.MinSupportedReportVersion)
	}
	if parsed.GetSignatureAlgo() != sevsnpabi.SignEcdsaP384Sha384 {
		return nil, fmt.Errorf("sev_snp report signature_algo %d != %d (ECDSA P-384)", parsed.GetSignatureAlgo(), sevsnpabi.SignEcdsaP384Sha384)
	}
	signerInfo, err := sevsnpabi.ParseSignerInfo(parsed.GetSignerInfo())
	if err != nil {
		return nil, fmt.Errorf("sev_snp signer_info: %w", err)
	}
	if signerInfo.SigningKey == sevsnpabi.NoneReportSigner {
		return nil, errors.New("sev_snp report is unsigned (signing_key=None)")
	}

	if cfg.SEVSNPVerifyOptions != nil {
		certs := sev.GetVcekCertChain()
		if len(certs) == 0 {
			return nil, errors.New("sev_snp certificate chain is empty")
		}
		if len(certs) > maxHardwareCertChainLen {
			return nil, fmt.Errorf("sev_snp certificate chain length %d exceeds maximum %d", len(certs), maxHardwareCertChainLen)
		}
		copied := *cfg.SEVSNPVerifyOptions
		if len(copied.TrustedRoots) == 0 {
			return nil, errors.New("sev_snp verify options must specify non-empty TrustedRoots")
		}
		if !copied.DisableCertFetching && copied.Getter == nil {
			return nil, errors.New("sev_snp verify options with cert fetching enabled must supply a bounded HTTPS Getter")
		}
		if copied.Now.IsZero() {
			copied.Now = now
		}
		chain := &sevsnppb.CertificateChain{}
		switch signerInfo.SigningKey {
		case sevsnpabi.VcekReportSigner:
			chain.VcekCert = certs[0]
		case sevsnpabi.VlekReportSigner:
			chain.VlekCert = certs[0]
		default:
			return nil, fmt.Errorf("sev_snp unsupported signing key %v", signerInfo.SigningKey)
		}
		if len(certs) > 1 {
			chain.AskCert = certs[1]
		}
		if len(certs) > 2 {
			chain.ArkCert = certs[2]
		}
		if err := sevsnpverify.SnpAttestationContext(ctx, &sevsnppb.Attestation{
			Report:           parsed,
			CertificateChain: chain,
		}, &copied); err != nil {
			return nil, fmt.Errorf("sev_snp attestation verification: %w", err)
		}
	} else {
		vcek, err := verifyCertChain(cfg.TrustedSEVSNPRoots, sev.GetVcekCertChain(), now)
		if err != nil {
			return nil, fmt.Errorf("sev_snp VCEK chain: %w", err)
		}
		ecPub, ok := vcek.PublicKey.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P384() {
			return nil, errors.New("sev_snp VCEK certificate public key must be ECDSA P-384")
		}
		if err := sevsnpverify.SnpReportSignature(report, vcek); err != nil {
			return nil, fmt.Errorf("sev_snp report signature: %w", err)
		}
	}

	policy, err := sevsnpabi.ParseSnpPolicy(parsed.GetPolicy())
	if err != nil {
		return nil, fmt.Errorf("sev_snp guest policy: %w", err)
	}
	if policy.Debug {
		return nil, errors.New("sev_snp report has DEBUG=1 bit set")
	}
	if policy.MigrateMA {
		return nil, errors.New("sev_snp report has MIGRATE_MA=1 bit set")
	}
	reportVMPL := parsed.GetVmpl()
	if reportVMPL > 3 {
		return nil, fmt.Errorf("sev_snp report vmpl %d out of range 0..3", reportVMPL)
	}
	if sev.Vmpl != nil && *sev.Vmpl != reportVMPL {
		return nil, fmt.Errorf("sev_snp declared vmpl %d disagrees with signed report vmpl %d", *sev.Vmpl, reportVMPL)
	}
	measurement := parsed.GetMeasurement()
	if api.IsAllZeroBytes(measurement) {
		return nil, errors.New("sev_snp report has zero MEASUREMENT")
	}
	measuredTuple := SEVSNPMeasuredTupleDigest(measurement)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("sev_snp tuple_digest does not match hardware-measured MEASUREMENT")
	}
	wantReportData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(parsed.GetReportData(), wantReportData[:]) != 1 {
		return nil, errors.New("sev_snp REPORT_DATA does not bind nonce, tuple_digest, and hw_key_hash")
	}

	tier := api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE
	caps := api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable
	// Standard single-VM SEV-SNP guests boot at VMPL 0 by default, so cap
	// SEV-SNP at TIER_2_SINGLE_ENCLAVE unless the PSP-measured launch digest
	// matches an explicit operator allowlist of split-enclave VMPL 0 images.
	if reportVMPL == 0 && len(tupleDigest) == sha256.Size && digestInAllowlist(cfg.TrustedSEVSNPSplitEnclaveTuples, measuredTuple[:]) {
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

// --- Intel TDX Quote v4 (google/go-tdx-guest) ---

func tdxQuoteToProtoSafe(raw []byte) (parsed any, err error) {
	if len(raw) == 0 || len(raw) > maxHardwareTDXQuoteSize {
		return nil, fmt.Errorf("tdx quote size %d out of range [1, %d]", len(raw), maxHardwareTDXQuoteSize)
	}
	defer func() {
		if r := recover(); r != nil {
			parsed = nil
			err = fmt.Errorf("tdx quote parse panic: %v", r)
		}
	}()
	return tdxabi.QuoteToProto(raw)
}

// verifyTDXOfflineQEAndSEAM enforces Intel TD_QE enclave identity and Intel
// production TDX SEAM signer checks when offline verification runs without
// Intel PCS collateral. On Intel Flexible Launch Control (FLC) hosts, skipping
// QE_REPORT identity allows a malicious host OS to launch a rogue SGX enclave
// with PROVISION_KEY and forge arbitrary TDQuoteBody claims.
func verifyTDXOfflineQEAndSEAM(cfg HardwareAttestationConfig, quoteV4 *tdxpb.QuoteV4) error {
	body := quoteV4.GetTdQuoteBody()
	if !api.IsAllZeroBytes(body.GetMrSignerSeam()) {
		return errors.New("tdx quote has non-zero MRSIGNERSEAM (expected Intel production TDX SEAM module)")
	}
	qeReport := quoteV4.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()
	if qeReport == nil {
		return errors.New("tdx quote missing QE_REPORT")
	}
	if qeReport.GetMiscSelect() != 0 {
		return fmt.Errorf("tdx QE_REPORT has non-zero MISCSELECT 0x%x", qeReport.GetMiscSelect())
	}
	if qeReport.GetIsvProdId() != intelTDQEISVProdID {
		return fmt.Errorf("tdx QE_REPORT ISVPRODID %d != %d (TD_QE)", qeReport.GetIsvProdId(), intelTDQEISVProdID)
	}
	attrs := qeReport.GetAttributes()
	if len(attrs) != len(intelTDQEAttributes) {
		return fmt.Errorf("tdx QE_REPORT ATTRIBUTES length %d != %d", len(attrs), len(intelTDQEAttributes))
	}
	var masked [16]byte
	for i := range masked {
		masked[i] = attrs[i] & intelTDQEAttributesMask[i]
	}
	if subtle.ConstantTimeCompare(masked[:], intelTDQEAttributes[:]) != 1 {
		return fmt.Errorf("tdx QE_REPORT ATTRIBUTES %x failed TD_QE mask check (DEBUG must be 0, INITTED|PROVISIONKEY required)", attrs)
	}
	wantMRSigner := intelTDQEMRSigner[:]
	if len(cfg.ExpectedTDXQEMRSigner) > 0 {
		if len(cfg.ExpectedTDXQEMRSigner) != len(intelTDQEMRSigner) {
			return fmt.Errorf("configured ExpectedTDXQEMRSigner length %d != %d", len(cfg.ExpectedTDXQEMRSigner), len(intelTDQEMRSigner))
		}
		wantMRSigner = cfg.ExpectedTDXQEMRSigner
	}
	if subtle.ConstantTimeCompare(qeReport.GetMrSigner(), wantMRSigner) != 1 {
		return errors.New("tdx QE_REPORT MRSIGNER does not match expected Intel TD_QE signer")
	}
	return nil
}

// verifyTDXEvidence parses and verifies a genuine Intel TDX DCAP Quote v4
// binary blob via google/go-tdx-guest/abi and google/go-tdx-guest/verify.
// Unsigned client fields (TDXEvidence.split_l1_mode) are ignored and TDX is
// capped at HARDWARE_TIER_2_SINGLE_ENCLAVE until signed L1/L2 split-enclave
// attributes are standardized and verified.
func verifyTDXEvidence(ctx context.Context, cfg HardwareAttestationConfig, tdx *api.TDXEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if tdx == nil {
		return nil, errors.New("missing tdx evidence")
	}
	if cfg.TrustedTDXRoots == nil && cfg.TDXVerifyOptions == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	parsedAny, err := tdxQuoteToProtoSafe(tdx.GetQuote())
	if err != nil {
		return nil, fmt.Errorf("malformed tdx quote: %w", err)
	}
	quoteV4, ok := parsedAny.(*tdxpb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("unsupported tdx quote type %T", parsedAny)
	}
	if len(quoteV4.GetExtraBytes()) != 0 {
		return nil, errors.New("tdx quote has unexpected trailing bytes")
	}
	// Reject CA-marked or non-signing certificates submitted as the PCK leaf.
	pckPEM := quoteV4.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()
	if block, _ := pem.Decode(pckPEM); block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("tdx quote PCK leaf PEM block missing")
	} else if leafCert, parseErr := x509.ParseCertificate(block.Bytes); parseErr != nil {
		return nil, fmt.Errorf("parse tdx PCK leaf certificate: %w", parseErr)
	} else if leafCert.IsCA {
		return nil, errors.New("tdx PCK leaf certificate must not be a CA")
	} else if leafCert.KeyUsage != 0 && leafCert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("tdx PCK leaf certificate lacks digitalSignature key usage")
	}

	timeSet := &tdxverify.TimeSet{
		PckCertChain: now,
		TcbInfo:      now,
		QeIdentity:   now,
		PckCrl:       now,
		RootCaCrl:    now,
	}
	opts := &tdxverify.Options{
		TrustedRoots: cfg.TrustedTDXRoots,
		Now:          timeSet,
	}
	if cfg.TDXVerifyOptions != nil {
		copied := *cfg.TDXVerifyOptions
		if copied.TrustedRoots == nil {
			copied.TrustedRoots = cfg.TrustedTDXRoots
		}
		if copied.Now == nil {
			copied.Now = timeSet
		}
		if copied.GetCollateral && copied.Getter == nil {
			return nil, errors.New("tdx verify options with GetCollateral enabled must supply a bounded HTTPS Getter")
		}
		opts = &copied
	}
	if opts.TrustedRoots == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	if err := tdxverify.TdxQuoteContext(ctx, quoteV4, opts); err != nil {
		return nil, fmt.Errorf("tdx quote verification: %w", err)
	}
	// When running offline without PCS collateral, explicitly enforce Intel
	// TD_QE enclave identity and production SEAM signer checks.
	if !opts.GetCollateral {
		if err := verifyTDXOfflineQEAndSEAM(cfg, quoteV4); err != nil {
			return nil, err
		}
	}

	body := quoteV4.GetTdQuoteBody()
	if seamAttrs := binary.LittleEndian.Uint64(body.GetSeamAttributes()); seamAttrs != 0 {
		return nil, fmt.Errorf("tdx quote has non-zero SEAM_ATTRIBUTES 0x%x", seamAttrs)
	}
	tdAttrs := binary.LittleEndian.Uint64(body.GetTdAttributes())
	if tdAttrs&tdxAttributesDebug != 0 {
		return nil, errors.New("tdx quote has TDATTRIBUTES.DEBUG=1 bit set")
	}
	if tdAttrs&tdxAttributesMigratable != 0 {
		return nil, errors.New("tdx quote has TDATTRIBUTES.MIGRATABLE=1 bit set")
	}
	if tdAttrs&tdxAttributesPerfmon != 0 {
		return nil, errors.New("tdx quote has TDATTRIBUTES.PERFMON=1 bit set")
	}
	if tdAttrs&^tdxAttributesAllowedMask != 0 {
		return nil, fmt.Errorf("tdx quote has disallowed TDATTRIBUTES bits 0x%x", tdAttrs&^tdxAttributesAllowedMask)
	}
	mrtd := body.GetMrTd()
	if api.IsAllZeroBytes(mrtd) {
		return nil, errors.New("tdx quote has zero MRTD measurement")
	}
	rtmrs := make([]byte, 0, tdxRTMRLen)
	for _, r := range body.GetRtmrs() {
		rtmrs = append(rtmrs, r...)
	}
	measuredTuple := TDXMeasuredTupleDigest(mrtd, rtmrs)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("tdx tuple_digest does not match hardware-measured MRTD/RTMR")
	}
	wantData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(body.GetReportData(), wantData[:]) != 1 {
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

// --- AWS Nitro Enclaves & OpenDICE (veraison/go-cose + fxamacker/cbor/v2) ---

type nitroAttestationDoc struct {
	ModuleID    string          `cbor:"module_id"`
	Timestamp   uint64          `cbor:"timestamp"`
	Digest      string          `cbor:"digest"`
	PCRs        map[uint][]byte `cbor:"pcrs"`
	Certificate []byte          `cbor:"certificate"`
	CABundle    [][]byte        `cbor:"cabundle"`
	PublicKey   []byte          `cbor:"public_key,omitempty"`
	UserData    []byte          `cbor:"user_data,omitempty"`
	Nonce       []byte          `cbor:"nonce,omitempty"`
}

func verifyNitroEvidence(roots *x509.CertPool, nitro *api.NitroEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if nitro == nil {
		return nil, errors.New("missing nitro evidence")
	}
	if roots == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	msg, err := unmarshalCOSESign1(nitro.GetCoseSign1Doc())
	if err != nil {
		return nil, fmt.Errorf("nitro COSE_Sign1: %w", err)
	}
	var doc nitroAttestationDoc
	if err := hwCBORDecMode.Unmarshal(msg.Payload, &doc); err != nil {
		return nil, fmt.Errorf("malformed nitro CBOR attestation document: %w", err)
	}
	if len(doc.Certificate) == 0 {
		return nil, errors.New("nitro attestation document missing leaf certificate")
	}
	chainDER := append([][]byte{doc.Certificate}, doc.CABundle...)
	leaf, err := verifyCertChain(roots, chainDER, now)
	if err != nil {
		return nil, fmt.Errorf("nitro certificate chain: %w", err)
	}
	if err := verifyCOSESign1(msg, leaf, cose.HeaderLabelAlgorithm); err != nil {
		return nil, fmt.Errorf("nitro %w", err)
	}
	if strings.TrimSpace(doc.ModuleID) == "" {
		return nil, errors.New("nitro attestation document missing module_id")
	}
	if doc.Digest != "SHA384" {
		return nil, fmt.Errorf("nitro attestation digest %q != SHA384", doc.Digest)
	}
	if doc.Timestamp == 0 {
		return nil, errors.New("nitro attestation document missing timestamp")
	}
	docTime := time.UnixMilli(int64(doc.Timestamp)).UTC()
	if docTime.Before(leaf.NotBefore) || docTime.After(leaf.NotAfter) {
		return nil, fmt.Errorf("nitro attestation timestamp %s outside leaf certificate validity", docTime.Format(time.RFC3339))
	}
	if delta := docTime.Sub(now); delta > nitroMaxClockSkew || delta < -nitroMaxClockSkew {
		return nil, fmt.Errorf("nitro attestation timestamp %s exceeds %s skew from %s", docTime.Format(time.RFC3339), nitroMaxClockSkew, now.UTC().Format(time.RFC3339))
	}
	// AWS Nitro sets PCR0/PCR1/PCR2 to all zeros when launched in --debug-mode.
	pcr0, pcr1, pcr2 := doc.PCRs[0], doc.PCRs[1], doc.PCRs[2]
	if len(pcr0) != nitroPCRDigestLen || len(pcr1) != nitroPCRDigestLen || len(pcr2) != nitroPCRDigestLen {
		return nil, errors.New("nitro attestation PCR0..PCR2 must each be 48 bytes (SHA-384)")
	}
	if api.IsAllZeroBytes(pcr0) || api.IsAllZeroBytes(pcr1) || api.IsAllZeroBytes(pcr2) {
		return nil, errors.New("nitro enclave debug mode detected (PCR0, PCR1, or PCR2 is all zeros)")
	}
	if subtle.ConstantTimeCompare(doc.Nonce, expectedNonce) != 1 {
		return nil, errors.New("nitro attestation nonce mismatch")
	}
	measuredTuple := NitroMeasuredTupleDigest(pcr0, pcr1, pcr2)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("nitro tuple_digest does not match hardware-measured PCR0..PCR2")
	}
	wantReportData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(doc.UserData, wantReportData[:]) != 1 {
		return nil, errors.New("nitro user_data does not bind nonce, tuple_digest, and hw_key_hash")
	}
	return &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:      "nitro",
		CapMask:     api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: slices.Clone(measuredTuple[:]),
		AttestedAt:  now.UTC(),
	}, nil
}

// openDICEPayload models AgentMesh's OpenDICE CWT profile:
//   - -4670545: Code Hash (32, 48, or 64 non-zero digest bytes)
//   - -4670548: AgentMesh challenge/report-data binding (64-byte ExecTupleReportData
//     carried in the OpenDICE Configuration Input slot)
//   - -4670551: Open Profile for DICE Mode (1-byte bstr; MUST be 0x01 Normal)
type openDICEPayload struct {
	CodeHash   []byte `cbor:"-4670545,keyasint"`
	ReportData []byte `cbor:"-4670548,keyasint"`
	Mode       []byte `cbor:"-4670551,keyasint"`
}

func validOpenDICECodeHashLen(n int) bool {
	return n == sha256.Size || n == sha512.Size384 || n == sha512.Size
}

func verifyOpenDICEEvidence(roots *x509.CertPool, od *api.OpenDICEEvidence, expectedNonce []byte, hwKeyHash [sha256.Size]byte, tupleDigest []byte, now time.Time) (*identity.HardwarePosture, error) {
	if od == nil {
		return nil, errors.New("missing open_dice evidence")
	}
	if roots == nil {
		return nil, errors.New("no trusted hardware attestation roots configured")
	}
	msg, err := unmarshalCOSESign1(od.GetBccCbor())
	if err != nil {
		return nil, fmt.Errorf("open_dice COSE_Sign1: %w", err)
	}
	chainDER, err := extractCOSEX5Chain(msg.Headers)
	if err != nil {
		return nil, fmt.Errorf("open_dice %w", err)
	}
	leaf, err := verifyCertChain(roots, chainDER, now)
	if err != nil {
		return nil, fmt.Errorf("open_dice certificate chain: %w", err)
	}
	if err := verifyCOSESign1(msg, leaf, cose.HeaderLabelAlgorithm, cose.HeaderLabelX5Chain); err != nil {
		return nil, fmt.Errorf("open_dice %w", err)
	}
	var payload openDICEPayload
	if err := hwCBORDecMode.Unmarshal(msg.Payload, &payload); err != nil {
		return nil, fmt.Errorf("malformed open_dice CBOR CWT payload: %w", err)
	}
	if len(payload.Mode) != 1 || payload.Mode[0] != openDICEModeNormal {
		return nil, fmt.Errorf("open_dice mode %x is not Normal (0x01)", payload.Mode)
	}
	if !validOpenDICECodeHashLen(len(payload.CodeHash)) || api.IsAllZeroBytes(payload.CodeHash) {
		return nil, errors.New("open_dice code_hash must be 32, 48, or 64 non-zero bytes")
	}
	measuredTuple := OpenDICEMeasuredTupleDigest(payload.CodeHash)
	if len(tupleDigest) == sha256.Size && subtle.ConstantTimeCompare(tupleDigest, measuredTuple[:]) != 1 {
		return nil, errors.New("open_dice tuple_digest does not match measured code_hash")
	}
	wantReportData := ExecTupleReportData(expectedNonce, tupleDigest, hwKeyHash[:])
	if subtle.ConstantTimeCompare(payload.ReportData, wantReportData[:]) != 1 {
		return nil, errors.New("open_dice report_data does not bind nonce, tuple_digest, and hw_key_hash")
	}
	return &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:      "open_dice",
		CapMask:     api.HWCapMeasuredVsockVerity | api.HWCapHWKeyNonExportable,
		HWKeyHash:   slices.Clone(hwKeyHash[:]),
		TupleDigest: slices.Clone(measuredTuple[:]),
		AttestedAt:  now.UTC(),
	}, nil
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
