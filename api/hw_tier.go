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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

// Permanent numeric ranks for HardwareTier spaced by 10 so future silicon
// tiers never renumber existing policies. Lower rank = stronger hardware
// assurance.
const (
	HardwareRankSiliconInterlock int64 = 0
	HardwareRankSplitEnclave     int64 = 10
	HardwareRankSingleEnclave    int64 = 20
	HardwareRankHWRootedHost     int64 = 30
	HardwareRankSoftwareOnly     int64 = 40
)

// Canonical Datalog string names for HardwareTier facts.
const (
	HardwareTierNameSiliconInterlock = "tier_0_silicon_interlock"
	HardwareTierNameSplitEnclave     = "tier_1_split_enclave"
	HardwareTierNameSingleEnclave    = "tier_2_single_enclave"
	HardwareTierNameHWRootedHost     = "tier_3_hw_rooted_host"
	HardwareTierNameSoftwareOnly     = "tier_4_software_only"
)

// HardwareTierRank maps a HardwareTier proto enum to its permanent monotonic
// Datalog rank. HARDWARE_TIER_UNSPECIFIED and unknown enum values fail closed
// to HardwareRankSoftwareOnly (40).
func HardwareTierRank(t HardwareTier) int64 {
	switch t {
	case HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK:
		return HardwareRankSiliconInterlock
	case HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE:
		return HardwareRankSplitEnclave
	case HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE:
		return HardwareRankSingleEnclave
	case HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST:
		return HardwareRankHWRootedHost
	case HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY:
		return HardwareRankSoftwareOnly
	default:
		return HardwareRankSoftwareOnly
	}
}

// HardwareTierName returns the canonical Datalog tier name for t, failing
// closed to tier_4_software_only when unset or unknown.
func HardwareTierName(t HardwareTier) string {
	switch t {
	case HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK:
		return HardwareTierNameSiliconInterlock
	case HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE:
		return HardwareTierNameSplitEnclave
	case HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE:
		return HardwareTierNameSingleEnclave
	case HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST:
		return HardwareTierNameHWRootedHost
	case HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY:
		return HardwareTierNameSoftwareOnly
	default:
		return HardwareTierNameSoftwareOnly
	}
}

// HardwareTierFromRank maps a Datalog rank back to its canonical HardwareTier.
// Returns an error for unrecognized ranks rather than silently rounding.
func HardwareTierFromRank(rank int64) (HardwareTier, error) {
	switch rank {
	case HardwareRankSiliconInterlock:
		return HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, nil
	case HardwareRankSplitEnclave:
		return HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, nil
	case HardwareRankSingleEnclave:
		return HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE, nil
	case HardwareRankHWRootedHost:
		return HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, nil
	case HardwareRankSoftwareOnly:
		return HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, nil
	default:
		return HardwareTier_HARDWARE_TIER_UNSPECIFIED, fmt.Errorf("unknown hardware tier rank %d", rank)
	}
}

// ValidateHardwareTier checks that t is a known enum value (including
// UNSPECIFIED for policy fields where unset means no hardware floor).
func ValidateHardwareTier(t HardwareTier) error {
	switch t {
	case HardwareTier_HARDWARE_TIER_UNSPECIFIED,
		HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK,
		HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY:
		return nil
	default:
		return fmt.Errorf("invalid hardware tier value %d", int32(t))
	}
}

// HardwareTierMeetsMin reports whether actualRank satisfies a policy
// min_hw_tier floor. HARDWARE_TIER_UNSPECIFIED means unconstrained; unknown
// enum values and unknown actualRank values fail closed (false).
func HardwareTierMeetsMin(actualRank int64, minTier HardwareTier) bool {
	if _, err := HardwareTierFromRank(actualRank); err != nil {
		return false
	}
	if minTier == HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		return true
	}
	if err := ValidateHardwareTier(minTier); err != nil {
		return false
	}
	return actualRank <= HardwareTierRank(minTier)
}

// EffectiveHardwareRank computes the weakest-link lattice meet (maximum rank =
// weakest assurance) across a subject/workload tier, optional carrying actor
// tier, and optional dynamic auditor downgrade floor.
func EffectiveHardwareRank(subjectTier, actorTier, auditorFloor HardwareTier, delegated bool) int64 {
	eff := HardwareTierRank(subjectTier)
	if delegated {
		if actorRank := HardwareTierRank(actorTier); actorRank > eff {
			eff = actorRank
		}
	}
	if auditorFloor != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		if floorRank := HardwareTierRank(auditorFloor); floorRank > eff {
			eff = floorRank
		}
	}
	return eff
}

// Orthogonal hardware capability bits carried in uint64 hw_cap_mask and
// Block-0 hw_cap("<name>") facts.
const (
	HWCapNICTaintInterlock   uint64 = 1 << 0
	HWCapHWCloneGen          uint64 = 1 << 1
	HWCapDDRopImmuneSRAM     uint64 = 1 << 2
	HWCapROTEpochCtr         uint64 = 1 << 3
	HWCapROTBiscuit3P        uint64 = 1 << 4
	HWCapFLRASIDScrub        uint64 = 1 << 5
	HWCapSplitRingEnclave    uint64 = 1 << 6
	HWCapMeasuredVsockVerity uint64 = 1 << 7
	HWCapHWKeyNonExportable  uint64 = 1 << 8
	HWCapUPUVHumanPresence   uint64 = 1 << 9
	HWCapKnownBitsMask       uint64 = (1 << 10) - 1
)

type hwCapSpec struct {
	bit  uint64
	name string
}

var hwCapSpecs = []hwCapSpec{
	{HWCapNICTaintInterlock, "nic_taint_interlock"},
	{HWCapHWCloneGen, "hw_clone_gen"},
	{HWCapDDRopImmuneSRAM, "ddrop_immune_sram"},
	{HWCapROTEpochCtr, "rot_epoch_ctr"},
	{HWCapROTBiscuit3P, "rot_biscuit_3p"},
	{HWCapFLRASIDScrub, "flr_asid_scrub"},
	{HWCapSplitRingEnclave, "split_ring_enclave"},
	{HWCapMeasuredVsockVerity, "measured_vsock_dmverity"},
	{HWCapHWKeyNonExportable, "hw_key_non_exportable"},
	{HWCapUPUVHumanPresence, "up_uv_human_presence"},
}

// ValidateHardwareCapMask rejects reserved/unknown capability bits fail-closed.
func ValidateHardwareCapMask(mask uint64) error {
	if mask&^HWCapKnownBitsMask != 0 {
		return fmt.Errorf("hardware capability mask 0x%x sets unknown reserved bits", mask)
	}
	return nil
}

// HardwareCapNames returns the canonical deterministic list of hw_cap names
// set in mask. Returns an error if unknown bits are set.
func HardwareCapNames(mask uint64) ([]string, error) {
	if err := ValidateHardwareCapMask(mask); err != nil {
		return nil, err
	}
	var names []string
	for _, s := range hwCapSpecs {
		if mask&s.bit != 0 {
			names = append(names, s.name)
		}
	}
	return names, nil
}

// HardwareCapBitFromName maps a canonical hw_cap fact name to its bitmask.
func HardwareCapBitFromName(name string) (uint64, error) {
	for _, s := range hwCapSpecs {
		if s.name == name {
			return s.bit, nil
		}
	}
	return 0, fmt.Errorf("unknown hardware capability %q", name)
}

// HardwareCapMaskSatisfies reports whether actual carries every bit in
// required, failing closed if either mask sets unknown reserved bits.
func HardwareCapMaskSatisfies(actual, required uint64) bool {
	if (actual|required)&^HWCapKnownBitsMask != 0 {
		return false
	}
	return (actual & required) == required
}

// Canonical hardware key algorithm identifiers used in hw_key_hash derivation.
const (
	HWKeyAlgSecp256r1 = "secp256r1"
	HWKeyAlgEd25519   = "ed25519"
	HWKeyAlgRSA       = "rsa"

	hwKeyHashDomainPrefix = "agentmesh:hwkey:v1:"
	maxRSASPKIDERBytes    = 2048
	minRSABits            = 2048
	maxRSABits            = 8192
)

var (
	// ed25519SmallOrderY holds the 7 encodings of the y-coordinates of the 8
	// edwards25519 small-order points (orders 1, 2, 4, 8) including the
	// non-reduced encodings p and p+1.
	ed25519SmallOrderY = [...][32]byte{
		{},     // 0, order 4
		{0x01}, // 1, order 1
		{ // order 8
			0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
			0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
		},
		{ // order 8
			0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
			0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
		},
		{ // p-1, order 2
			0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
		{ // p
			0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
		{ // p+1
			0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
	}

	ed25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	ed25519D = func() *big.Int {
		num := new(big.Int).Mod(big.NewInt(-121665), ed25519P)
		denInv := new(big.Int).ModInverse(big.NewInt(121666), ed25519P)
		return new(big.Int).Mod(new(big.Int).Mul(num, denInv), ed25519P)
	}()
)

func isEd25519SmallOrder(point []byte) bool {
	if len(point) != ed25519.PublicKeySize {
		return false
	}
	var y [32]byte
	copy(y[:], point)
	y[31] &= 0x7f
	for i := range ed25519SmallOrderY {
		if y == ed25519SmallOrderY[i] {
			return true
		}
	}
	return false
}

// validateEd25519PublicKey enforces RFC 8032 canonical encoding (y < 2^255-19),
// rejects small-order points, and verifies the point lies on edwards25519 so
// two distinct byte representations of the same key can never yield different
// hw_key_hash revocation digests.
func validateEd25519PublicKey(pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("ed25519 public key must be 32 bytes (got %d bytes)", len(pub))
	}
	if isEd25519SmallOrder(pub) {
		return fmt.Errorf("ed25519 public key is a small-order point")
	}
	var yBE [32]byte
	for i := range 32 {
		yBE[i] = pub[31-i]
	}
	signBit := yBE[0] >> 7
	yBE[0] &= 0x7f
	y := new(big.Int).SetBytes(yBE[:])
	if y.Cmp(ed25519P) >= 0 {
		return fmt.Errorf("ed25519 public key has non-canonical y >= 2^255-19")
	}
	one := big.NewInt(1)
	yy := new(big.Int).Mod(new(big.Int).Mul(y, y), ed25519P)
	u := new(big.Int).Mod(new(big.Int).Sub(yy, one), ed25519P)
	v := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(ed25519D, yy), one), ed25519P)
	vInv := new(big.Int).ModInverse(v, ed25519P)
	if vInv == nil {
		return fmt.Errorf("ed25519 public key is not on curve")
	}
	x2 := new(big.Int).Mod(new(big.Int).Mul(u, vInv), ed25519P)
	x := new(big.Int).ModSqrt(x2, ed25519P)
	if x == nil || (x.Sign() == 0 && signBit == 1) {
		return fmt.Errorf("ed25519 public key is not a canonical point on curve")
	}
	return nil
}

func validateRSAPublicKey(k *rsa.PublicKey) error {
	if k == nil || k.N == nil || k.N.Sign() <= 0 {
		return fmt.Errorf("rsa public key modulus must be positive")
	}
	if k.N.Bit(0) == 0 {
		return fmt.Errorf("rsa public key modulus must be odd")
	}
	bits := k.N.BitLen()
	if bits < minRSABits || bits > maxRSABits {
		return fmt.Errorf("rsa public key size %d bits out of range [%d, %d]", bits, minRSABits, maxRSABits)
	}
	if k.E < 3 || k.E%2 == 0 || k.E > (1<<31)-1 {
		return fmt.Errorf("rsa public key exponent %d is invalid (must be odd in [3, 2^31-1])", k.E)
	}
	return nil
}

// ComputeHardwareKeyHash computes the canonical 32-byte revocation and binding
// digest SHA-256("agentmesh:hwkey:v1:" || alg || ":" || canonical_pubkey_bytes).
//
// This digest MUST always hash the unique non-exportable hardware public key
// (PK_hw) and NEVER a shared FIDO2/WebAuthn factory batch attestation
// certificate. Every algorithm enforces canonical key encoding so an attacker
// holding a revoked key cannot produce an alternate encoding with a different
// digest.
func ComputeHardwareKeyHash(alg string, canonicalPub []byte) ([32]byte, error) {
	var zero [32]byte
	switch alg {
	case HWKeyAlgSecp256r1:
		if len(canonicalPub) != 33 || (canonicalPub[0] != 0x02 && canonicalPub[0] != 0x03) {
			return zero, fmt.Errorf("secp256r1 public key must be a 33-byte SEC1 compressed point (got %d bytes)", len(canonicalPub))
		}
		x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), canonicalPub)
		if x == nil {
			return zero, fmt.Errorf("invalid secp256r1 compressed public key")
		}
	case HWKeyAlgEd25519:
		if err := validateEd25519PublicKey(canonicalPub); err != nil {
			return zero, err
		}
	case HWKeyAlgRSA:
		if len(canonicalPub) == 0 || len(canonicalPub) > maxRSASPKIDERBytes {
			return zero, fmt.Errorf("rsa public key SPKI DER length %d out of range [1, %d]", len(canonicalPub), maxRSASPKIDERBytes)
		}
		pub, err := x509.ParsePKIXPublicKey(canonicalPub)
		if err != nil {
			return zero, fmt.Errorf("invalid rsa public key SPKI DER: %w", err)
		}
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return zero, fmt.Errorf("rsa SPKI DER decoded as %T, not *rsa.PublicKey", pub)
		}
		if err := validateRSAPublicKey(rsaPub); err != nil {
			return zero, err
		}
		reencoded, err := x509.MarshalPKIXPublicKey(rsaPub)
		if err != nil {
			return zero, fmt.Errorf("re-marshal rsa public key: %w", err)
		}
		if !bytes.Equal(canonicalPub, reencoded) {
			return zero, fmt.Errorf("rsa public key SPKI DER is not canonically encoded")
		}
	default:
		return zero, fmt.Errorf("unsupported hardware key algorithm %q", alg)
	}

	h := sha256.New()
	h.Write([]byte(hwKeyHashDomainPrefix))
	h.Write([]byte(alg))
	h.Write([]byte{':'})
	h.Write(canonicalPub)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// ComputeHardwareKeyHashFromPublicKey canonicalizes a Go crypto.PublicKey
// (P-256 *ecdsa.PublicKey, ed25519.PublicKey, or 2048..8192-bit *rsa.PublicKey)
// and returns (hash, algorithm, canonicalBytes, err).
func ComputeHardwareKeyHashFromPublicKey(pub crypto.PublicKey) ([32]byte, string, []byte, error) {
	var zero [32]byte
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		canonical, err := ECVRFEncodePublicKey(k)
		if err != nil {
			return zero, "", nil, fmt.Errorf("ecdsa hardware key must be a valid P-256 public key: %w", err)
		}
		sum, err := ComputeHardwareKeyHash(HWKeyAlgSecp256r1, canonical)
		return sum, HWKeyAlgSecp256r1, canonical, err
	case ed25519.PublicKey:
		canonical := slices.Clone(k)
		sum, err := ComputeHardwareKeyHash(HWKeyAlgEd25519, canonical)
		return sum, HWKeyAlgEd25519, canonical, err
	case *rsa.PublicKey:
		if err := validateRSAPublicKey(k); err != nil {
			return zero, "", nil, err
		}
		canonical, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return zero, "", nil, fmt.Errorf("marshal rsa public key: %w", err)
		}
		sum, err := ComputeHardwareKeyHash(HWKeyAlgRSA, canonical)
		return sum, HWKeyAlgRSA, canonical, err
	default:
		return zero, "", nil, fmt.Errorf("unsupported hardware public key type %T", pub)
	}
}

// RootKeyClass occupies bits [31:28] of pb.Biscuit.RootKeyId.
type RootKeyClass uint8

const (
	RootKeyClassTier0BFTRoot       RootKeyClass = 0x0
	RootKeyClassTier1WorkloadCell  RootKeyClass = 0x1 // Workloads AND cohort-blinded stealth decoys
	RootKeyClassTier1PartitionCell RootKeyClass = 0x2 // Valid ONLY with active PartitionSubEpochCert
	RootKeyClassTier1CanaryTrap    RootKeyClass = 0x3 // Overt honey-credential trap only
)

// RootKeyIDParts holds the decoded components of a unified 32-bit RootKeyId:
//   - bits [31:28]: key_class (0x0..0x3; 0x4..0xF reserved/invalid)
//   - bits [27:12]: root_epoch (0..65535; callers must verify quorumEpoch <= 65535)
//   - bits [11:0]:  slot_id (1..4095; 0 is strictly invalid so unset proto3 uint32 fails closed)
type RootKeyIDParts struct {
	Class     RootKeyClass
	RootEpoch uint16
	SlotID    uint16
}

const (
	maxRootKeySlotID = 0x0FFF
)

// EncodeRootKeyID packs (class, rootEpoch, slotID) into a canonical uint32
// RootKeyId, rejecting reserved classes and slotID == 0.
func EncodeRootKeyID(class RootKeyClass, rootEpoch uint16, slotID uint16) (uint32, error) {
	if class > RootKeyClassTier1CanaryTrap {
		return 0, fmt.Errorf("reserved root key class 0x%x", uint8(class))
	}
	if slotID == 0 || slotID > maxRootKeySlotID {
		return 0, fmt.Errorf("root key slot_id %d out of range [1, %d]", slotID, maxRootKeySlotID)
	}
	return (uint32(class) << 28) | (uint32(rootEpoch) << 12) | uint32(slotID), nil
}

// DecodeRootKeyID unpacks and validates a canonical uint32 RootKeyId.
// Unset proto3 value 0 always fails closed because slot_id == 0 is invalid.
func DecodeRootKeyID(id uint32) (RootKeyIDParts, error) {
	class := RootKeyClass((id >> 28) & 0x0F)
	if class > RootKeyClassTier1CanaryTrap {
		return RootKeyIDParts{}, fmt.Errorf("root key id 0x%08x has reserved class 0x%x", id, uint8(class))
	}
	slotID := uint16(id & maxRootKeySlotID)
	if slotID == 0 {
		return RootKeyIDParts{}, fmt.Errorf("root key id 0x%08x has invalid slot_id 0", id)
	}
	rootEpoch := uint16((id >> 12) & 0xFFFF)
	return RootKeyIDParts{
		Class:     class,
		RootEpoch: rootEpoch,
		SlotID:    slotID,
	}, nil
}

// IsTier0RootKeyID reports whether id is a valid Tier-0 BFT root key ID.
func IsTier0RootKeyID(id uint32) bool {
	parts, err := DecodeRootKeyID(id)
	return err == nil && parts.Class == RootKeyClassTier0BFTRoot
}

// IsWorkloadCellRootKeyID reports whether id is a valid Tier-1 workload/stealth-decoy cell ID.
func IsWorkloadCellRootKeyID(id uint32) bool {
	parts, err := DecodeRootKeyID(id)
	return err == nil && parts.Class == RootKeyClassTier1WorkloadCell
}

// IsPartitionCellRootKeyID reports whether id is a valid Tier-1 partition contingency cell ID
// (which MUST only be admitted alongside a verified active PartitionSubEpochCert).
func IsPartitionCellRootKeyID(id uint32) bool {
	parts, err := DecodeRootKeyID(id)
	return err == nil && parts.Class == RootKeyClassTier1PartitionCell
}

// IsCanaryTrapRootKeyID reports whether id is a valid Tier-1 overt honey-credential trap ID.
func IsCanaryTrapRootKeyID(id uint32) bool {
	parts, err := DecodeRootKeyID(id)
	return err == nil && parts.Class == RootKeyClassTier1CanaryTrap
}

// ValidateLabelKeyNotReserved rejects reserved hardware and mesh-internal
// label key namespaces (including separator lookalikes and leading separators)
// so node-declared labels can never masquerade as cryptographic hardware or
// mesh authority facts.
func ValidateLabelKeyNotReserved(key string) error {
	if err := ValidateLabelKey(key); err != nil {
		return err
	}
	trimmed := strings.TrimLeft(strings.ToLower(key), "._-")
	if trimmed == "hw" || trimmed == "mesh" ||
		trimmed == "operator_domain" || trimmed == "vrf_public_key_p256" || trimmed == "stratum" ||
		strings.HasPrefix(trimmed, "hw.") || strings.HasPrefix(trimmed, "hw_") || strings.HasPrefix(trimmed, "hw-") ||
		strings.HasPrefix(trimmed, "mesh.") || strings.HasPrefix(trimmed, "mesh_") || strings.HasPrefix(trimmed, "mesh-") {
		return fmt.Errorf("label key %q uses reserved hardware, topology, or mesh name", key)
	}
	return nil
}

var hwFamilySyntax = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// ValidateHWFamily checks that a hardware family identifier (e.g., "sev_snp",
// "tdx", "nitro", "tpm2", "fido2", "piv", "apple_se", "android_strongbox",
// "software") is canonical and safe for Datalog strings.
func ValidateHWFamily(family string) error {
	if !hwFamilySyntax.MatchString(family) {
		return fmt.Errorf("invalid hardware family %q: must be 1-64 lowercase chars of [a-z0-9_.-]", family)
	}
	return nil
}

// ValidateTupleDigest verifies that digest is a 32-byte SHA-256 execution tuple digest.
func ValidateTupleDigest(digest []byte) error {
	if len(digest) != sha256.Size {
		return fmt.Errorf("tuple_digest must be %d bytes (got %d)", sha256.Size, len(digest))
	}
	return nil
}

// HardwareTierRequiresHWPoP reports whether minTier automatically mandates
// headerless HTTPS hardware proof-of-possession (tp_hw_pop) on /mcp and
// /ingress/* (true for HARDWARE_TIER_3_HW_ROOTED_HOST and stronger, rank <= 30).
func HardwareTierRequiresHWPoP(minTier HardwareTier) bool {
	if minTier == HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		return false
	}
	if err := ValidateHardwareTier(minTier); err != nil {
		return false
	}
	return HardwareTierRank(minTier) <= HardwareRankHWRootedHost
}

// BuildHardwareFacts builds the canonical non-declarable Block-0 hardware
// posture facts for a direct/subject principal (actor=false) or carrying actor
// node (actor=true). UNSPECIFIED tier fails closed to TIER_4_SOFTWARE_ONLY.
func BuildHardwareFacts(tier HardwareTier, family string, capMask uint64, hwKeyHash, tupleDigest []byte, attestedAt time.Time, actor bool) ([]biscuit.Fact, error) {
	if err := ValidateHardwareTier(tier); err != nil {
		return nil, err
	}
	if tier == HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		tier = HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
	}
	if err := ValidateHardwareCapMask(capMask); err != nil {
		return nil, err
	}
	if family == "" && tier == HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY {
		family = "software"
	}
	if family != "" {
		if err := ValidateHWFamily(family); err != nil {
			return nil, err
		}
	}
	if len(hwKeyHash) != 0 && len(hwKeyHash) != sha256.Size {
		return nil, fmt.Errorf("hw_key_hash must be %d bytes (got %d)", sha256.Size, len(hwKeyHash))
	}
	if len(tupleDigest) != 0 {
		if err := ValidateTupleDigest(tupleDigest); err != nil {
			return nil, err
		}
	}

	tierPred := FactHWTier
	familyPred := FactHWFamily
	capPred := FactHWCap
	keyHashPred := FactHWKeyHash
	tuplePred := FactTupleDigest
	if actor {
		tierPred = FactActorHWTier
		familyPred = FactActorHWFamily
		capPred = FactActorHWCap
		keyHashPred = FactActorHWKeyHash
		tuplePred = FactActorTupleDigest
	}

	facts := make([]biscuit.Fact, 0, 8)
	facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
		Name: tierPred,
		IDs:  []biscuit.Term{biscuit.Integer(HardwareTierRank(tier)), biscuit.String(HardwareTierName(tier))},
	}})
	if family != "" {
		facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
			Name: familyPred,
			IDs:  []biscuit.Term{biscuit.String(family)},
		}})
	}
	capNames, err := HardwareCapNames(capMask)
	if err != nil {
		return nil, err
	}
	for _, capName := range capNames {
		facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
			Name: capPred,
			IDs:  []biscuit.Term{biscuit.String(capName)},
		}})
	}
	if len(hwKeyHash) == sha256.Size {
		facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
			Name: keyHashPred,
			IDs:  []biscuit.Term{biscuit.Bytes(slices.Clone(hwKeyHash))},
		}})
	}
	if len(tupleDigest) == sha256.Size {
		facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
			Name: tuplePred,
			IDs:  []biscuit.Term{biscuit.Bytes(slices.Clone(tupleDigest))},
		}})
	}
	if !actor && !attestedAt.IsZero() {
		facts = append(facts, biscuit.Fact{Predicate: biscuit.Predicate{
			Name: FactHWAttestedAt,
			IDs:  []biscuit.Term{biscuit.Date(attestedAt.UTC())},
		}})
	}
	return facts, nil
}
