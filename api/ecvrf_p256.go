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
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"filippo.io/bigmod"
	"filippo.io/nistec"
)

// ErrECVRFDisabledInFIPS is returned when RFC 9381 ECVRF-P256 proof generation
// or verification is attempted while Go's FIPS 140-3 module mode is enabled.
var ErrECVRFDisabledInFIPS = errors.New("ecvrf: RFC 9381 ECVRF-P256 uses curve arithmetic outside Go's validated FIPS 140-3 module")

// RFC 9381 Section 5.5 parameters for ECVRF-P256-SHA256-TAI.
const (
	ECVRFSuiteP256SHA256TAI byte = 0x01
	ECVRFPointSizeP256           = 33
	ECVRFChallengeSizeP256       = 16
	ECVRFScalarSizeP256          = 32
	ECVRFProofSizeP256           = ECVRFPointSizeP256 + ECVRFChallengeSizeP256 + ECVRFScalarSizeP256 // 81 bytes
	ECVRFHashSizeP256            = sha256.Size                                                       // 32 bytes

	ecvrfDomainEncodeToCurve byte = 0x01
	ecvrfDomainChallenge     byte = 0x02
	ecvrfDomainProofToHash   byte = 0x03
	ecvrfDomainBack          byte = 0x00
)

// p256OrderBytes is the NIST P-256 subgroup order q in big-endian bytes.
var p256OrderBytes = [ECVRFScalarSizeP256]byte{
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
	0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
}

var p256OrderMod = mustP256OrderModulus()

func mustP256OrderModulus() *bigmod.Modulus {
	m, err := bigmod.NewModulus(p256OrderBytes[:])
	if err != nil {
		panic("ecvrf: invalid P-256 order modulus: " + err.Error())
	}
	return m
}

func p256CompressUncompressed(uncomp []byte) ([ECVRFPointSizeP256]byte, error) {
	var out [ECVRFPointSizeP256]byte
	if len(uncomp) != 65 || uncomp[0] != 0x04 {
		return out, fmt.Errorf("ecvrf: expected 65-byte uncompressed P-256 point, got len=%d", len(uncomp))
	}
	out[0] = 0x02 | (uncomp[64] & 1)
	copy(out[1:], uncomp[1:33])
	return out, nil
}

func p256ParseCompressed(raw []byte) (*nistec.P256Point, error) {
	if len(raw) != ECVRFPointSizeP256 {
		return nil, fmt.Errorf("ecvrf: expected %d-byte compressed P-256 point, got %d", ECVRFPointSizeP256, len(raw))
	}
	if raw[0] != 0x02 && raw[0] != 0x03 {
		return nil, fmt.Errorf("ecvrf: invalid compressed P-256 prefix 0x%02x", raw[0])
	}
	pt, err := nistec.NewP256Point().SetBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("ecvrf: point is not on P-256: %w", err)
	}
	if pt.IsInfinity() == 1 {
		return nil, errors.New("ecvrf: point is infinity")
	}
	return pt, nil
}

func p256CompressPoint(pt *nistec.P256Point) ([ECVRFPointSizeP256]byte, error) {
	var out [ECVRFPointSizeP256]byte
	if pt == nil || pt.IsInfinity() == 1 {
		return out, errors.New("ecvrf: point is infinity")
	}
	comp := pt.BytesCompressed()
	if len(comp) != ECVRFPointSizeP256 {
		return out, fmt.Errorf("ecvrf: unexpected compressed P-256 length %d", len(comp))
	}
	copy(out[:], comp)
	return out, nil
}

func safeECDSAPublicKeyBytes(pub *ecdsa.PublicKey) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = errors.New("ecvrf: uninitialized P-256 public key")
		}
	}()
	return pub.Bytes()
}

func safeECDSAPrivateKeyBytes(priv *ecdsa.PrivateKey) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = errors.New("ecvrf: uninitialized P-256 private key")
		}
	}()
	return priv.Bytes()
}

func p256ValidatedUncompressed(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("ecvrf: public key must be NIST P-256")
	}
	uncomp, err := safeECDSAPublicKeyBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("ecvrf: invalid P-256 public key: %w", err)
	}
	if _, err := ecdh.P256().NewPublicKey(uncomp); err != nil {
		return nil, fmt.Errorf("ecvrf: invalid P-256 public key: %w", err)
	}
	return uncomp, nil
}

func p256PublicKeyPoint(pub *ecdsa.PublicKey) (*nistec.P256Point, [ECVRFPointSizeP256]byte, error) {
	var zero [ECVRFPointSizeP256]byte
	uncomp, err := p256ValidatedUncompressed(pub)
	if err != nil {
		return nil, zero, err
	}
	pt, err := nistec.NewP256Point().SetBytes(uncomp)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: invalid P-256 public key: %w", err)
	}
	comp, err := p256CompressUncompressed(uncomp)
	if err != nil {
		return nil, zero, err
	}
	return pt, comp, nil
}

// ECVRFEncodePublicKey validates pub as a non-identity NIST P-256 public key
// using only Go's standard library (FIPS 140-3 safe) and returns its 33-byte
// SEC1 compressed encoding.
func ECVRFEncodePublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	uncomp, err := p256ValidatedUncompressed(pub)
	if err != nil {
		return nil, err
	}
	comp, err := p256CompressUncompressed(uncomp)
	if err != nil {
		return nil, err
	}
	return comp[:], nil
}

// ECVRFParsePublicKey decodes and validates a 33-byte SEC1 compressed NIST
// P-256 public key, rejecting uncompressed encodings, off-curve points, and
// the point at infinity.
func ECVRFParsePublicKey(raw []byte) (*ecdsa.PublicKey, error) {
	pt, err := p256ParseCompressed(raw)
	if err != nil {
		return nil, err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt.Bytes())
	if err != nil {
		return nil, fmt.Errorf("ecvrf: point failed P-256 validation: %w", err)
	}
	return pub, nil
}

// ECVRFProveP256 computes a deterministic RFC 9381 ECVRF-P256-SHA256-TAI proof
// (81 bytes) and 32-byte VRF hash output beta for message alpha.
func ECVRFProveP256(priv *ecdsa.PrivateKey, alpha []byte) ([]byte, [ECVRFHashSizeP256]byte, error) {
	var zero [ECVRFHashSizeP256]byte
	if fips140.Enabled() {
		return nil, zero, ErrECVRFDisabledInFIPS
	}
	if priv == nil || priv.Curve != elliptic.P256() {
		return nil, zero, errors.New("ecvrf: private key must be NIST P-256")
	}
	skBytes, err := safeECDSAPrivateKeyBytes(priv)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: invalid P-256 private key: %w", err)
	}
	defer clear(skBytes)
	dNat, err := bigmod.NewNat().SetBytes(skBytes, p256OrderMod)
	if err != nil || dNat.IsZero() == 1 {
		return nil, zero, errors.New("ecvrf: private scalar out of range")
	}
	defer clear(dNat.Bits())
	ecdhKey, err := priv.ECDH()
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: invalid P-256 private key: %w", err)
	}
	// Derive Y directly from D*G and cross-check priv.PublicKey when populated.
	derivedUncomp := ecdhKey.PublicKey().Bytes()
	if pubBytes, pubErr := safeECDSAPublicKeyBytes(&priv.PublicKey); pubErr != nil {
		return nil, zero, fmt.Errorf("ecvrf: invalid private key public coordinates: %w", pubErr)
	} else if !bytes.Equal(pubBytes, derivedUncomp) {
		return nil, zero, errors.New("ecvrf: private key public coordinates do not match scalar")
	}
	pk33, err := p256CompressUncompressed(derivedUncomp)
	if err != nil {
		return nil, zero, err
	}

	hPt, h33, err := ecvrfEncodeToCurveTAI(pk33[:], alpha)
	if err != nil {
		return nil, zero, err
	}

	dBytes := dNat.Bytes(p256OrderMod)
	defer clear(dBytes)

	gammaPt, err := nistec.NewP256Point().ScalarMult(hPt, dBytes)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: gamma scalar mult: %w", err)
	}
	gamma33, err := p256CompressPoint(gammaPt)
	if err != nil {
		return nil, zero, errors.New("ecvrf: gamma is point at infinity")
	}

	kNat := ecvrfGenerateNonceRFC6979(dBytes, h33[:])
	defer clear(kNat.Bits())
	kBytes := kNat.Bytes(p256OrderMod)
	defer clear(kBytes)

	uPt, err := nistec.NewP256Point().ScalarBaseMult(kBytes)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: U scalar mult: %w", err)
	}
	vPt, err := nistec.NewP256Point().ScalarMult(hPt, kBytes)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: V scalar mult: %w", err)
	}
	u33, errU := p256CompressPoint(uPt)
	v33, errV := p256CompressPoint(vPt)
	if errU != nil || errV != nil {
		return nil, zero, errors.New("ecvrf: nonce commitment is point at infinity")
	}

	cBytes := ecvrfGenerateChallenge(pk33[:], h33[:], gamma33[:], u33[:], v33[:])
	var cPadded [ECVRFScalarSizeP256]byte
	copy(cPadded[ECVRFScalarSizeP256-ECVRFChallengeSizeP256:], cBytes[:])
	cNat, err := bigmod.NewNat().SetBytes(cPadded[:], p256OrderMod)
	if err != nil {
		return nil, zero, fmt.Errorf("ecvrf: challenge scalar: %w", err)
	}

	// s = (k + c * D) mod q in constant time.
	sNat := cNat.Mul(dNat, p256OrderMod)
	sNat.Add(kNat, p256OrderMod)
	sBytes := sNat.Bytes(p256OrderMod)

	proof := make([]byte, ECVRFProofSizeP256)
	copy(proof[0:ECVRFPointSizeP256], gamma33[:])
	copy(proof[ECVRFPointSizeP256:ECVRFPointSizeP256+ECVRFChallengeSizeP256], cBytes[:])
	copy(proof[ECVRFPointSizeP256+ECVRFChallengeSizeP256:ECVRFProofSizeP256], sBytes)

	beta, err := ECVRFProofToHashP256(proof)
	if err != nil {
		return nil, zero, err
	}
	return proof, beta, nil
}

// ECVRFProofToHashP256 validates Gamma and canonical scalar s < q inside proof
// per RFC 9381 Section 5.2 and derives the 32-byte ECVRF-P256-SHA256-TAI hash
// output beta (cofactor = 1 for P-256).
func ECVRFProofToHashP256(proof []byte) ([ECVRFHashSizeP256]byte, error) {
	var zero [ECVRFHashSizeP256]byte
	if fips140.Enabled() {
		return zero, ErrECVRFDisabledInFIPS
	}
	if len(proof) != ECVRFProofSizeP256 {
		return zero, fmt.Errorf("ecvrf: expected %d-byte proof, got %d", ECVRFProofSizeP256, len(proof))
	}
	gamma33 := proof[:ECVRFPointSizeP256]
	if _, err := ECVRFParsePublicKey(gamma33); err != nil {
		return zero, fmt.Errorf("ecvrf: invalid gamma: %w", err)
	}
	sBytes := proof[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256]
	if _, err := bigmod.NewNat().SetBytes(sBytes, p256OrderMod); err != nil {
		return zero, errors.New("ecvrf: proof scalar s must be < group order")
	}
	h := sha256.New()
	_, _ = h.Write([]byte{ECVRFSuiteP256SHA256TAI, ecvrfDomainProofToHash})
	_, _ = h.Write(gamma33)
	_, _ = h.Write([]byte{ecvrfDomainBack})
	var beta [ECVRFHashSizeP256]byte
	h.Sum(beta[:0])
	return beta, nil
}

// ECVRFVerifyP256 verifies an RFC 9381 ECVRF-P256-SHA256-TAI proof against pub
// and alpha, rejecting non-canonical s >= q, invalid points, and mismatches.
func ECVRFVerifyP256(pub *ecdsa.PublicKey, alpha, proof []byte) ([ECVRFHashSizeP256]byte, error) {
	var zero [ECVRFHashSizeP256]byte
	if fips140.Enabled() {
		return zero, ErrECVRFDisabledInFIPS
	}
	pubPt, pk33, err := p256PublicKeyPoint(pub)
	if err != nil {
		return zero, err
	}
	if len(proof) != ECVRFProofSizeP256 {
		return zero, fmt.Errorf("ecvrf: expected %d-byte proof, got %d", ECVRFProofSizeP256, len(proof))
	}
	gamma33 := proof[:ECVRFPointSizeP256]
	gammaPt, err := p256ParseCompressed(gamma33)
	if err != nil {
		return zero, fmt.Errorf("ecvrf: invalid gamma: %w", err)
	}
	cBytes := proof[ECVRFPointSizeP256 : ECVRFPointSizeP256+ECVRFChallengeSizeP256]
	sBytes := proof[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256]

	if _, err := bigmod.NewNat().SetBytes(sBytes, p256OrderMod); err != nil {
		return zero, errors.New("ecvrf: proof scalar s must be < group order")
	}

	hPt, h33, err := ecvrfEncodeToCurveTAI(pk33[:], alpha)
	if err != nil {
		return zero, err
	}

	var cPadded [ECVRFScalarSizeP256]byte
	copy(cPadded[ECVRFScalarSizeP256-ECVRFChallengeSizeP256:], cBytes)

	// U = s*B - c*Y
	sbPt, err := nistec.NewP256Point().ScalarBaseMult(sBytes)
	if err != nil {
		return zero, fmt.Errorf("ecvrf: s*B: %w", err)
	}
	cyPt, err := nistec.NewP256Point().ScalarMult(pubPt, cPadded[:])
	if err != nil {
		return zero, fmt.Errorf("ecvrf: c*Y: %w", err)
	}
	cyPt.Negate(cyPt)
	uPt := nistec.NewP256Point().Add(sbPt, cyPt)
	u33, err := p256CompressPoint(uPt)
	if err != nil {
		return zero, errors.New("ecvrf: verification point U is identity")
	}

	// V = s*H - c*Gamma
	shPt, err := nistec.NewP256Point().ScalarMult(hPt, sBytes)
	if err != nil {
		return zero, fmt.Errorf("ecvrf: s*H: %w", err)
	}
	cgPt, err := nistec.NewP256Point().ScalarMult(gammaPt, cPadded[:])
	if err != nil {
		return zero, fmt.Errorf("ecvrf: c*Gamma: %w", err)
	}
	cgPt.Negate(cgPt)
	vPt := nistec.NewP256Point().Add(shPt, cgPt)
	v33, err := p256CompressPoint(vPt)
	if err != nil {
		return zero, errors.New("ecvrf: verification point V is identity")
	}

	cPrime := ecvrfGenerateChallenge(pk33[:], h33[:], gamma33, u33[:], v33[:])
	if subtle.ConstantTimeCompare(cBytes, cPrime[:]) != 1 {
		return zero, errors.New("ecvrf: challenge mismatch")
	}
	return ECVRFProofToHashP256(proof)
}

// ecvrfEncodeToCurveTAI implements RFC 9381 Section 5.4.1.1 (try-and-increment).
//
// SECURITY: Try-and-increment loop count depends on (pk33, alpha) and is NOT
// constant-time. Callers MUST supply only public inputs for alpha (such as
// partition epoch/sub-epoch sortition tuples).
func ecvrfEncodeToCurveTAI(pk33, alpha []byte) (*nistec.P256Point, [ECVRFPointSizeP256]byte, error) {
	var compressed [ECVRFPointSizeP256]byte
	compressed[0] = 0x02
	h := sha256.New()
	for ctr := 0; ctr <= 255; ctr++ {
		h.Reset()
		_, _ = h.Write([]byte{ECVRFSuiteP256SHA256TAI, ecvrfDomainEncodeToCurve})
		_, _ = h.Write(pk33)
		_, _ = h.Write(alpha)
		_, _ = h.Write([]byte{byte(ctr), ecvrfDomainBack})
		h.Sum(compressed[1:1])
		pt, err := p256ParseCompressed(compressed[:])
		if err == nil {
			return pt, compressed, nil
		}
	}
	return nil, [ECVRFPointSizeP256]byte{}, errors.New("ecvrf: encode_to_curve_try_and_increment exhausted 256 counters")
}

// ecvrfGenerateNonceRFC6979 implements RFC 9381 Section 5.4.2.1 (RFC 6979
// Section 3.2 with HMAC-SHA-256 and h1 = SHA-256(h_string)).
func ecvrfGenerateNonceRFC6979(dBytes, h33 []byte) *bigmod.Nat {
	h1 := sha256.Sum256(h33)
	z1, err := bigmod.NewNat().SetOverflowingBytes(h1[:], p256OrderMod)
	if err != nil {
		panic("ecvrf: RFC 6979 z1 reduction failed: " + err.Error())
	}
	var bx [64]byte
	copy(bx[:32], dBytes)
	copy(bx[32:64], z1.Bytes(p256OrderMod))
	defer clear(bx[:])

	var v [sha256.Size]byte
	var k [sha256.Size]byte
	defer clear(v[:])
	defer clear(k[:])
	for i := range v {
		v[i] = 0x01
	}

	hmacUpdate := func(key []byte, parts ...[]byte) [sha256.Size]byte {
		mac := hmac.New(sha256.New, key)
		for _, p := range parts {
			_, _ = mac.Write(p)
		}
		var out [sha256.Size]byte
		mac.Sum(out[:0])
		return out
	}

	k = hmacUpdate(k[:], v[:], []byte{0x00}, bx[:])
	v = hmacUpdate(k[:], v[:])
	k = hmacUpdate(k[:], v[:], []byte{0x01}, bx[:])
	v = hmacUpdate(k[:], v[:])

	for {
		v = hmacUpdate(k[:], v[:])
		if cand, err := bigmod.NewNat().SetBytes(v[:], p256OrderMod); err == nil && cand.IsZero() == 0 {
			return cand
		}
		k = hmacUpdate(k[:], v[:], []byte{0x00})
		v = hmacUpdate(k[:], v[:])
	}
}

func ecvrfGenerateChallenge(pk33, h33, gamma33, u33, v33 []byte) [ECVRFChallengeSizeP256]byte {
	h := sha256.New()
	_, _ = h.Write([]byte{ECVRFSuiteP256SHA256TAI, ecvrfDomainChallenge})
	_, _ = h.Write(pk33)
	_, _ = h.Write(h33)
	_, _ = h.Write(gamma33)
	_, _ = h.Write(u33)
	_, _ = h.Write(v33)
	_, _ = h.Write([]byte{ecvrfDomainBack})
	sum := h.Sum(nil)
	var out [ECVRFChallengeSizeP256]byte
	copy(out[:], sum[:ECVRFChallengeSizeP256])
	return out
}
