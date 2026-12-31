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
	"math/big"
)

// ErrECVRFDisabledInFIPS is returned when RFC 9381 ECVRF-P256 proof generation
// or verification is attempted while Go's FIPS 140-3 module mode is enabled.
var ErrECVRFDisabledInFIPS = errors.New("ecvrf: RFC 9381 ECVRF-P256 uses custom curve arithmetic outside Go's validated FIPS 140-3 module")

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

var (
	p256P        = elliptic.P256().Params().P
	p256N        = elliptic.P256().Params().N
	p256B        = elliptic.P256().Params().B
	p256Three    = big.NewInt(3)
	p256SqrtExp  = new(big.Int).Rsh(new(big.Int).Add(p256P, big.NewInt(1)), 2) // (p+1)/4 since p ≡ 3 (mod 4)
	p256UncompSz = 65
)

// p256ProjPoint represents a NIST P-256 point in homogeneous projective
// coordinates (X : Y : Z) with affine point (X/Z, Y/Z) and identity (0 : 1 : 0).
type p256ProjPoint struct {
	x, y, z *big.Int
}

func p256Identity() p256ProjPoint {
	return p256ProjPoint{x: new(big.Int), y: big.NewInt(1), z: new(big.Int)}
}

func p256FromAffine(x, y *big.Int) p256ProjPoint {
	return p256ProjPoint{x: new(big.Int).Set(x), y: new(big.Int).Set(y), z: big.NewInt(1)}
}

func p256Mod(v *big.Int) *big.Int {
	v.Mod(v, p256P)
	if v.Sign() < 0 {
		v.Add(v, p256P)
	}
	return v
}

func p256ModAdd(a, b *big.Int) *big.Int {
	r := new(big.Int).Add(a, b)
	if r.Cmp(p256P) >= 0 {
		r.Sub(r, p256P)
	}
	return r
}

func p256ModSub(a, b *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	if r.Sign() < 0 {
		r.Add(r, p256P)
	}
	return r
}

func p256ModMul(a, b *big.Int) *big.Int {
	return p256Mod(new(big.Int).Mul(a, b))
}

// p256ProjAdd implements Renes-Costello-Batina (2015) Algorithm 4: complete
// projective addition formulas for prime-order short Weierstrass curves with
// a = -3 (NIST P-256). Works uniformly for all inputs including infinity,
// point doubling, and additive inverses.
func p256ProjAdd(p1, p2 p256ProjPoint) p256ProjPoint {
	t0 := p256ModMul(p1.x, p2.x)
	t1 := p256ModMul(p1.y, p2.y)
	t2 := p256ModMul(p1.z, p2.z)
	t3 := p256ModAdd(p1.x, p1.y)
	t4 := p256ModAdd(p2.x, p2.y)
	t3 = p256ModMul(t3, t4)
	t4 = p256ModAdd(t0, t1)
	t3 = p256ModSub(t3, t4)
	t4 = p256ModAdd(p1.y, p1.z)
	x3 := p256ModAdd(p2.y, p2.z)
	t4 = p256ModMul(t4, x3)
	x3 = p256ModAdd(t1, t2)
	t4 = p256ModSub(t4, x3)
	x3 = p256ModAdd(p1.x, p1.z)
	y3 := p256ModAdd(p2.x, p2.z)
	x3 = p256ModMul(x3, y3)
	y3 = p256ModAdd(t0, t2)
	y3 = p256ModSub(x3, y3)
	z3 := p256ModMul(p256B, t2)
	x3 = p256ModSub(y3, z3)
	z3 = p256ModAdd(x3, x3)
	x3 = p256ModAdd(x3, z3)
	z3 = p256ModSub(t1, x3)
	x3 = p256ModAdd(t1, x3)
	y3 = p256ModMul(p256B, y3)
	t1 = p256ModAdd(t2, t2)
	t2 = p256ModAdd(t1, t2)
	y3 = p256ModSub(y3, t2)
	y3 = p256ModSub(y3, t0)
	t1 = p256ModAdd(y3, y3)
	y3 = p256ModAdd(t1, y3)
	t1 = p256ModAdd(t0, t0)
	t0 = p256ModAdd(t1, t0)
	t0 = p256ModSub(t0, t2)
	t1 = p256ModMul(t4, y3)
	t2 = p256ModMul(t0, y3)
	y3 = p256ModMul(x3, z3)
	y3 = p256ModAdd(y3, t2)
	x3 = p256ModMul(t3, x3)
	x3 = p256ModSub(x3, t1)
	z3 = p256ModMul(t4, z3)
	t1 = p256ModMul(t3, t0)
	z3 = p256ModAdd(z3, t1)
	return p256ProjPoint{x: x3, y: y3, z: z3}
}

func (p p256ProjPoint) toAffine() (*big.Int, *big.Int, bool) {
	if p.z == nil || p.z.Sign() == 0 {
		return nil, nil, false
	}
	zInv := new(big.Int).ModInverse(p.z, p256P)
	if zInv == nil {
		return nil, nil, false
	}
	return p256ModMul(p.x, zInv), p256ModMul(p.y, zInv), true
}

func p256CompressAffine(x, y *big.Int) [ECVRFPointSizeP256]byte {
	var out [ECVRFPointSizeP256]byte
	out[0] = 0x02 | byte(y.Bit(0))
	x.FillBytes(out[1:])
	return out
}

func p256UncompressedFromAffine(x, y *big.Int) [65]byte {
	var out [65]byte
	out[0] = 0x04
	x.FillBytes(out[1:33])
	y.FillBytes(out[33:65])
	return out
}

func p256Decompress(raw []byte) (*big.Int, *big.Int, error) {
	if len(raw) != ECVRFPointSizeP256 || (raw[0] != 0x02 && raw[0] != 0x03) {
		return nil, nil, fmt.Errorf("ecvrf: expected %d-byte compressed P-256 point, got %d", ECVRFPointSizeP256, len(raw))
	}
	x := new(big.Int).SetBytes(raw[1:])
	if x.Cmp(p256P) >= 0 {
		return nil, nil, errors.New("ecvrf: x coordinate out of field range")
	}
	// rhs = x^3 - 3x + b mod p
	x2 := p256ModMul(x, x)
	x3 := p256ModMul(x2, x)
	threeX := p256ModMul(p256Three, x)
	rhs := p256ModAdd(p256ModSub(x3, threeX), p256B)
	y := new(big.Int).Exp(rhs, p256SqrtExp, p256P)
	if p256ModMul(y, y).Cmp(rhs) != 0 {
		return nil, nil, errors.New("ecvrf: point is not on P-256")
	}
	wantOdd := uint(raw[0] & 1)
	if y.Bit(0) != wantOdd {
		y = p256ModSub(p256P, y)
	}
	uncomp := p256UncompressedFromAffine(x, y)
	if _, err := ecdh.P256().NewPublicKey(uncomp[:]); err != nil {
		return nil, nil, fmt.Errorf("ecvrf: point failed P-256 validation: %w", err)
	}
	return x, y, nil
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

func p256PublicKeyAffine(pub *ecdsa.PublicKey) (*big.Int, *big.Int, []byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, nil, nil, errors.New("ecvrf: public key must be NIST P-256")
	}
	uncomp, err := safeECDSAPublicKeyBytes(pub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ecvrf: invalid P-256 public key: %w", err)
	}
	if len(uncomp) != p256UncompSz || uncomp[0] != 0x04 {
		return nil, nil, nil, errors.New("ecvrf: unexpected uncompressed P-256 encoding")
	}
	if _, err := ecdh.P256().NewPublicKey(uncomp); err != nil {
		return nil, nil, nil, fmt.Errorf("ecvrf: invalid P-256 public key: %w", err)
	}
	x := new(big.Int).SetBytes(uncomp[1:33])
	y := new(big.Int).SetBytes(uncomp[33:65])
	comp := p256CompressAffine(x, y)
	return x, y, comp[:], nil
}

func p256ScalarBaseMultAffine(k *big.Int) (*big.Int, *big.Int, bool) {
	if k == nil {
		return nil, nil, false
	}
	r := new(big.Int).Mod(k, p256N)
	if r.Sign() == 0 {
		return nil, nil, false
	}
	var padded [ECVRFScalarSizeP256]byte
	defer clear(padded[:])
	r.FillBytes(padded[:])
	sk, err := ecdh.P256().NewPrivateKey(padded[:])
	if err != nil {
		return nil, nil, false
	}
	uncomp := sk.PublicKey().Bytes()
	if len(uncomp) != p256UncompSz || uncomp[0] != 0x04 {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(uncomp[1:33]), new(big.Int).SetBytes(uncomp[33:65]), true
}

// p256ScalarMultProj computes k*P using fixed-256-bit complete projective
// addition steps (Montgomery ladder: always executes both add and double per
// bit to avoid secret-dependent branching).
func p256ScalarMultProj(p p256ProjPoint, k *big.Int) p256ProjPoint {
	if k == nil {
		return p256Identity()
	}
	r := new(big.Int).Mod(k, p256N)
	if r.Sign() == 0 {
		return p256Identity()
	}
	r0 := p256Identity()
	r1 := p
	for i := ECVRFScalarSizeP256*8 - 1; i >= 0; i-- {
		sum := p256ProjAdd(r0, r1)
		if r.Bit(i) == 0 {
			r1 = sum
			r0 = p256ProjAdd(r0, r0)
		} else {
			r0 = sum
			r1 = p256ProjAdd(r1, r1)
		}
	}
	return r0
}

// ECVRFEncodePublicKey validates pub as a non-identity NIST P-256 public key
// and returns its 33-byte SEC1 compressed encoding.
func ECVRFEncodePublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	_, _, comp, err := p256PublicKeyAffine(pub)
	if err != nil {
		return nil, err
	}
	return comp, nil
}

// ECVRFParsePublicKey decodes and validates a 33-byte SEC1 compressed NIST
// P-256 public key, rejecting uncompressed encodings, off-curve points, and
// the point at infinity.
func ECVRFParsePublicKey(raw []byte) (*ecdsa.PublicKey, error) {
	x, y, err := p256Decompress(raw)
	if err != nil {
		return nil, err
	}
	uncomp := p256UncompressedFromAffine(x, y)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncomp[:])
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
	d := new(big.Int).SetBytes(skBytes)
	if d.Sign() <= 0 || d.Cmp(p256N) >= 0 {
		return nil, zero, errors.New("ecvrf: private scalar out of range")
	}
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
	pkX := new(big.Int).SetBytes(derivedUncomp[1:33])
	pkY := new(big.Int).SetBytes(derivedUncomp[33:65])
	pk33Arr := p256CompressAffine(pkX, pkY)
	pk33 := pk33Arr[:]

	hx, hy, err := ecvrfEncodeToCurveTAI(pk33, alpha)
	if err != nil {
		return nil, zero, err
	}
	h33Arr := p256CompressAffine(hx, hy)
	h33 := h33Arr[:]

	hProj := p256FromAffine(hx, hy)
	gx, gy, ok := p256ScalarMultProj(hProj, d).toAffine()
	if !ok {
		return nil, zero, errors.New("ecvrf: gamma is point at infinity")
	}
	gamma33Arr := p256CompressAffine(gx, gy)
	gamma33 := gamma33Arr[:]

	k := ecvrfGenerateNonceRFC6979(d, h33, p256N)
	ux, uy, okU := p256ScalarBaseMultAffine(k)
	vx, vy, okV := p256ScalarMultProj(hProj, k).toAffine()
	if !okU || !okV {
		return nil, zero, errors.New("ecvrf: nonce commitment is point at infinity")
	}
	u33Arr := p256CompressAffine(ux, uy)
	v33Arr := p256CompressAffine(vx, vy)

	cBytes := ecvrfGenerateChallenge(pk33, h33, gamma33, u33Arr[:], v33Arr[:])
	c := new(big.Int).SetBytes(cBytes[:])

	// s = (k + c * D) mod q.
	s := new(big.Int).Mul(c, d)
	s.Add(s, k)
	s.Mod(s, p256N)

	proof := make([]byte, ECVRFProofSizeP256)
	copy(proof[0:ECVRFPointSizeP256], gamma33)
	copy(proof[ECVRFPointSizeP256:ECVRFPointSizeP256+ECVRFChallengeSizeP256], cBytes[:])
	s.FillBytes(proof[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256])

	beta, err := ECVRFProofToHashP256(proof)
	if err != nil {
		return nil, zero, err
	}
	return proof, beta, nil
}

// ECVRFProofToHashP256 validates Gamma inside proof and derives the 32-byte
// RFC 9381 ECVRF-P256-SHA256-TAI hash output beta (cofactor = 1 for P-256).
func ECVRFProofToHashP256(proof []byte) ([ECVRFHashSizeP256]byte, error) {
	var zero [ECVRFHashSizeP256]byte
	if len(proof) != ECVRFProofSizeP256 {
		return zero, fmt.Errorf("ecvrf: expected %d-byte proof, got %d", ECVRFProofSizeP256, len(proof))
	}
	gamma33 := proof[:ECVRFPointSizeP256]
	if _, err := ECVRFParsePublicKey(gamma33); err != nil {
		return zero, fmt.Errorf("ecvrf: invalid gamma: %w", err)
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
	pubX, pubY, pk33, err := p256PublicKeyAffine(pub)
	if err != nil {
		return zero, err
	}
	if len(proof) != ECVRFProofSizeP256 {
		return zero, fmt.Errorf("ecvrf: expected %d-byte proof, got %d", ECVRFProofSizeP256, len(proof))
	}
	gamma33 := proof[:ECVRFPointSizeP256]
	gammaX, gammaY, err := p256Decompress(gamma33)
	if err != nil {
		return zero, fmt.Errorf("ecvrf: invalid gamma: %w", err)
	}
	cBytes := proof[ECVRFPointSizeP256 : ECVRFPointSizeP256+ECVRFChallengeSizeP256]
	sBytes := proof[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256]

	c := new(big.Int).SetBytes(cBytes)
	s := new(big.Int).SetBytes(sBytes)
	if s.Cmp(p256N) >= 0 {
		return zero, errors.New("ecvrf: proof scalar s must be < group order")
	}

	hx, hy, err := ecvrfEncodeToCurveTAI(pk33, alpha)
	if err != nil {
		return zero, err
	}
	h33Arr := p256CompressAffine(hx, hy)
	h33 := h33Arr[:]

	negC := new(big.Int).Sub(p256N, c)
	negC.Mod(negC, p256N)

	// U = s*B - c*Y
	sbProj := p256Identity()
	if sbX, sbY, ok := p256ScalarBaseMultAffine(s); ok {
		sbProj = p256FromAffine(sbX, sbY)
	}
	cyProj := p256ScalarMultProj(p256FromAffine(pubX, pubY), negC)
	ux, uy, okU := p256ProjAdd(sbProj, cyProj).toAffine()
	if !okU {
		return zero, errors.New("ecvrf: verification point U is identity")
	}

	// V = s*H - c*Gamma
	shProj := p256ScalarMultProj(p256FromAffine(hx, hy), s)
	cgProj := p256ScalarMultProj(p256FromAffine(gammaX, gammaY), negC)
	vx, vy, okV := p256ProjAdd(shProj, cgProj).toAffine()
	if !okV {
		return zero, errors.New("ecvrf: verification point V is identity")
	}

	u33Arr := p256CompressAffine(ux, uy)
	v33Arr := p256CompressAffine(vx, vy)
	cPrime := ecvrfGenerateChallenge(pk33, h33, gamma33, u33Arr[:], v33Arr[:])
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
func ecvrfEncodeToCurveTAI(pk33, alpha []byte) (*big.Int, *big.Int, error) {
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
		x, y, err := p256Decompress(compressed[:])
		if err == nil {
			return x, y, nil
		}
	}
	return nil, nil, errors.New("ecvrf: encode_to_curve_try_and_increment exhausted 256 counters")
}

// ecvrfGenerateNonceRFC6979 implements RFC 9381 Section 5.4.2.1 (RFC 6979
// Section 3.2 with HMAC-SHA-256 and h1 = SHA-256(h_string)).
func ecvrfGenerateNonceRFC6979(x *big.Int, h33 []byte, q *big.Int) *big.Int {
	h1 := sha256.Sum256(h33)
	var bx [64]byte
	x.FillBytes(bx[:32])
	z1 := new(big.Int).SetBytes(h1[:])
	z1.Mod(z1, q)
	z1.FillBytes(bx[32:64])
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
		cand := new(big.Int).SetBytes(v[:])
		if cand.Sign() > 0 && cand.Cmp(q) < 0 {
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
