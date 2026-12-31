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

package frost

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

// scalar represents an integer modulo the Ed25519 subgroup order
// l = 2^252 + 27742317777372353535851937790883648493 in Montgomery form
// (s * R mod l, where R = 2^256). All operations are constant-time.
type scalar [4]uint64

const scalarLInv uint64 = 0xd2b51da312547e1b // -l^-1 mod 2^64

var (
	scalarL     = [4]uint64{0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000}
	scalarR1    = scalar{0xd6ec31748d98951d, 0xc6ef5bf4737dcf70, 0xfffffffffffffffe, 0x0fffffffffffffff}
	scalarR2    = scalar{0xa40611e3449c0f01, 0xd00e1ba768859347, 0xceec73d217f5be65, 0x0399411b7c309a3d}
	scalarR2168 = scalar{0x540b29e5183f8c0e, 0x9df96d40bcb07314, 0x6e5f719e530b7735, 0x0331b4f2ee573e5a}
	scalarR2336 = scalar{0x15ffa538a4a274e7, 0x1431deb9c1f0fb58, 0xb69ee15b30aacd96, 0x0c6c04ec5b6514d3}
	scalarLm2   = [4]uint64{0x5812631a5cf5d3eb, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000}
)

func (s *scalar) zero() {
	s[0], s[1], s[2], s[3] = 0, 0, 0, 0
}

func (s *scalar) isZero() bool {
	return subtle.ConstantTimeEq(int32((s[0]|s[1]|s[2]|s[3])>>32), 0)&
		subtle.ConstantTimeEq(int32(s[0]|s[1]|s[2]|s[3]), 0) == 1
}

func (s *scalar) setOne() *scalar {
	*s = scalarR1
	return s
}

func (s *scalar) setUint64(x uint64) *scalar {
	var raw scalar
	raw[0] = x
	return s.mul(&raw, &scalarR2)
}

func scalarSubLIfGE(t [4]uint64) [4]uint64 {
	d0, b := bits.Sub64(t[0], scalarL[0], 0)
	d1, b := bits.Sub64(t[1], scalarL[1], b)
	d2, b := bits.Sub64(t[2], scalarL[2], b)
	d3, b := bits.Sub64(t[3], scalarL[3], b)
	// b == 0 iff t >= l.
	mask := b - 1 // all-1s if b == 0, 0 if b == 1
	return [4]uint64{
		(t[0] &^ mask) | (d0 & mask),
		(t[1] &^ mask) | (d1 & mask),
		(t[2] &^ mask) | (d2 & mask),
		(t[3] &^ mask) | (d3 & mask),
	}
}

func (s *scalar) add(a, b *scalar) *scalar {
	r0, c := bits.Add64(a[0], b[0], 0)
	r1, c := bits.Add64(a[1], b[1], c)
	r2, c := bits.Add64(a[2], b[2], c)
	r3, _ := bits.Add64(a[3], b[3], c) // a, b < l < 2^253, so carry is always 0
	*s = scalarSubLIfGE([4]uint64{r0, r1, r2, r3})
	return s
}

func (s *scalar) sub(a, b *scalar) *scalar {
	r0, bw := bits.Sub64(a[0], b[0], 0)
	r1, bw := bits.Sub64(a[1], b[1], bw)
	r2, bw := bits.Sub64(a[2], b[2], bw)
	r3, bw := bits.Sub64(a[3], b[3], bw)
	mask := -bw // all-1s if a < b
	a0, c := bits.Add64(r0, scalarL[0]&mask, 0)
	a1, c := bits.Add64(r1, scalarL[1]&mask, c)
	a2, c := bits.Add64(r2, scalarL[2]&mask, c)
	a3, _ := bits.Add64(r3, scalarL[3]&mask, c)
	*s = [4]uint64{a0, a1, a2, a3}
	return s
}

func mac(a, b, c, carry uint64) (lo, hi uint64) {
	hi, lo = bits.Mul64(b, c)
	lo, c1 := bits.Add64(lo, a, 0)
	hi, _ = bits.Add64(hi, 0, c1)
	lo, c2 := bits.Add64(lo, carry, 0)
	hi, _ = bits.Add64(hi, 0, c2)
	return lo, hi
}

// mul computes a * b * R^-1 mod l via CIOS Montgomery multiplication.
// Requires a, b < l (since l < 2^253, intermediate top carries never exceed 64 bits).
func (s *scalar) mul(a, b *scalar) *scalar {
	var t [5]uint64
	for i := range 4 {
		ai := a[i]
		var c uint64
		t[0], c = mac(t[0], ai, b[0], 0)
		t[1], c = mac(t[1], ai, b[1], c)
		t[2], c = mac(t[2], ai, b[2], c)
		t[3], c = mac(t[3], ai, b[3], c)
		t[4] += c

		m := t[0] * scalarLInv
		_, c = mac(t[0], m, scalarL[0], 0)
		t[0], c = mac(t[1], m, scalarL[1], c)
		t[1], c = mac(t[2], m, scalarL[2], c)
		t[2], c = mac(t[3], m, scalarL[3], c)
		t[3] = t[4] + c
		t[4] = 0
	}
	*s = scalarSubLIfGE([4]uint64{t[0], t[1], t[2], t[3]})
	return s
}

func (s *scalar) selectScalar(a, b *scalar, cond uint64) {
	m := -(cond & 1)
	s[0] = (b[0] &^ m) | (a[0] & m)
	s[1] = (b[1] &^ m) | (a[1] & m)
	s[2] = (b[2] &^ m) | (a[2] & m)
	s[3] = (b[3] &^ m) | (a[3] & m)
}

// invert sets s = a^-1 mod l via constant-time Fermat exponentiation a^(l-2) mod l.
// Returns false if a == 0.
func (s *scalar) invert(a *scalar) bool {
	if a.isZero() {
		s.zero()
		return false
	}
	var acc, base, tmp scalar
	acc.setOne()
	base = *a
	for i := range 4 {
		w := scalarLm2[i]
		for bit := range 64 {
			tmp.mul(&acc, &base)
			acc.selectScalar(&tmp, &acc, (w>>bit)&1)
			base.mul(&base, &base)
		}
	}
	*s = acc
	return true
}

func (s *scalar) bytes() [32]byte {
	one := scalar{1, 0, 0, 0}
	var raw scalar
	raw.mul(s, &one)
	var out [32]byte
	binary.LittleEndian.PutUint64(out[0:8], raw[0])
	binary.LittleEndian.PutUint64(out[8:16], raw[1])
	binary.LittleEndian.PutUint64(out[16:24], raw[2])
	binary.LittleEndian.PutUint64(out[24:32], raw[3])
	return out
}

func (s *scalar) setCanonicalBytes(in []byte) error {
	if len(in) != 32 {
		return errors.New("scalar must be 32 bytes")
	}
	var raw scalar
	raw[0] = binary.LittleEndian.Uint64(in[0:8])
	raw[1] = binary.LittleEndian.Uint64(in[8:16])
	raw[2] = binary.LittleEndian.Uint64(in[16:24])
	raw[3] = binary.LittleEndian.Uint64(in[24:32])
	_, b := bits.Sub64(raw[0], scalarL[0], 0)
	_, b = bits.Sub64(raw[1], scalarL[1], b)
	_, b = bits.Sub64(raw[2], scalarL[2], b)
	_, b = bits.Sub64(raw[3], scalarL[3], b)
	if b == 0 {
		return errors.New("non-canonical scalar (>= l)")
	}
	s.mul(&raw, &scalarR2)
	return nil
}

// setUniformBytes reduces a 64-byte little-endian integer modulo l in constant time.
// Splits 512 bits into 168 + 168 + 176-bit chunks, each strictly < l (< 2^252).
func (s *scalar) setUniformBytes(in []byte) error {
	if len(in) != 64 {
		return errors.New("uniform scalar input must be 64 bytes")
	}
	var c0, c1, c2 scalar
	var b0, b1, b2 [32]byte
	copy(b0[:21], in[0:21])
	copy(b1[:21], in[21:42])
	copy(b2[:22], in[42:64])
	for i := range 3 {
		c0[i] = binary.LittleEndian.Uint64(b0[i*8 : i*8+8])
		c1[i] = binary.LittleEndian.Uint64(b1[i*8 : i*8+8])
		c2[i] = binary.LittleEndian.Uint64(b2[i*8 : i*8+8])
	}
	var m0, m1, m2 scalar
	m0.mul(&c0, &scalarR2)
	m1.mul(&c1, &scalarR2168)
	m2.mul(&c2, &scalarR2336)
	s.add(&m0, &m1)
	s.add(s, &m2)
	return nil
}

func randomNonZeroScalar(rng io.Reader) (scalar, error) {
	var buf [64]byte
	defer clear(buf[:])
	for range 64 {
		if _, err := io.ReadFull(rng, buf[:]); err != nil {
			return scalar{}, err
		}
		var s scalar
		_ = s.setUniformBytes(buf[:])
		if !s.isZero() {
			return s, nil
		}
	}
	return scalar{}, errors.New("RNG failed to produce non-zero scalar")
}

// signedRadix16 converts s to 64 signed digits in [-8, 8] (constant time).
func (s *scalar) signedRadix16() [64]int8 {
	b := s.bytes()
	var digits [64]int8
	for i := range 32 {
		digits[2*i] = int8(b[i] & 0x0f)
		digits[2*i+1] = int8((b[i] >> 4) & 0x0f)
	}
	var carry int8
	for i := range 63 {
		digits[i] += carry
		carry = (digits[i] + 8) >> 4
		digits[i] -= carry << 4
	}
	digits[63] += carry
	return digits
}
