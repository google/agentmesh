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
	"math/bits"
)

// fe represents an element of GF(2^255 - 19) in 5 radix-2^51 little-endian limbs.
// Every function in this file executes in constant time with respect to limb values.
type fe [5]uint64

const mask51 uint64 = (1 << 51) - 1

var (
	feZero   = fe{0, 0, 0, 0, 0}
	feOne    = fe{1, 0, 0, 0, 0}
	feD      = fe{929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575}
	feD2     = fe{1859910466990425, 932731440258426, 1072319116312658, 1815898335770999, 633789495995903}
	feSqrtM1 = fe{1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133}
)

type uint128 struct {
	lo, hi uint64
}

func mul64(a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)
	return uint128{lo: lo, hi: hi}
}

func addMul64(v uint128, a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)
	lo, c := bits.Add64(lo, v.lo, 0)
	hi += v.hi + c
	return uint128{lo: lo, hi: hi}
}

func shiftRight51(v uint128) uint64 {
	return (v.lo >> 51) | (v.hi << 13)
}

func (v *fe) carryPropagate() *fe {
	c0 := v[0] >> 51
	v[0] &= mask51
	v[1] += c0
	c1 := v[1] >> 51
	v[1] &= mask51
	v[2] += c1
	c2 := v[2] >> 51
	v[2] &= mask51
	v[3] += c2
	c3 := v[3] >> 51
	v[3] &= mask51
	v[4] += c3
	c4 := v[4] >> 51
	v[4] &= mask51
	v[0] += c4 * 19
	c0 = v[0] >> 51
	v[0] &= mask51
	v[1] += c0
	return v
}

func (v *fe) add(a, b *fe) *fe {
	v[0] = a[0] + b[0]
	v[1] = a[1] + b[1]
	v[2] = a[2] + b[2]
	v[3] = a[3] + b[3]
	v[4] = a[4] + b[4]
	return v.carryPropagate()
}

func (v *fe) sub(a, b *fe) *fe {
	// Add 2*p before subtracting so each limb stays strictly non-negative.
	v[0] = (a[0] + 0xfffffffffffda) - b[0]
	v[1] = (a[1] + 0xffffffffffffe) - b[1]
	v[2] = (a[2] + 0xffffffffffffe) - b[2]
	v[3] = (a[3] + 0xffffffffffffe) - b[3]
	v[4] = (a[4] + 0xffffffffffffe) - b[4]
	return v.carryPropagate()
}

func (v *fe) neg(a *fe) *fe {
	return v.sub(&feZero, a)
}

func (v *fe) mul(a, b *fe) *fe {
	a0, a1, a2, a3, a4 := a[0], a[1], a[2], a[3], a[4]
	b0, b1, b2, b3, b4 := b[0], b[1], b[2], b[3], b[4]
	a1_19 := a1 * 19
	a2_19 := a2 * 19
	a3_19 := a3 * 19
	a4_19 := a4 * 19

	r0 := mul64(a0, b0)
	r0 = addMul64(r0, a1_19, b4)
	r0 = addMul64(r0, a2_19, b3)
	r0 = addMul64(r0, a3_19, b2)
	r0 = addMul64(r0, a4_19, b1)

	r1 := mul64(a0, b1)
	r1 = addMul64(r1, a1, b0)
	r1 = addMul64(r1, a2_19, b4)
	r1 = addMul64(r1, a3_19, b3)
	r1 = addMul64(r1, a4_19, b2)

	r2 := mul64(a0, b2)
	r2 = addMul64(r2, a1, b1)
	r2 = addMul64(r2, a2, b0)
	r2 = addMul64(r2, a3_19, b4)
	r2 = addMul64(r2, a4_19, b3)

	r3 := mul64(a0, b3)
	r3 = addMul64(r3, a1, b2)
	r3 = addMul64(r3, a2, b1)
	r3 = addMul64(r3, a3, b0)
	r3 = addMul64(r3, a4_19, b4)

	r4 := mul64(a0, b4)
	r4 = addMul64(r4, a1, b3)
	r4 = addMul64(r4, a2, b2)
	r4 = addMul64(r4, a3, b1)
	r4 = addMul64(r4, a4, b0)

	c0 := shiftRight51(r0)
	lo, c := bits.Add64(r1.lo, c0, 0)
	r1.lo, r1.hi = lo, r1.hi+c
	c1 := shiftRight51(r1)
	lo, c = bits.Add64(r2.lo, c1, 0)
	r2.lo, r2.hi = lo, r2.hi+c
	c2 := shiftRight51(r2)
	lo, c = bits.Add64(r3.lo, c2, 0)
	r3.lo, r3.hi = lo, r3.hi+c
	c3 := shiftRight51(r3)
	lo, c = bits.Add64(r4.lo, c3, 0)
	r4.lo, r4.hi = lo, r4.hi+c
	c4 := shiftRight51(r4)

	v[0] = (r0.lo & mask51) + c4*19
	v[1] = (r1.lo & mask51) + (v[0] >> 51)
	v[0] &= mask51
	v[2] = r2.lo & mask51
	v[3] = r3.lo & mask51
	v[4] = r4.lo & mask51
	return v
}

func (v *fe) square(a *fe) *fe {
	l0, l1, l2, l3, l4 := a[0], a[1], a[2], a[3], a[4]
	l0_2 := l0 * 2
	l1_2 := l1 * 2
	l1_38 := l1 * 38
	l2_38 := l2 * 38
	l3_19 := l3 * 19
	l3_38 := l3 * 38
	l4_19 := l4 * 19

	r0 := mul64(l0, l0)
	r0 = addMul64(r0, l1_38, l4)
	r0 = addMul64(r0, l2_38, l3)

	r1 := mul64(l0_2, l1)
	r1 = addMul64(r1, l2_38, l4)
	r1 = addMul64(r1, l3_19, l3)

	r2 := mul64(l0_2, l2)
	r2 = addMul64(r2, l1, l1)
	r2 = addMul64(r2, l3_38, l4)

	r3 := mul64(l0_2, l3)
	r3 = addMul64(r3, l1_2, l2)
	r3 = addMul64(r3, l4_19, l4)

	r4 := mul64(l0_2, l4)
	r4 = addMul64(r4, l1_2, l3)
	r4 = addMul64(r4, l2, l2)

	c0 := shiftRight51(r0)
	lo, c := bits.Add64(r1.lo, c0, 0)
	r1.lo, r1.hi = lo, r1.hi+c
	c1 := shiftRight51(r1)
	lo, c = bits.Add64(r2.lo, c1, 0)
	r2.lo, r2.hi = lo, r2.hi+c
	c2 := shiftRight51(r2)
	lo, c = bits.Add64(r3.lo, c2, 0)
	r3.lo, r3.hi = lo, r3.hi+c
	c3 := shiftRight51(r3)
	lo, c = bits.Add64(r4.lo, c3, 0)
	r4.lo, r4.hi = lo, r4.hi+c
	c4 := shiftRight51(r4)

	v[0] = (r0.lo & mask51) + c4*19
	v[1] = (r1.lo & mask51) + (v[0] >> 51)
	v[0] &= mask51
	v[2] = r2.lo & mask51
	v[3] = r3.lo & mask51
	v[4] = r4.lo & mask51
	return v
}

func (v *fe) pow22523(x *fe) *fe {
	var t0, t1, t2 fe
	t0.square(x)
	t1.square(&t0)
	t1.square(&t1)
	t1.mul(x, &t1)
	t0.mul(&t0, &t1)
	t0.square(&t0)
	t0.mul(&t1, &t0)
	t1.square(&t0)
	for range 4 {
		t1.square(&t1)
	}
	t0.mul(&t1, &t0)
	t1.square(&t0)
	for range 9 {
		t1.square(&t1)
	}
	t1.mul(&t1, &t0)
	t2.square(&t1)
	for range 19 {
		t2.square(&t2)
	}
	t1.mul(&t2, &t1)
	for range 10 {
		t1.square(&t1)
	}
	t0.mul(&t1, &t0)
	t1.square(&t0)
	for range 49 {
		t1.square(&t1)
	}
	t1.mul(&t1, &t0)
	t2.square(&t1)
	for range 99 {
		t2.square(&t2)
	}
	t1.mul(&t2, &t1)
	for range 50 {
		t1.square(&t1)
	}
	t0.mul(&t1, &t0)
	for range 2 {
		t0.square(&t0)
	}
	return v.mul(&t0, x)
}

func (v *fe) invert(z *fe) *fe {
	// z^(p-2) = z^(2^255 - 21) = (z^(2^252 - 3))^8 * z^3? No:
	// p-2 = 2^255 - 21 = 8*(2^252 - 3) + 3.
	var t, z2, z3 fe
	t.pow22523(z)
	t.square(&t)
	t.square(&t)
	t.square(&t)
	z2.square(z)
	z3.mul(&z2, z)
	return v.mul(&t, &z3)
}

func (v *fe) reduce() fe {
	t := *v
	t.carryPropagate()
	t.carryPropagate()
	// Compute t - p = t + 19 - 2^255.
	q := t[0] + 19
	r0 := q & mask51
	q >>= 51
	q += t[1]
	r1 := q & mask51
	q >>= 51
	q += t[2]
	r2 := q & mask51
	q >>= 51
	q += t[3]
	r3 := q & mask51
	q >>= 51
	q += t[4]
	r4 := q & mask51
	carry := q >> 51 // 1 iff t >= p
	mask := -carry
	t[0] = (t[0] &^ mask) | (r0 & mask)
	t[1] = (t[1] &^ mask) | (r1 & mask)
	t[2] = (t[2] &^ mask) | (r2 & mask)
	t[3] = (t[3] &^ mask) | (r3 & mask)
	t[4] = (t[4] &^ mask) | (r4 & mask)
	return t
}

func (v *fe) bytes() [32]byte {
	t := v.reduce()
	var out [32]byte
	out[0] = byte(t[0])
	out[1] = byte(t[0] >> 8)
	out[2] = byte(t[0] >> 16)
	out[3] = byte(t[0] >> 24)
	out[4] = byte(t[0] >> 32)
	out[5] = byte(t[0] >> 40)
	out[6] = byte((t[0] >> 48) | (t[1] << 3))
	out[7] = byte(t[1] >> 5)
	out[8] = byte(t[1] >> 13)
	out[9] = byte(t[1] >> 21)
	out[10] = byte(t[1] >> 29)
	out[11] = byte(t[1] >> 37)
	out[12] = byte((t[1] >> 45) | (t[2] << 6))
	out[13] = byte(t[2] >> 2)
	out[14] = byte(t[2] >> 10)
	out[15] = byte(t[2] >> 18)
	out[16] = byte(t[2] >> 26)
	out[17] = byte(t[2] >> 34)
	out[18] = byte(t[2] >> 42)
	out[19] = byte((t[2] >> 50) | (t[3] << 1))
	out[20] = byte(t[3] >> 7)
	out[21] = byte(t[3] >> 15)
	out[22] = byte(t[3] >> 23)
	out[23] = byte(t[3] >> 31)
	out[24] = byte(t[3] >> 39)
	out[25] = byte((t[3] >> 47) | (t[4] << 4))
	out[26] = byte(t[4] >> 4)
	out[27] = byte(t[4] >> 12)
	out[28] = byte(t[4] >> 20)
	out[29] = byte(t[4] >> 28)
	out[30] = byte(t[4] >> 36)
	out[31] = byte(t[4] >> 44)
	return out
}

// setCanonicalBytes decodes a 255-bit little-endian integer (ignoring bit 255,
// which RFC 8032 uses for the x sign bit) and rejects values >= p.
func (v *fe) setCanonicalBytes(in []byte) error {
	if len(in) != 32 {
		return errors.New("field element must be 32 bytes")
	}
	var masked [32]byte
	copy(masked[:], in)
	masked[31] &= 0x7f
	v[0] = binary.LittleEndian.Uint64(masked[0:8]) & mask51
	v[1] = (binary.LittleEndian.Uint64(masked[6:14]) >> 3) & mask51
	v[2] = (binary.LittleEndian.Uint64(masked[12:20]) >> 6) & mask51
	v[3] = (binary.LittleEndian.Uint64(masked[19:27]) >> 1) & mask51
	v[4] = (binary.LittleEndian.Uint64(masked[24:32]) >> 12) & mask51
	canon := v.bytes()
	if subtle.ConstantTimeCompare(masked[:], canon[:]) != 1 {
		return errors.New("non-canonical field element (>= p)")
	}
	return nil
}

func (v *fe) equal(u *fe) int {
	vb := v.bytes()
	ub := u.bytes()
	return subtle.ConstantTimeCompare(vb[:], ub[:])
}

func (v *fe) isZero() int {
	return v.equal(&feZero)
}

func (v *fe) isNegative() int {
	b := v.bytes()
	return int(b[0] & 1)
}

func (v *fe) cneg(a *fe, cond int) *fe {
	var neg fe
	neg.neg(a)
	return v.selectFE(&neg, a, cond)
}

func (v *fe) selectFE(a, b *fe, cond int) *fe {
	m := -uint64(cond & 1)
	v[0] = (b[0] &^ m) | (a[0] & m)
	v[1] = (b[1] &^ m) | (a[1] & m)
	v[2] = (b[2] &^ m) | (a[2] & m)
	v[3] = (b[3] &^ m) | (a[3] & m)
	v[4] = (b[4] &^ m) | (a[4] & m)
	return v
}
