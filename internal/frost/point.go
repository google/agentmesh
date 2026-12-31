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
	"errors"
	"sync"
)

// point is an Ed25519 curve point in extended twisted Edwards coordinates
// (X:Y:Z:T) where x = X/Z, y = Y/Z, x*y = T/Z, and -x^2 + y^2 = 1 + d*x^2*y^2.
type point struct {
	x, y, z, t fe
}

type affineNiels struct {
	yPlusX, yMinusX, t2d fe
}

var (
	pointIdentity = point{x: feZero, y: feOne, z: feOne, t: feZero}
	pointBase     = point{
		x: fe{1738742601995546, 1146398526822698, 2070867633025821, 562264141797630, 587772402128613},
		y: fe{1801439850948184, 1351079888211148, 450359962737049, 900719925474099, 1801439850948198},
		z: feOne,
		t: fe{1841354044333475, 16398895984059, 755974180946558, 900171276175154, 1821297809914039},
	}

	baseTableOnce sync.Once
	baseTable     [64][8]affineNiels
)

func initBaseTable() {
	baseTableOnce.Do(func() {
		cur := pointBase
		for i := range 64 {
			acc := cur
			for j := range 8 {
				var zInv, x, y, xy fe
				zInv.invert(&acc.z)
				x.mul(&acc.x, &zInv)
				y.mul(&acc.y, &zInv)
				xy.mul(&x, &y)
				baseTable[i][j].yPlusX.add(&y, &x)
				baseTable[i][j].yMinusX.sub(&y, &x)
				baseTable[i][j].t2d.mul(&xy, &feD2)
				acc.add(&acc, &cur)
			}
			for range 4 {
				cur.double(&cur)
			}
		}
	})
}

func (p *point) setIdentity() *point {
	*p = pointIdentity
	return p
}

// add computes p + q using the complete unified twisted Edwards addition
// formula for a = -1 (Hisil et al. 2008, add-2008-hwcd-4).
func (p *point) add(a, b *point) *point {
	var y1mx1, y2mx2, y1px1, y2px2, A, B, C, D, E, F, G, H fe
	y1mx1.sub(&a.y, &a.x)
	y2mx2.sub(&b.y, &b.x)
	A.mul(&y1mx1, &y2mx2)

	y1px1.add(&a.y, &a.x)
	y2px2.add(&b.y, &b.x)
	B.mul(&y1px1, &y2px2)

	C.mul(&a.t, &feD2)
	C.mul(&C, &b.t)

	D.mul(&a.z, &b.z)
	D.add(&D, &D)

	E.sub(&B, &A)
	F.sub(&D, &C)
	G.add(&D, &C)
	H.add(&B, &A)

	p.x.mul(&E, &F)
	p.y.mul(&G, &H)
	p.t.mul(&E, &H)
	p.z.mul(&F, &G)
	return p
}

func (p *point) addAffineNiels(a *point, q *affineNiels) *point {
	var y1mx1, y1px1, A, B, C, D, E, F, G, H fe
	y1mx1.sub(&a.y, &a.x)
	A.mul(&y1mx1, &q.yMinusX)

	y1px1.add(&a.y, &a.x)
	B.mul(&y1px1, &q.yPlusX)

	C.mul(&a.t, &q.t2d)
	D.add(&a.z, &a.z)

	E.sub(&B, &A)
	F.sub(&D, &C)
	G.add(&D, &C)
	H.add(&B, &A)

	p.x.mul(&E, &F)
	p.y.mul(&G, &H)
	p.t.mul(&E, &H)
	p.z.mul(&F, &G)
	return p
}

// double computes 2*a (dbl-2008-hwcd).
func (p *point) double(a *point) *point {
	var A, B, C, D, E, F, G, H, xpy fe
	A.square(&a.x)
	B.square(&a.y)
	C.square(&a.z)
	C.add(&C, &C)
	D.neg(&A)
	xpy.add(&a.x, &a.y)
	E.square(&xpy)
	E.sub(&E, &A)
	E.sub(&E, &B)
	G.add(&D, &B)
	F.sub(&G, &C)
	H.sub(&D, &B)

	p.x.mul(&E, &F)
	p.y.mul(&G, &H)
	p.t.mul(&E, &H)
	p.z.mul(&F, &G)
	return p
}

func (p *point) neg(a *point) *point {
	p.x.neg(&a.x)
	p.y = a.y
	p.z = a.z
	p.t.neg(&a.t)
	return p
}

func (p *point) selectPoint(a, b *point, cond int) *point {
	p.x.selectFE(&a.x, &b.x, cond)
	p.y.selectFE(&a.y, &b.y, cond)
	p.z.selectFE(&a.z, &b.z, cond)
	p.t.selectFE(&a.t, &b.t, cond)
	return p
}

func selectAffineNiels(table *[8]affineNiels, digit int8) affineNiels {
	// Constant-time sign/abs: abs in [0, 8].
	sign := int(uint8(digit) >> 7)
	mask := -sign
	abs := (int(digit) + mask) ^ mask

	res := affineNiels{yPlusX: feOne, yMinusX: feOne, t2d: feZero}
	for i := 1; i <= 8; i++ {
		cond := subtle.ConstantTimeEq(int32(abs), int32(i))
		res.yPlusX.selectFE(&table[i-1].yPlusX, &res.yPlusX, cond)
		res.yMinusX.selectFE(&table[i-1].yMinusX, &res.yMinusX, cond)
		res.t2d.selectFE(&table[i-1].t2d, &res.t2d, cond)
	}
	// Conditional negate swaps yPlusX/yMinusX and negates t2d.
	var nyPlus, nyMinus, nt2d fe
	nyPlus.selectFE(&res.yMinusX, &res.yPlusX, sign)
	nyMinus.selectFE(&res.yPlusX, &res.yMinusX, sign)
	nt2d.cneg(&res.t2d, sign)
	res.yPlusX, res.yMinusX, res.t2d = nyPlus, nyMinus, nt2d
	return res
}

// scalarBaseMult computes s * B in constant time using the precomputed radix-16 table.
func (p *point) scalarBaseMult(s *scalar) *point {
	initBaseTable()
	digits := s.signedRadix16()
	p.setIdentity()
	for i := range 64 {
		q := selectAffineNiels(&baseTable[i], digits[i])
		p.addAffineNiels(p, &q)
	}
	return p
}

// scalarBaseMultVartime computes s * B using direct table indexing on PUBLIC
// scalars only (e.g. FROST share verification z_i). Never call on secret data.
func (p *point) scalarBaseMultVartime(s *scalar) *point {
	initBaseTable()
	digits := s.signedRadix16()
	p.setIdentity()
	for i := range 64 {
		d := digits[i]
		if d == 0 {
			continue
		}
		if d > 0 {
			p.addAffineNiels(p, &baseTable[i][d-1])
		} else {
			src := &baseTable[i][-d-1]
			var q affineNiels
			q.yPlusX = src.yMinusX
			q.yMinusX = src.yPlusX
			q.t2d.neg(&src.t2d)
			p.addAffineNiels(p, &q)
		}
	}
	return p
}

// doubleProj computes 2*a using only (x, y, z), leaving t untouched. Call
// double (not doubleProj) as the final step before an add, which reads t.
func (p *point) doubleProj(a *point) *point {
	var A, B, C, D, E, F, G, H, xpy fe
	A.square(&a.x)
	B.square(&a.y)
	C.square(&a.z)
	C.add(&C, &C)
	D.neg(&A)
	xpy.add(&a.x, &a.y)
	E.square(&xpy)
	E.sub(&E, &A)
	E.sub(&E, &B)
	G.add(&D, &B)
	F.sub(&G, &C)
	H.sub(&D, &B)

	p.x.mul(&E, &F)
	p.y.mul(&G, &H)
	p.z.mul(&F, &G)
	return p
}

// multiScalarMultVartime computes sum_k(scalars[k] * pts[k]) using signed
// radix-16 Straus interleaving (a single 252-doubling pass) on PUBLIC inputs
// only (binding factors, commitments, verifying shares). Never call on secrets.
func (p *point) multiScalarMultVartime(scalars []scalar, pts []point) *point {
	if len(scalars) != len(pts) {
		panic("frost: multiScalarMultVartime length mismatch")
	}
	n := len(scalars)
	if n == 0 {
		return p.setIdentity()
	}
	var stackTables [8][8]point
	var stackDigits [8][64]int8
	tables := stackTables[:n:n]
	digits := stackDigits[:n:n]
	if n > len(stackTables) {
		tables = make([][8]point, n)
		digits = make([][64]int8, n)
	}
	for k := range n {
		tables[k][0] = pts[k]
		for j := 1; j < 8; j++ {
			tables[k][j].add(&tables[k][j-1], &pts[k])
		}
		digits[k] = scalars[k].signedRadix16()
	}
	p.setIdentity()
	started := false
	var negPt point
	for i := 63; i >= 0; i-- {
		if started {
			p.doubleProj(p)
			p.doubleProj(p)
			p.doubleProj(p)
			p.double(p)
		}
		for k := range n {
			d := digits[k][i]
			if d == 0 {
				continue
			}
			if d > 0 {
				if !started {
					*p = tables[k][d-1]
					started = true
				} else {
					p.add(p, &tables[k][d-1])
				}
			} else {
				negPt.neg(&tables[k][-d-1])
				if !started {
					*p = negPt
					started = true
				} else {
					p.add(p, &negPt)
				}
			}
		}
	}
	return p
}

// scalarMult computes s * a in constant time using signed radix-16 windowing.
func (p *point) scalarMult(s *scalar, a *point) *point {
	var table [8]point
	table[0] = *a
	for i := 1; i < 8; i++ {
		table[i].add(&table[i-1], a)
	}
	digits := s.signedRadix16()
	p.setIdentity()
	for i := 63; i >= 0; i-- {
		if i < 63 {
			p.double(p)
			p.double(p)
			p.double(p)
			p.double(p)
		}
		d := digits[i]
		sign := int(uint8(d) >> 7)
		mask := -sign
		abs := (int(d) + mask) ^ mask
		var sel, negSel point
		sel.setIdentity()
		for j := 1; j <= 8; j++ {
			sel.selectPoint(&table[j-1], &sel, subtle.ConstantTimeEq(int32(abs), int32(j)))
		}
		negSel.neg(&sel)
		sel.selectPoint(&negSel, &sel, sign)
		p.add(p, &sel)
	}
	return p
}

func (p *point) equal(q *point) bool {
	var x1z2, x2z1, y1z2, y2z1 fe
	x1z2.mul(&p.x, &q.z)
	x2z1.mul(&q.x, &p.z)
	y1z2.mul(&p.y, &q.z)
	y2z1.mul(&q.y, &p.z)
	return (x1z2.equal(&x2z1) & y1z2.equal(&y2z1)) == 1
}

func (p *point) isIdentity() bool {
	return p.equal(&pointIdentity)
}

func (p *point) isSmallOrder() bool {
	var t point
	t.doubleProj(p)
	t.doubleProj(&t)
	t.double(&t)
	return t.isIdentity()
}

// isTorsionFree reports whether p lies strictly in the prime-order-l subgroup
// (i.e. l * p == O) using a public-input unsigned radix-16 scan of scalarL.
// Never call on secret points.
func (p *point) isTorsionFree() bool {
	var table [15]point
	table[0] = *p
	for i := 1; i < 15; i++ {
		table[i].add(&table[i-1], p)
	}
	var acc point
	acc.setIdentity()
	started := false
	for nib := 63; nib >= 0; nib-- {
		if started {
			acc.doubleProj(&acc)
			acc.doubleProj(&acc)
			acc.doubleProj(&acc)
			acc.double(&acc)
		}
		word := scalarL[nib/16]
		d := (word >> uint((nib%16)*4)) & 0xf
		if d == 0 {
			continue
		}
		if !started {
			acc = table[d-1]
			started = true
		} else {
			acc.add(&acc, &table[d-1])
		}
	}
	return acc.isIdentity()
}

func (p *point) bytes() [32]byte {
	var zInv, x, y fe
	zInv.invert(&p.z)
	x.mul(&p.x, &zInv)
	y.mul(&p.y, &zInv)
	out := y.bytes()
	out[31] |= byte(x.isNegative() << 7)
	return out
}

// setBytes decodes a strict RFC 8032 canonical compressed Ed25519 point.
func (p *point) setBytes(in []byte) error {
	if len(in) != 32 {
		return errors.New("ed25519 point must be 32 bytes")
	}
	var y fe
	if err := y.setCanonicalBytes(in); err != nil {
		return err
	}
	var y2, u, v, v2, v3, v6, v7, uv7, x, vx2, negU fe
	y2.square(&y)
	u.sub(&y2, &feOne)
	v.mul(&feD, &y2)
	v.add(&v, &feOne)

	v2.square(&v)
	v3.mul(&v2, &v)
	v6.square(&v3)
	v7.mul(&v6, &v)
	uv7.mul(&u, &v7)
	x.pow22523(&uv7)
	x.mul(&x, &v3)
	x.mul(&x, &u)

	vx2.square(&x)
	vx2.mul(&vx2, &v)
	negU.neg(&u)
	isEq := vx2.equal(&u)
	isNegEq := vx2.equal(&negU)
	if (isEq | isNegEq) == 0 {
		return errors.New("point is not on Ed25519 curve")
	}
	var xSqrtM1 fe
	xSqrtM1.mul(&x, &feSqrtM1)
	x.selectFE(&xSqrtM1, &x, isNegEq)

	sign := int(in[31] >> 7)
	if x.isZero() == 1 && sign == 1 {
		return errors.New("non-canonical negative zero x coordinate")
	}
	x.cneg(&x, x.isNegative()^sign)

	p.x = x
	p.y = y
	p.z = feOne
	p.t.mul(&x, &y)
	return nil
}
