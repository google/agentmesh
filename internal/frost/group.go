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

	"filippo.io/edwards25519"
)

var (
	identityPoint = edwards25519.NewIdentityPoint()
	scalarZero    = edwards25519.NewScalar()
	scalarOne     = scalarFromUint64(1)
	// scalarLMinus1 equals l - 1 = -1 mod l. For any Ed25519 curve point P,
	// ((l - 1) * P) + P = l * P equals the identity iff P lies strictly in the
	// prime-order-l subgroup (no order 2, 4, or 8 torsion component).
	scalarLMinus1 = edwards25519.NewScalar().Negate(scalarOne)
)

func zeroScalar(s *edwards25519.Scalar) {
	if s != nil {
		*s = edwards25519.Scalar{}
	}
}

func scalarIsZero(s *edwards25519.Scalar) bool {
	if s == nil {
		return true
	}
	return s.Equal(scalarZero) == 1
}

func scalarFromUint64(x uint64) *edwards25519.Scalar {
	var b [32]byte
	binary.LittleEndian.PutUint64(b[:8], x)
	s, err := edwards25519.NewScalar().SetCanonicalBytes(b[:])
	if err != nil {
		panic("frost: uint64 failed canonical scalar encoding: " + err.Error())
	}
	return s
}

func scalarBytes(s *edwards25519.Scalar) [32]byte {
	var out [32]byte
	copy(out[:], s.Bytes())
	return out
}

func pointBytes(p *edwards25519.Point) [32]byte {
	var out [32]byte
	copy(out[:], p.Bytes())
	return out
}

func invertNonZeroScalar(a *edwards25519.Scalar) (*edwards25519.Scalar, bool) {
	if scalarIsZero(a) {
		return nil, false
	}
	return edwards25519.NewScalar().Invert(a), true
}

func randomNonZeroScalar(rng io.Reader) (*edwards25519.Scalar, error) {
	var buf [64]byte
	defer clear(buf[:])
	for range 64 {
		if _, err := io.ReadFull(rng, buf[:]); err != nil {
			return nil, err
		}
		s, err := edwards25519.NewScalar().SetUniformBytes(buf[:])
		if err != nil {
			return nil, err
		}
		if !scalarIsZero(s) {
			return s, nil
		}
	}
	return nil, errors.New("RNG failed to produce non-zero scalar")
}

// decodeCanonicalPoint decodes a strict RFC 8032 canonical compressed Ed25519
// point, rejecting non-canonical y >= p and negative zero x encodings.
func decodeCanonicalPoint(in []byte) (*edwards25519.Point, error) {
	if len(in) != 32 {
		return nil, errors.New("ed25519 point must be 32 bytes")
	}
	p, err := edwards25519.NewIdentityPoint().SetBytes(in)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(p.Bytes(), in) != 1 {
		return nil, errors.New("non-canonical ed25519 point encoding")
	}
	return p, nil
}

// isSmallOrder reports whether p is one of the 8 low-order torsion points
// (8 * p == O, including the identity).
func isSmallOrder(p *edwards25519.Point) bool {
	if p == nil {
		return true
	}
	return edwards25519.NewIdentityPoint().MultByCofactor(p).Equal(identityPoint) == 1
}

// isTorsionFree reports whether p lies strictly in the prime-order-l subgroup
// (l * p == O).
func isTorsionFree(p *edwards25519.Point) bool {
	if p == nil {
		return false
	}
	acc := edwards25519.NewIdentityPoint().ScalarMult(scalarLMinus1, p)
	acc.Add(acc, p)
	return acc.Equal(identityPoint) == 1
}

// decodePrimeOrderPoint decodes a strict canonical Ed25519 point and verifies
// that it is neither small-order nor contaminated with a torsion component.
func decodePrimeOrderPoint(in []byte) (*edwards25519.Point, error) {
	p, err := decodeCanonicalPoint(in)
	if err != nil {
		return nil, err
	}
	if isSmallOrder(p) || !isTorsionFree(p) {
		return nil, errors.New("ed25519 point is small-order or not in prime-order subgroup")
	}
	return p, nil
}
