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
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"filippo.io/edwards25519"
)

// All 8 canonical RFC 8032 small-order points on Ed25519 (order 1, 2, 4, 8).
var allEightSmallOrderHex = []string{
	"0100000000000000000000000000000000000000000000000000000000000000", // order 1 (identity)
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
	"0000000000000000000000000000000000000000000000000000000000000000", // order 4
	"0000000000000000000000000000000000000000000000000000000000000080", // order 4
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestScalarHelpers(t *testing.T) {
	tests := []struct {
		name     string
		val      uint64
		wantZero bool
	}{
		{name: "zero", val: 0, wantZero: true},
		{name: "one", val: 1, wantZero: false},
		{name: "max_id", val: 65535, wantZero: false},
		{name: "large_uint64", val: 1<<63 + 7, wantZero: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := scalarFromUint64(tc.val)
			if got := scalarIsZero(s); got != tc.wantZero {
				t.Fatalf("scalarIsZero(%d) = %v, want %v", tc.val, got, tc.wantZero)
			}
			b := scalarBytes(s)
			if !bytes.Equal(b[:], s.Bytes()) {
				t.Fatalf("scalarBytes mismatch: got %x want %x", b, s.Bytes())
			}
			zeroScalar(s)
			if !scalarIsZero(s) {
				t.Fatal("zeroScalar did not zero scalar")
			}
		})
	}
	if !scalarIsZero(nil) {
		t.Fatal("scalarIsZero(nil) = false, want true")
	}
	zeroScalar(nil) // must not panic
}

func TestInvertNonZeroScalar(t *testing.T) {
	r, err := randomNonZeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		in     *edwards25519.Scalar
		wantOK bool
	}{
		{name: "nil", in: nil, wantOK: false},
		{name: "zero", in: edwards25519.NewScalar(), wantOK: false},
		{name: "one", in: scalarFromUint64(1), wantOK: true},
		{name: "random", in: r, wantOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inv, ok := invertNonZeroScalar(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("invertNonZeroScalar ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			prod := edwards25519.NewScalar().Multiply(tc.in, inv)
			if prod.Equal(scalarOne) != 1 {
				t.Fatalf("a * inv != 1: %x", prod.Bytes())
			}
		})
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("rng failure") }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestRandomNonZeroScalar(t *testing.T) {
	tests := []struct {
		name    string
		rng     interface{ Read([]byte) (int, error) }
		wantErr bool
	}{
		{name: "crypto_rand", rng: rand.Reader, wantErr: false},
		{name: "failing_rng", rng: failReader{}, wantErr: true},
		{name: "all_zero_rng", rng: zeroReader{}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := randomNonZeroScalar(tc.rng)
			if (err != nil) != tc.wantErr {
				t.Fatalf("randomNonZeroScalar err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && scalarIsZero(s) {
				t.Fatal("randomNonZeroScalar returned zero")
			}
		})
	}
}

func TestDecodeCanonicalPoint(t *testing.T) {
	gen := edwards25519.NewGeneratorPoint()
	genBytes := pointBytes(gen)
	nonCanonY := bytes.Repeat([]byte{0xff}, 32)
	nonCanonY[0] = 0xed
	nonCanonY[31] = 0x7f
	maxUnreducedY := bytes.Repeat([]byte{0xff}, 32)
	maxUnreducedY[31] = 0x7f
	negZeroX := make([]byte, 32)
	negZeroX[0] = 1
	negZeroX[31] = 0x80
	negZeroOrder2 := bytes.Repeat([]byte{0xff}, 32)
	negZeroOrder2[0] = 0xec

	tests := []struct {
		name    string
		in      []byte
		wantErr bool
	}{
		{name: "generator", in: genBytes[:], wantErr: false},
		{name: "identity", in: mustDecodeHex(t, allEightSmallOrderHex[0]), wantErr: false},
		{name: "short_slice", in: genBytes[:31], wantErr: true},
		{name: "non_canonical_y_eq_p", in: nonCanonY, wantErr: true},
		{name: "non_canonical_y_max", in: maxUnreducedY, wantErr: true},
		{name: "negative_zero_x", in: negZeroX, wantErr: true},
		{name: "negative_zero_order2", in: negZeroOrder2, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := decodeCanonicalPoint(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("decodeCanonicalPoint err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && !bytes.Equal(p.Bytes(), tc.in) {
				t.Fatalf("round-trip mismatch: got %x want %x", p.Bytes(), tc.in)
			}
		})
	}
}

func TestSmallOrderTorsionFreeAndDecodePrimeOrderPoint(t *testing.T) {
	gen := edwards25519.NewGeneratorPoint()
	if isSmallOrder(gen) || !isTorsionFree(gen) {
		t.Fatal("generator must be non-small-order and torsion-free")
	}
	if !isSmallOrder(nil) || isTorsionFree(nil) {
		t.Fatal("nil point must fail small-order and torsion-free checks")
	}
	genBytes := pointBytes(gen)
	if _, err := decodePrimeOrderPoint(genBytes[:]); err != nil {
		t.Fatalf("decodePrimeOrderPoint(generator): %v", err)
	}

	for i, h := range allEightSmallOrderHex {
		raw := mustDecodeHex(t, h)
		pt, err := decodeCanonicalPoint(raw)
		if err != nil {
			t.Fatalf("small-order[%d] decodeCanonicalPoint: %v", i, err)
		}
		if !isSmallOrder(pt) {
			t.Fatalf("small-order[%d] (%s) not detected by isSmallOrder", i, h)
		}
		// Only the identity (index 0) satisfies l*O == O; orders 2, 4, 8 are NOT torsion-free.
		wantTF := i == 0
		if gotTF := isTorsionFree(pt); gotTF != wantTF {
			t.Fatalf("small-order[%d] isTorsionFree = %v, want %v", i, gotTF, wantTF)
		}
		if _, err := decodePrimeOrderPoint(raw); err == nil {
			t.Fatalf("decodePrimeOrderPoint accepted small-order[%d]", i)
		}
		if i > 0 {
			mixed := edwards25519.NewIdentityPoint().Add(gen, pt)
			if isSmallOrder(mixed) {
				t.Fatalf("mixed B + small-order[%d] reported small-order", i)
			}
			if isTorsionFree(mixed) {
				t.Fatalf("mixed B + small-order[%d] reported torsion-free", i)
			}
			mb := pointBytes(mixed)
			if _, err := decodePrimeOrderPoint(mb[:]); err == nil {
				t.Fatalf("decodePrimeOrderPoint accepted mixed B + small-order[%d]", i)
			}
		}
	}
}
