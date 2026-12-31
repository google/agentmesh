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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"math/big"
	"testing"
)

func signECDSARaw(t *testing.T, priv *ecdsa.PrivateKey, msg []byte, forceHighS bool) []byte {
	t.Helper()
	var digest []byte
	switch priv.Curve {
	case elliptic.P256():
		d := sha256.Sum256(msg)
		digest = d[:]
	case elliptic.P384():
		d := sha512.Sum384(msg)
		digest = d[:]
	case elliptic.P521():
		d := sha512.Sum512(msg)
		digest = d[:]
	default:
		t.Fatalf("unexpected curve %v", priv.Curve)
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	order := priv.Curve.Params().N
	halfOrder := new(big.Int).Rsh(order, 1)
	if forceHighS && s.Cmp(halfOrder) <= 0 {
		s = new(big.Int).Sub(order, s)
	} else if !forceHighS && s.Cmp(halfOrder) > 0 {
		s = new(big.Int).Sub(order, s)
	}
	der, err := asn1.Marshal(ecdsaDERSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}
	return der
}

func TestNormalizeECDSALowS(t *testing.T) {
	msg := []byte("agentmesh-low-s-test")
	curves := []struct {
		name  string
		curve elliptic.Curve
	}{
		{"P-256", elliptic.P256()},
		{"P-384", elliptic.P384()},
		{"P-521", elliptic.P521()},
	}
	for _, c := range curves {
		priv, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", c.name, err)
		}
		lowSig := signECDSARaw(t, priv, msg, false)
		highSig := signECDSARaw(t, priv, msg, true)

		// Non-canonical DER: trailing zero byte appended.
		trailingSig := append(append([]byte(nil), lowSig...), 0x00)
		zeroS, _ := asn1.Marshal(ecdsaDERSignature{R: big.NewInt(1), S: big.NewInt(0)})
		outOfRangeR, _ := asn1.Marshal(ecdsaDERSignature{R: new(big.Int).Set(c.curve.Params().N), S: big.NewInt(1)})

		cases := []struct {
			name    string
			curve   elliptic.Curve
			sig     []byte
			wantErr bool
		}{
			{"low-S unchanged", c.curve, lowSig, false},
			{"high-S normalized", c.curve, highSig, false},
			{"empty sig", c.curve, nil, true},
			{"oversized sig", c.curve, make([]byte, 200), true},
			{"trailing bytes", c.curve, trailingSig, true},
			{"zero S", c.curve, zeroS, true},
			{"R equals order", c.curve, outOfRangeR, true},
		}
		for _, tc := range cases {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				got, err := NormalizeECDSALowS(tc.curve, tc.sig)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("NormalizeECDSALowS succeeded, want error")
					}
					return
				}
				if err != nil {
					t.Fatalf("NormalizeECDSALowS: %v", err)
				}
				if err := VerifyECDSAStrictLowS(&priv.PublicKey, msg, got); err != nil {
					t.Fatalf("VerifyECDSAStrictLowS after normalize: %v", err)
				}
			})
		}
	}

	t.Run("unsupported curve", func(t *testing.T) {
		if _, err := NormalizeECDSALowS(elliptic.P224(), []byte{0x30, 0x06}); err == nil {
			t.Fatal("expected error for P-224")
		}
		if _, err := NormalizeECDSALowS(nil, []byte{0x30, 0x06}); err == nil {
			t.Fatal("expected error for nil curve")
		}
	})
}

func TestVerifyECDSAStrictLowS(t *testing.T) {
	msg := []byte("agentmesh-verify-low-s")
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
	}{
		{"P-256", elliptic.P256()},
		{"P-384", elliptic.P384()},
		{"P-521", elliptic.P521()},
	} {
		priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", tc.name, err)
		}
		lowSig := signECDSARaw(t, priv, msg, false)
		highSig := signECDSARaw(t, priv, msg, true)

		subcases := []struct {
			name    string
			pub     *ecdsa.PublicKey
			payload []byte
			sig     []byte
			wantErr bool
		}{
			{"valid low-S", &priv.PublicKey, msg, lowSig, false},
			{"high-S rejected", &priv.PublicKey, msg, highSig, true},
			{"wrong payload", &priv.PublicKey, []byte("other"), lowSig, true},
			{"nil key", nil, msg, lowSig, true},
			{"nil coordinates", &ecdsa.PublicKey{Curve: tc.curve}, msg, lowSig, true},
			{"empty sig", &priv.PublicKey, msg, nil, true},
		}
		for _, sc := range subcases {
			t.Run(tc.name+"/"+sc.name, func(t *testing.T) {
				err := VerifyECDSAStrictLowS(sc.pub, sc.payload, sc.sig)
				if (err != nil) != sc.wantErr {
					t.Fatalf("VerifyECDSAStrictLowS err=%v, wantErr=%v", err, sc.wantErr)
				}
			})
		}
	}
}

func TestValidateEd25519PublicKey(t *testing.T) {
	validPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	negZero1 := [32]byte{0x01}
	negZero1[31] = 0x80
	negZeroPMinus1 := bytes.Repeat([]byte{0xff}, 32)
	negZeroPMinus1[0] = 0xec
	nonCanonicalP := bytes.Repeat([]byte{0xff}, 32)
	nonCanonicalP[0] = 0xed
	nonCanonicalP[31] = 0x7f
	order2 := bytes.Repeat([]byte{0xff}, 32)
	order2[0] = 0xec
	order2[31] = 0x7f
	order8 := []byte{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	}

	cases := []struct {
		name    string
		pub     []byte
		wantErr bool
	}{
		{"valid key", validPub, false},
		{"short key", []byte{1, 2, 3}, true},
		{"long key", make([]byte, 33), true},
		{"small-order zero (order 4)", make([]byte, 32), true},
		{"small-order identity (order 1)", append([]byte{0x01}, make([]byte, 31)...), true},
		{"small-order p-1 (order 2)", order2, true},
		{"small-order order 8", order8, true},
		{"negative zero y=1", negZero1[:], true},
		{"negative zero y=p-1", negZeroPMinus1, true},
		{"non-canonical y=p", nonCanonicalP, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEd25519PublicKey(tc.pub)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateEd25519PublicKey(%s) err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}
