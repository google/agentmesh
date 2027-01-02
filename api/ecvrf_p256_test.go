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
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"filippo.io/nistec"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// TestECVRFP256RFC9381Example10 verifies exact byte-for-byte conformance with
// RFC 9381 Appendix B.1 Example 10 (ECVRF-P256-SHA256-TAI, suite 0x01).
func TestECVRFP256RFC9381Example10(t *testing.T) {
	skBytes := mustHex(t, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
	wantPK := mustHex(t, "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
	alpha := mustHex(t, "73616d706c65") // "sample"
	wantPi := mustHex(t, "035b5c726e8c0e2c488a107c600578ee75cb702343c153cb1eb8dec77f4b5071b4a53f0a46f018bc2c56e58d383f2305e0975972c26feea0eb122fe7893c15af376b33edf7de17c6ea056d4d82de6bc02f")
	wantBeta := mustHex(t, "a3ad7b0ef73d8fc6655053ea22f9bede8c743f08bbed3d38821f0e16474b505e")

	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), skBytes)
	if err != nil {
		t.Fatalf("ecdsa.ParseRawPrivateKey: %v", err)
	}

	gotPK, err := ECVRFEncodePublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ECVRFEncodePublicKey: %v", err)
	}
	if !bytes.Equal(gotPK, wantPK) {
		t.Fatalf("PK mismatch:\ngot  %x\nwant %x", gotPK, wantPK)
	}

	parsedPK, err := ECVRFParsePublicKey(wantPK)
	if err != nil {
		t.Fatalf("ECVRFParsePublicKey: %v", err)
	}
	if fips140.Enabled() {
		if _, _, err := ECVRFProveP256(priv, alpha); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFProveP256 under FIPS = %v, want ErrECVRFDisabledInFIPS", err)
		}
		if _, err := ECVRFVerifyP256(parsedPK, alpha, wantPi); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFVerifyP256 under FIPS = %v, want ErrECVRFDisabledInFIPS", err)
		}
		if _, err := ECVRFProofToHashP256(wantPi); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFProofToHashP256 under FIPS = %v, want ErrECVRFDisabledInFIPS", err)
		}
		return
	}

	pi, beta, err := ECVRFProveP256(priv, alpha)
	if err != nil {
		t.Fatalf("ECVRFProveP256: %v", err)
	}
	if !bytes.Equal(pi, wantPi) {
		t.Fatalf("proof pi mismatch:\ngot  %x\nwant %x", pi, wantPi)
	}
	if !bytes.Equal(beta[:], wantBeta) {
		t.Fatalf("beta mismatch:\ngot  %x\nwant %x", beta, wantBeta)
	}

	gotBeta, err := ECVRFVerifyP256(parsedPK, alpha, pi)
	if err != nil {
		t.Fatalf("ECVRFVerifyP256: %v", err)
	}
	if !bytes.Equal(gotBeta[:], wantBeta) {
		t.Fatalf("verified beta mismatch:\ngot  %x\nwant %x", gotBeta, wantBeta)
	}
}

func TestECVRFP256NegativeCases(t *testing.T) {
	if fips140.Enabled() {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ECVRFProveP256(priv, []byte("fips")); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFProveP256 under FIPS = %v, want ErrECVRFDisabledInFIPS", err)
		}
		if _, err := ECVRFVerifyP256(&priv.PublicKey, []byte("fips"), make([]byte, ECVRFProofSizeP256)); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFVerifyP256 under FIPS = %v, want ErrECVRFDisabledInFIPS", err)
		}
		return
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alpha := []byte("agentmesh-partition-test")
	pi, _, err := ECVRFProveP256(priv, alpha)
	if err != nil {
		t.Fatal(err)
	}

	// Flip every single byte of the proof and verify rejection.
	for i := range pi {
		tampered := slices.Clone(pi)
		tampered[i] ^= 0x01
		if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, tampered); err == nil {
			t.Fatalf("expected failure when flipping proof byte %d", i)
		}
	}

	// Wrong public key.
	if _, err := ECVRFVerifyP256(&other.PublicKey, alpha, pi); err == nil {
		t.Fatal("expected failure with wrong public key")
	}
	// Wrong alpha.
	if _, err := ECVRFVerifyP256(&priv.PublicKey, []byte("other"), pi); err == nil {
		t.Fatal("expected failure with wrong alpha")
	}
	// Truncated / oversized proof.
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, pi[:len(pi)-1]); err == nil {
		t.Fatal("expected failure for truncated proof")
	}
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, append(slices.Clone(pi), 0x00)); err == nil {
		t.Fatal("expected failure for oversized proof")
	}
	// Non-canonical s >= q (0xff..ff > P-256 order).
	highS := slices.Clone(pi)
	for i := ECVRFPointSizeP256 + ECVRFChallengeSizeP256; i < ECVRFProofSizeP256; i++ {
		highS[i] = 0xff
	}
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, highS); err == nil {
		t.Fatal("expected failure for s >= q")
	}
	// Exact s == q boundary rejected (non-canonical) in both Verify and ProofToHash.
	exactQ := slices.Clone(pi)
	elliptic.P256().Params().N.FillBytes(exactQ[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256])
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, exactQ); err == nil {
		t.Fatal("expected failure for exact s == q")
	}
	if _, err := ECVRFProofToHashP256(exactQ); err == nil {
		t.Fatal("expected ECVRFProofToHashP256 failure for exact s == q")
	}
	// s == 0 / c == 0 boundary proofs rejected cleanly (no panic).
	zeroSC := slices.Clone(pi)
	clear(zeroSC[ECVRFPointSizeP256:ECVRFProofSizeP256])
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, zeroSC); err == nil {
		t.Fatal("expected failure for s == 0, c == 0")
	}
	zeroSNonZeroC := slices.Clone(pi)
	clear(zeroSNonZeroC[ECVRFPointSizeP256+ECVRFChallengeSizeP256 : ECVRFProofSizeP256])
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, zeroSNonZeroC); err == nil {
		t.Fatal("expected failure for s == 0, c != 0")
	}
	nonZeroSZeroC := slices.Clone(pi)
	clear(nonZeroSZeroC[ECVRFPointSizeP256 : ECVRFPointSizeP256+ECVRFChallengeSizeP256])
	if _, err := ECVRFVerifyP256(&priv.PublicKey, alpha, nonZeroSZeroC); err == nil {
		t.Fatal("expected failure for s != 0, c == 0")
	}
	// Forged (s=1, c=1) with Y=B exercises U = 1*B - 1*B == O inside ECVRFVerifyP256.
	genPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), nistec.NewP256Point().SetGenerator().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	uInfProof := slices.Clone(pi)
	clear(uInfProof[ECVRFPointSizeP256:ECVRFProofSizeP256])
	uInfProof[ECVRFPointSizeP256+ECVRFChallengeSizeP256-1] = 1 // c = 1
	uInfProof[ECVRFProofSizeP256-1] = 1                        // s = 1
	if _, err := ECVRFVerifyP256(genPub, alpha, uInfProof); err == nil {
		t.Fatal("expected failure when U = s*B - c*Y is identity")
	}
	// Uninitialized private key rejected.
	emptyPriv := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	if _, _, err := ECVRFProveP256(emptyPriv, alpha); err == nil {
		t.Fatal("expected failure for uninitialized private key")
	}
	// Wrong curve private key rejected.
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ECVRFProveP256(p384Priv, alpha); err == nil {
		t.Fatal("expected failure for P-384 private key")
	}
	// Uncompressed public key rejected.
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	if _, err := ECVRFParsePublicKey(uncompressed); err == nil {
		t.Fatal("expected failure for uncompressed public key")
	}
	// Uninitialized / identity public key rejected.
	idPub := &ecdsa.PublicKey{Curve: elliptic.P256()}
	if _, err := ECVRFEncodePublicKey(idPub); err == nil {
		t.Fatal("expected failure for uninitialized public key")
	}
	// Mismatched private key scalar / public coordinates rejected.
	rawD, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	badPriv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), rawD)
	if err != nil {
		t.Fatal(err)
	}
	badPriv.PublicKey = other.PublicKey
	if _, _, err := ECVRFProveP256(badPriv, alpha); err == nil {
		t.Fatal("expected failure for mismatched private/public coordinates")
	}
}

func TestECVRFP256PointHelpers(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPt, comp, err := p256PublicKeyPoint(&priv.PublicKey)
	if err != nil {
		t.Fatalf("p256PublicKeyPoint(valid): %v", err)
	}

	t.Run("p256ValidatedUncompressed", func(t *testing.T) {
		p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			name    string
			pub     *ecdsa.PublicKey
			wantErr bool
		}{
			{name: "valid_p256", pub: &priv.PublicKey, wantErr: false},
			{name: "nil_key", pub: nil, wantErr: true},
			{name: "wrong_curve_p384", pub: &p384Priv.PublicKey, wantErr: true},
			{name: "uninitialized_p256", pub: &ecdsa.PublicKey{Curve: elliptic.P256()}, wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := p256ValidatedUncompressed(tc.pub)
				if (err != nil) != tc.wantErr {
					t.Fatalf("p256ValidatedUncompressed err = %v, wantErr = %v", err, tc.wantErr)
				}
				if !tc.wantErr && (len(got) != 65 || got[0] != 0x04) {
					t.Fatalf("unexpected uncompressed length/prefix: len=%d", len(got))
				}
			})
		}
	})

	t.Run("p256CompressUncompressed", func(t *testing.T) {
		uncomp, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		badPrefix := slices.Clone(uncomp)
		badPrefix[0] = 0x02
		tests := []struct {
			name    string
			in      []byte
			wantErr bool
		}{
			{name: "valid_uncompressed", in: uncomp, wantErr: false},
			{name: "short_slice", in: uncomp[:64], wantErr: true},
			{name: "wrong_prefix", in: badPrefix, wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := p256CompressUncompressed(tc.in)
				if (err != nil) != tc.wantErr {
					t.Fatalf("p256CompressUncompressed err = %v, wantErr = %v", err, tc.wantErr)
				}
				if !tc.wantErr && got != comp {
					t.Fatalf("p256CompressUncompressed = %x, want %x", got, comp)
				}
			})
		}
	})

	t.Run("p256ParseCompressed", func(t *testing.T) {
		uncomp := make([]byte, 65)
		uncomp[0] = 0x04
		badPrefix := slices.Clone(comp[:])
		badPrefix[0] = 0x05
		tests := []struct {
			name    string
			raw     []byte
			wantErr bool
		}{
			{name: "valid_compressed", raw: comp[:], wantErr: false},
			{name: "infinity_single_zero", raw: []byte{0x00}, wantErr: true},
			{name: "uncompressed_rejected", raw: uncomp, wantErr: true},
			{name: "bad_prefix", raw: badPrefix, wantErr: true},
			{name: "off_curve_all_ff", raw: append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...), wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				pt, err := p256ParseCompressed(tc.raw)
				if (err != nil) != tc.wantErr {
					t.Fatalf("p256ParseCompressed err = %v, wantErr = %v", err, tc.wantErr)
				}
				if !tc.wantErr && pt.Equal(pubPt) != 1 {
					t.Fatal("parsed point did not match original public key point")
				}
			})
		}
	})

	t.Run("p256CompressPoint", func(t *testing.T) {
		got, err := p256CompressPoint(pubPt)
		if err != nil || got != comp {
			t.Fatalf("p256CompressPoint(valid) = (%x, %v), want %x", got, err, comp)
		}
		if _, err := p256CompressPoint(nil); err == nil {
			t.Fatal("p256CompressPoint(nil) expected error")
		}
		if _, err := p256CompressPoint(nistec.NewP256Point()); err == nil {
			t.Fatal("p256CompressPoint(infinity) expected error")
		}
		// P + (-P) also equals infinity and must be rejected.
		neg := nistec.NewP256Point().Negate(pubPt)
		sum := nistec.NewP256Point().Add(pubPt, neg)
		if _, err := p256CompressPoint(sum); err == nil {
			t.Fatal("p256CompressPoint(P + -P) expected error")
		}
	})

	t.Run("p256PublicKeyPoint", func(t *testing.T) {
		p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			name    string
			pub     *ecdsa.PublicKey
			wantErr bool
		}{
			{name: "valid_p256", pub: &priv.PublicKey, wantErr: false},
			{name: "nil_key", pub: nil, wantErr: true},
			{name: "wrong_curve_p384", pub: &p384Priv.PublicKey, wantErr: true},
			{name: "uninitialized_p256", pub: &ecdsa.PublicKey{Curve: elliptic.P256()}, wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := p256PublicKeyPoint(tc.pub)
				if (err != nil) != tc.wantErr {
					t.Fatalf("p256PublicKeyPoint err = %v, wantErr = %v", err, tc.wantErr)
				}
			})
		}
	})
}
