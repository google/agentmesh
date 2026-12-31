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

package controlplane

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	sevsnpverify "github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/go-cose"
	"google.golang.org/protobuf/proto"
)

func TestCOSEAlgorithmForPublicKey(t *testing.T) {
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521Key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)

	tests := []struct {
		name    string
		pub     stdcrypto.PublicKey
		wantAlg cose.Algorithm
		wantErr bool
	}{
		{name: "p256", pub: &p256Key.PublicKey, wantAlg: cose.AlgorithmES256},
		{name: "p384", pub: &p384Key.PublicKey, wantAlg: cose.AlgorithmES384},
		{name: "p521", pub: &p521Key.PublicKey, wantAlg: cose.AlgorithmES512},
		{name: "ed25519", pub: edPub, wantAlg: cose.AlgorithmEdDSA},
		{name: "rsa2048", pub: &rsa2048.PublicKey, wantAlg: cose.AlgorithmPS256},
		{name: "rsa_too_small", pub: &rsa.PublicKey{N: big.NewInt(17), E: 65537}, wantErr: true},
		{name: "unsupported_type", pub: "not-a-key", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := coseAlgorithmForPublicKey(tc.pub)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got alg=%v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantAlg {
				t.Fatalf("got %v, want %v", got, tc.wantAlg)
			}
		})
	}
}

func TestEncodeDecodeCOSEPublicKey(t *testing.T) {
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	tests := []struct {
		name string
		pub  stdcrypto.PublicKey
	}{
		{name: "ecdsa_p256", pub: &p256Key.PublicKey},
		{name: "ed25519", pub: edPub},
		{name: "rsa_2048", pub: &rsaKey.PublicKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := encodeCOSEPublicKey(tc.pub)
			if err != nil {
				t.Fatalf("encodeCOSEPublicKey: %v", err)
			}
			got, err := decodeCOSEPublicKey(raw)
			if err != nil {
				t.Fatalf("decodeCOSEPublicKey: %v", err)
			}
			wantHash, wantAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(tc.pub)
			if err != nil {
				t.Fatalf("want hash: %v", err)
			}
			gotHash, gotAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(got)
			if err != nil {
				t.Fatalf("got hash: %v", err)
			}
			if gotAlg != wantAlg || gotHash != wantHash {
				t.Fatalf("round-trip mismatch: got (%s, %x), want (%s, %x)", gotAlg, gotHash, wantAlg, wantHash)
			}
			// Trailing bytes MUST fail CBOR decoding.
			if _, err := decodeCOSEPublicKey(append(raw, 0x00)); err == nil {
				t.Fatal("decodeCOSEPublicKey accepted trailing bytes")
			}
		})
	}

	t.Run("invalid_inputs", func(t *testing.T) {
		// Regression for F-03: {1: 2, -1: "x"} panicked inside go-cose Key.UnmarshalCBOR.
		crashVec, _ := hwCBOREncMode.Marshal(map[int64]any{1: 2, -1: "x"})
		offCurveEC2, _ := hwCBOREncMode.Marshal(coseEC2Key{
			Kty: coseKeyTypeEC2, Alg: int64(cose.AlgorithmES256), Crv: int64(cose.CurveP256),
			X: bytes.Repeat([]byte{0x01}, 32), Y: bytes.Repeat([]byte{0x02}, 32),
		})
		wrongAlgEC2, _ := hwCBOREncMode.Marshal(coseEC2Key{
			Kty: coseKeyTypeEC2, Alg: int64(cose.AlgorithmES384), Crv: int64(cose.CurveP256),
			X: bytes.Repeat([]byte{0x01}, 32), Y: bytes.Repeat([]byte{0x02}, 32),
		})
		leadingZeroRSA, _ := hwCBOREncMode.Marshal(coseRSAKey{
			Kty: coseKeyTypeRSA, Alg: int64(cose.AlgorithmPS256),
			N: append([]byte{0x00}, bytes.Repeat([]byte{0xff}, 256)...),
			E: []byte{0x01, 0x00, 0x01},
		})
		wrongAlgRSA, _ := hwCBOREncMode.Marshal(coseRSAKey{
			Kty: coseKeyTypeRSA, Alg: int64(cose.AlgorithmES256),
			N: bytes.Repeat([]byte{0xff}, 256),
			E: []byte{0x01, 0x00, 0x01},
		})
		badCases := [][]byte{
			nil,
			{},
			{0xff},
			// Duplicate map key {1: 3, 1: 3}
			{0xa2, 0x01, 0x03, 0x01, 0x03},
			crashVec,
			offCurveEC2,
			wrongAlgEC2,
			leadingZeroRSA,
			wrongAlgRSA,
		}
		for i, raw := range badCases {
			if _, err := decodeCOSEPublicKey(raw); err == nil {
				t.Fatalf("case %d: decodeCOSEPublicKey unexpectedly succeeded", i)
			}
		}
	})
}

func TestCOSESign1UnmarshalVerifyAndX5Chain(t *testing.T) {
	_, chainP256, signerP256 := generateTestCertChain(t, "COSE-Root", "COSE-Leaf-P256", 32)
	_, chainP384, signerP384 := generateTestCertChainWithCurve(t, "COSE-Root-384", "COSE-Leaf-P384", 32, elliptic.P384())
	leafP256, err := x509.ParseCertificate(chainP256[0])
	if err != nil {
		t.Fatal(err)
	}
	leafP384, err := x509.ParseCertificate(chainP384[0])
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("cose-payload-test")
	x5c := []any{chainP256[0], chainP256[1]}

	tests := []struct {
		name    string
		build   func() []byte
		leaf    *x509.Certificate
		wantErr bool
	}{
		{
			name: "tagged_valid",
			build: func() []byte {
				b, err := signCOSESign1(signerP256, cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelX5Chain: x5c}}, payload, true)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
			leaf: leafP256,
		},
		{
			name: "untagged_valid",
			build: func() []byte {
				b, err := signCOSESign1(signerP384, cose.Headers{}, payload, false)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
			leaf: leafP384,
		},
		{
			name: "curve_alg_mismatch_rejected",
			build: func() []byte {
				// Signed with ES256, verified with P-384 leaf certificate.
				b, err := signCOSESign1(signerP256, cose.Headers{}, payload, true)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
			leaf:    leafP384,
			wantErr: true,
		},
		{
			name: "unsupported_critical_header_rejected",
			build: func() []byte {
				b, err := signCOSESign1(signerP256, cose.Headers{
					Protected: cose.ProtectedHeader{
						cose.HeaderLabelCritical: []any{int64(999)},
						int64(999):               "custom",
					},
				}, payload, true)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
			leaf:    leafP256,
			wantErr: true,
		},
		{
			name: "unprotected_alg_rejected",
			build: func() []byte {
				b, err := signCOSESign1(signerP256, cose.Headers{
					Unprotected: cose.UnprotectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256},
				}, payload, true)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
			leaf:    leafP256,
			wantErr: true,
		},
		{
			name:    "invalid_prefix_rejected",
			build:   func() []byte { return []byte{0xa0} },
			leaf:    leafP256,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.build()
			msg, err := unmarshalCOSESign1(raw)
			if err != nil {
				if !tc.wantErr {
					t.Fatalf("unmarshalCOSESign1: %v", err)
				}
				return
			}
			err = verifyCOSESign1(msg, tc.leaf, cose.HeaderLabelAlgorithm, cose.HeaderLabelX5Chain)
			if tc.wantErr && err == nil {
				t.Fatal("verifyCOSESign1 succeeded, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("verifyCOSESign1: %v", err)
			}
		})
	}

	x5Tests := []struct {
		name    string
		headers cose.Headers
		wantLen int
		wantErr bool
	}{
		{
			name:    "single_cert_in_protected",
			headers: cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelX5Chain: chainP256[0]}},
			wantLen: 1,
		},
		{
			name:    "array_in_unprotected",
			headers: cose.Headers{Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: x5c}},
			wantLen: 2,
		},
		{
			name: "ambiguous_both_headers_rejected",
			headers: cose.Headers{
				Protected:   cose.ProtectedHeader{cose.HeaderLabelX5Chain: chainP256[0]},
				Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: chainP256[0]},
			},
			wantErr: true,
		},
		{
			name:    "missing_rejected",
			headers: cose.Headers{},
			wantErr: true,
		},
		{
			name:    "empty_array_rejected",
			headers: cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelX5Chain: []any{}}},
			wantErr: true,
		},
		{
			name:    "non_bytes_element_rejected",
			headers: cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelX5Chain: []any{"bad"}}},
			wantErr: true,
		},
	}
	for _, tc := range x5Tests {
		t.Run("x5chain_"+tc.name, func(t *testing.T) {
			got, err := extractCOSEX5Chain(tc.headers)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("extractCOSEX5Chain succeeded (%d certs), want error", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("extractCOSEX5Chain: %v", err)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("len = %d, want %d", len(got), tc.wantLen)
			}
		})
	}
}

func TestNitroHardwareEvidenceVerification(t *testing.T) {
	now := time.Now().UTC()
	roots, chainDER, nsmSigner := generateTestCertChainWithCurve(t, "AWS-Nitro-Root", "AWS-Nitro-NSM", 64, elliptic.P384())
	hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := HardwareBindingNonce([]byte("nitro-test-challenge"))
	pcr0 := sha512.Sum384([]byte("nitro-enclave-image-eif"))
	pcr1 := sha512.Sum384([]byte("nitro-linux-kernel"))
	pcr2 := sha512.Sum384([]byte("nitro-workload-app"))
	zero48 := make([]byte, 48)

	cfg := HardwareAttestationConfig{TrustedNitroRoots: roots}

	tests := []struct {
		name    string
		build   func() *api.HardwareEvidence
		wantErr bool
	}{
		{
			name: "valid_nitro_cose_sign1",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "i-0123456789-enc01", pcr0[:], pcr1[:], pcr2[:], chainDER, nsmSigner)
				if err != nil {
					t.Fatalf("BuildNitroHardwareEvidence: %v", err)
				}
				return ev
			},
		},
		{
			name: "debug_mode_zero_pcr0_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "i-debug-enc", zero48, pcr1[:], pcr2[:], chainDER, nsmSigner)
				if err != nil {
					t.Fatalf("BuildNitroHardwareEvidence(debug): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
		{
			name: "empty_module_id_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "", pcr0[:], pcr1[:], pcr2[:], chainDER, nsmSigner)
				if err != nil {
					t.Fatalf("BuildNitroHardwareEvidence(empty module): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
		{
			name: "forged_tuple_digest_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "i-0123456789-enc01", pcr0[:], pcr1[:], pcr2[:], chainDER, nsmSigner)
				if err != nil {
					t.Fatalf("BuildNitroHardwareEvidence: %v", err)
				}
				forged := sha256.Sum256([]byte("forged-nitro"))
				ev.TupleDigest = forged[:]
				return ev
			},
			wantErr: true,
		},
		{
			name: "tampered_cose_signature_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "i-0123456789-enc01", pcr0[:], pcr1[:], pcr2[:], chainDER, nsmSigner)
				if err != nil {
					t.Fatalf("BuildNitroHardwareEvidence: %v", err)
				}
				doc := ev.GetNitro().GetCoseSign1Doc()
				doc[len(doc)-1] ^= 0xff
				return ev
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			posture, err := VerifyHardwareEvidenceWithConfig(cfg, tc.build(), nonce, now)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got posture=%+v", posture)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantTuple := NitroMeasuredTupleDigest(pcr0[:], pcr1[:], pcr2[:])
			if posture.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE || posture.Family != "nitro" || !bytes.Equal(posture.TupleDigest, wantTuple[:]) {
				t.Fatalf("unexpected Nitro posture: %+v", posture)
			}
		})
	}

	t.Run("nitro_timestamp_validation", func(t *testing.T) {
		ev, _, err := BuildNitroHardwareEvidence(nonce, &hwKey.PublicKey, "i-ts-enc", pcr0[:], pcr1[:], pcr2[:], chainDER, nsmSigner)
		if err != nil {
			t.Fatal(err)
		}
		// Timestamp outside +/-15m skew MUST fail.
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now.Add(30*time.Minute)); err == nil {
			t.Fatal("Nitro verifier accepted attestation exceeding clock skew")
		}
		// Timestamp == 0 MUST fail.
		td := NitroMeasuredTupleDigest(pcr0[:], pcr1[:], pcr2[:])
		hwHash, _, _, _ := api.ComputeHardwareKeyHashFromPublicKey(&hwKey.PublicKey)
		rd := ExecTupleReportData(nonce, td[:], hwHash[:])
		zeroTSPayload, _ := hwCBOREncMode.Marshal(nitroAttestationDoc{
			ModuleID: "i-zero-ts", Timestamp: 0, Digest: "SHA384",
			PCRs:        map[uint][]byte{0: pcr0[:], 1: pcr1[:], 2: pcr2[:]},
			Certificate: chainDER[0], CABundle: chainDER[1:],
			UserData: rd[:], Nonce: nonce,
		})
		zeroTSDoc, err := signCOSESign1(nsmSigner, cose.Headers{}, zeroTSPayload, false)
		if err != nil {
			t.Fatal(err)
		}
		evZeroTS := proto.Clone(ev).(*api.HardwareEvidence)
		evZeroTS.GetNitro().CoseSign1Doc = zeroTSDoc
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, evZeroTS, nonce, now); err == nil {
			t.Fatal("Nitro verifier accepted timestamp == 0")
		}
		// Nitro MUST reject x5chain in crit (F-13).
		critDoc, err := signCOSESign1(nsmSigner, cose.Headers{
			Protected: cose.ProtectedHeader{
				cose.HeaderLabelCritical: []any{cose.HeaderLabelX5Chain},
				cose.HeaderLabelX5Chain:  chainDER[0],
			},
		}, zeroTSPayload, false)
		if err != nil {
			t.Fatal(err)
		}
		evCrit := proto.Clone(ev).(*api.HardwareEvidence)
		evCrit.GetNitro().CoseSign1Doc = critDoc
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, evCrit, nonce, now); err == nil {
			t.Fatal("Nitro verifier accepted x5chain in crit header")
		}
	})
}

func TestOpenDICEHardwareEvidenceVerification(t *testing.T) {
	now := time.Now().UTC()
	roots, chainDER, diceSigner := generateTestCertChain(t, "OpenDICE-UDS-Root", "OpenDICE-CDI-Leaf", 64)
	hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := HardwareBindingNonce([]byte("open-dice-test-challenge"))
	codeHash := sha256.Sum256([]byte("open-dice-stage1-firmware"))

	cfg := HardwareAttestationConfig{TrustedOpenDICERoots: roots}

	tests := []struct {
		name    string
		build   func() *api.HardwareEvidence
		wantErr bool
	}{
		{
			name: "valid_normal_mode",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, codeHash[:], openDICEModeNormal, chainDER, diceSigner)
				if err != nil {
					t.Fatalf("BuildOpenDICEHardwareEvidence: %v", err)
				}
				return ev
			},
		},
		{
			name: "debug_mode_0x02_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, codeHash[:], 2, chainDER, diceSigner)
				if err != nil {
					t.Fatalf("BuildOpenDICEHardwareEvidence(debug): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
		{
			name: "not_configured_mode_0x00_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, codeHash[:], 0, chainDER, diceSigner)
				if err != nil {
					t.Fatalf("BuildOpenDICEHardwareEvidence(not configured): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
		{
			name: "recovery_mode_0x03_rejected",
			build: func() *api.HardwareEvidence {
				ev, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, codeHash[:], 3, chainDER, diceSigner)
				if err != nil {
					t.Fatalf("BuildOpenDICEHardwareEvidence(recovery): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
		{
			name: "untrusted_root_rejected",
			build: func() *api.HardwareEvidence {
				_, otherChain, otherSigner := generateTestCertChain(t, "Other-Root", "Other-Leaf", 16)
				ev, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, codeHash[:], openDICEModeNormal, otherChain, otherSigner)
				if err != nil {
					t.Fatalf("BuildOpenDICEHardwareEvidence(untrusted): %v", err)
				}
				return ev
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			posture, err := VerifyHardwareEvidenceWithConfig(cfg, tc.build(), nonce, now)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got posture=%+v", posture)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantTuple := OpenDICEMeasuredTupleDigest(codeHash[:])
			if posture.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE || posture.Family != "open_dice" || !bytes.Equal(posture.TupleDigest, wantTuple[:]) {
				t.Fatalf("unexpected OpenDICE posture: %+v", posture)
			}
		})
	}

	t.Run("non_standard_code_hash_length_rejected", func(t *testing.T) {
		badLenHash := bytes.Repeat([]byte{0xab}, 40)
		if _, _, err := BuildOpenDICEHardwareEvidence(nonce, &hwKey.PublicKey, badLenHash, openDICEModeNormal, chainDER, diceSigner); err == nil {
			t.Fatal("BuildOpenDICEHardwareEvidence accepted 40-byte code_hash")
		}
	})
}

func TestTPM2ParseAndMarshalHelpers(t *testing.T) {
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	attrs := tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, SignEncrypt: true}

	t.Run("public_area_roundtrip_and_trailing_bytes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			pub  stdcrypto.PublicKey
		}{
			{name: "p256", pub: &p256Key.PublicKey},
			{name: "rsa2048", pub: &rsaKey.PublicKey},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw, wantName, err := marshalTPM2PublicArea(tc.pub, attrs)
				if err != nil {
					t.Fatalf("marshalTPM2PublicArea: %v", err)
				}
				gotPub, gotAttrs, gotName, err := parseTPM2PublicArea(raw)
				if err != nil {
					t.Fatalf("parseTPM2PublicArea: %v", err)
				}
				if !gotAttrs.FixedTPM || !gotAttrs.FixedParent || !gotAttrs.SensitiveDataOrigin {
					t.Fatalf("lost required TPMA_OBJECT flags: %+v", gotAttrs)
				}
				if !bytes.Equal(gotName, wantName.Buffer) {
					t.Fatalf("ObjectName mismatch: got %x, want %x", gotName, wantName.Buffer)
				}
				wantH, wantAlg, _, _ := api.ComputeHardwareKeyHashFromPublicKey(tc.pub)
				gotH, gotAlg, _, err := api.ComputeHardwareKeyHashFromPublicKey(gotPub)
				if err != nil || gotAlg != wantAlg || gotH != wantH {
					t.Fatalf("parsed public key mismatch: (%s, %x, %v) vs (%s, %x)", gotAlg, gotH, err, wantAlg, wantH)
				}
				if _, _, _, err := parseTPM2PublicArea(append(raw, 0x00)); err == nil {
					t.Fatal("parseTPM2PublicArea accepted trailing bytes")
				}
			})
		}
	})

	t.Run("quote_and_certify_trailing_bytes_rejected", func(t *testing.T) {
		pcr0 := sha256.Sum256([]byte("pcr0"))
		quoteBytes, err := tpm2MarshalSafe(&tpm2.TPMSAttest{
			Magic:     tpm2.TPMGeneratedValue,
			Type:      tpm2.TPMSTAttestQuote,
			ExtraData: tpm2.TPM2BData{Buffer: pcr0[:]},
			Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
				PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0, 0}}}},
				PCRDigest: tpm2.TPM2BDigest{Buffer: pcr0[:]},
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := parseTPM2QuoteAttest(quoteBytes); err != nil {
			t.Fatalf("valid quote rejected: %v", err)
		}
		if _, _, _, err := parseTPM2QuoteAttest(append(quoteBytes, 0x42)); err == nil {
			t.Fatal("parseTPM2QuoteAttest accepted trailing bytes")
		}
		// Regression for F-05: multi-selection TPML_PCR_SELECTION permutation MUST fail.
		multiSelBytes, err := tpm2MarshalSafe(&tpm2.TPMSAttest{
			Magic:     tpm2.TPMGeneratedValue,
			Type:      tpm2.TPMSTAttestQuote,
			ExtraData: tpm2.TPM2BData{Buffer: pcr0[:]},
			Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
				PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
					{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x02, 0, 0}},
					{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0, 0}},
				}},
				PCRDigest: tpm2.TPM2BDigest{Buffer: pcr0[:]},
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := parseTPM2QuoteAttest(multiSelBytes); err == nil {
			t.Fatal("parseTPM2QuoteAttest accepted multi-selection TPML_PCR_SELECTION")
		}

		_, objName, err := marshalTPM2PublicArea(&p256Key.PublicKey, attrs)
		if err != nil {
			t.Fatal(err)
		}
		certBytes, err := tpm2MarshalSafe(&tpm2.TPMSAttest{
			Magic:     tpm2.TPMGeneratedValue,
			Type:      tpm2.TPMSTAttestCertify,
			ExtraData: tpm2.TPM2BData{Buffer: pcr0[:]},
			Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *objName}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parseTPM2CertifyAttest(certBytes); err != nil {
			t.Fatalf("valid certify rejected: %v", err)
		}
		if _, _, err := parseTPM2CertifyAttest(append(certBytes, 0x42)); err == nil {
			t.Fatal("parseTPM2CertifyAttest accepted trailing bytes")
		}
	})

	t.Run("tpm2_pcr_cbor_verification", func(t *testing.T) {
		p0 := sha256.Sum256([]byte("p0"))
		p1 := sha256.Sum256([]byte("p1"))
		h := sha256.New()
		h.Write(p0[:])
		h.Write(p1[:])
		wantDigest := h.Sum(nil)

		validCBOR, err := hwCBOREncMode.Marshal(map[uint8][]byte{0: p0[:], 1: p1[:]})
		if err != nil {
			t.Fatal(err)
		}
		zeroCBOR, _ := hwCBOREncMode.Marshal(map[uint8][]byte{0: make([]byte, 32)})
		zeroDigest := sha256.Sum256(make([]byte, 32))

		pcrTests := []struct {
			name     string
			raw      []byte
			selected []int
			want     []byte
			wantErr  bool
		}{
			{name: "valid_two_pcrs", raw: validCBOR, selected: []int{0, 1}, want: wantDigest},
			{name: "trailing_bytes_rejected", raw: append(validCBOR, 0x00), selected: []int{0, 1}, want: wantDigest, wantErr: true},
			{name: "missing_pcr_rejected", raw: validCBOR, selected: []int{0, 2}, want: wantDigest, wantErr: true},
			{name: "all_zero_pcrs_rejected", raw: zeroCBOR, selected: []int{0}, want: zeroDigest[:], wantErr: true},
			{name: "wrong_digest_rejected", raw: validCBOR, selected: []int{0, 1}, want: p0[:], wantErr: true},
		}
		for _, tc := range pcrTests {
			t.Run(tc.name, func(t *testing.T) {
				err := verifyTPM2PCRValues(tc.raw, tc.selected, tc.want)
				if tc.wantErr && err == nil {
					t.Fatal("expected error, got nil")
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
	})
}

func TestFIDO2WebAuthnPackedCBOREdgeCases(t *testing.T) {
	now := time.Now().UTC()
	roots, chainDER, batchSigner := generateTestCertChain(t, "FIDO2-Edge-Root", "FIDO2-Edge-Batch", 64)
	hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	nonce := HardwareBindingNonce([]byte("fido2-cbor-edge"))
	cfg := HardwareAttestationConfig{
		TrustedFIDO2Roots:   roots,
		ExpectedFIDO2RPID:   "agentmesh.local",
		ExpectedFIDO2Origin: "https://agentmesh.local",
	}

	// Valid round-trips across all 3 supported hardware public key types.
	for _, tc := range []struct {
		name string
		pub  stdcrypto.PublicKey
	}{
		{name: "p256", pub: &hwKey.PublicKey},
		{name: "ed25519", pub: edPub},
		{name: "rsa2048", pub: &rsaKey.PublicKey},
	} {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			ev, _, err := BuildFIDO2HardwareEvidence(nonce, tc.pub, []byte("cred-"+tc.name), true, chainDER, batchSigner)
			if err != nil {
				t.Fatalf("BuildFIDO2HardwareEvidence: %v", err)
			}
			posture, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now)
			if err != nil {
				t.Fatalf("VerifyHardwareEvidenceWithConfig: %v", err)
			}
			if posture.Tier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST || posture.Family != "fido2" {
				t.Fatalf("unexpected posture: %+v", posture)
			}
		})
	}

	baseEv, _, err := BuildFIDO2HardwareEvidence(nonce, &hwKey.PublicKey, []byte("cred-neg"), true, chainDER, batchSigner)
	if err != nil {
		t.Fatal(err)
	}
	var baseAtt webAuthnAttestationObject
	if err := hwCBORDecMode.Unmarshal(baseEv.GetFido2().GetAttestationObject(), &baseAtt); err != nil {
		t.Fatal(err)
	}

	t.Run("unsupported_fmt_rejected", func(t *testing.T) {
		mut := baseAtt
		mut.Fmt = "none"
		raw, _ := hwCBOREncMode.Marshal(mut)
		ev := proto.Clone(baseEv).(*api.HardwareEvidence)
		ev.GetFido2().AttestationObject = raw
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now); err == nil {
			t.Fatal("accepted fmt=none")
		}
	})

	t.Run("wrong_attstmt_alg_rejected", func(t *testing.T) {
		mut := baseAtt
		mut.AttStmt.Alg = int64(cose.AlgorithmES384)
		raw, _ := hwCBOREncMode.Marshal(mut)
		ev := proto.Clone(baseEv).(*api.HardwareEvidence)
		ev.GetFido2().AttestationObject = raw
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now); err == nil {
			t.Fatal("accepted mismatched attStmt.alg")
		}
	})

	t.Run("ed_flag_set_rejected", func(t *testing.T) {
		mut := baseAtt
		mut.AuthData = append([]byte(nil), baseAtt.AuthData...)
		mut.AuthData[32] |= fido2FlagED
		raw, _ := hwCBOREncMode.Marshal(mut)
		ev := proto.Clone(baseEv).(*api.HardwareEvidence)
		ev.GetFido2().AttestationObject = raw
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now); err == nil {
			t.Fatal("accepted authData with unsupported ED flag")
		}
	})

	t.Run("trailing_cbor_bytes_rejected", func(t *testing.T) {
		ev := proto.Clone(baseEv).(*api.HardwareEvidence)
		ev.GetFido2().AttestationObject = append(ev.GetFido2().GetAttestationObject(), 0x00)
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now); err == nil {
			t.Fatal("accepted attestation_object with trailing bytes")
		}
	})

	t.Run("case_sensitive_cbor_field_matching", func(t *testing.T) {
		upperCBOR, err := hwCBOREncMode.Marshal(map[string]any{
			"FMT":      "packed",
			"authData": baseAtt.AuthData,
			"attStmt":  baseAtt.AttStmt,
		})
		if err != nil {
			t.Fatal(err)
		}
		ev := proto.Clone(baseEv).(*api.HardwareEvidence)
		ev.GetFido2().AttestationObject = upperCBOR
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, ev, nonce, now); err == nil {
			t.Fatal("accepted uppercase CBOR key FMT despite case-sensitive mode")
		}
	})
}

func TestSEVSNPAndTDXHardeningEdgeCases(t *testing.T) {
	now := time.Now().UTC()
	hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := HardwareBindingNonce([]byte("sev-tdx-edge"))

	t.Run("sev_snp_rejects_p256_vcek_and_trailing_bytes", func(t *testing.T) {
		p256Roots, p256Chain, p256Signer := generateTestCertChain(t, "Bad-SEV-Root", "Bad-SEV-P256", 16)
		meas := sha512.Sum384([]byte("sev-edge"))
		if _, _, err := BuildSEVSNPHardwareEvidence(nonce, &hwKey.PublicKey, meas[:], 0, false, p256Chain, p256Signer); err == nil {
			t.Fatal("BuildSEVSNPHardwareEvidence accepted P-256 VCEK signer")
		}
		p384Roots, p384Chain, p384Signer := generateTestCertChainWithCurve(t, "Good-SEV-Root", "Good-SEV-P384", 16, elliptic.P384())
		ev, _, err := BuildSEVSNPHardwareEvidence(nonce, &hwKey.PublicKey, meas[:], 0, false, p384Chain, p384Signer)
		if err != nil {
			t.Fatal(err)
		}
		// Trailing byte on 1184B report MUST reject.
		evTrail := proto.Clone(ev).(*api.HardwareEvidence)
		evTrail.GetSevSnp().AttestationReport = append(evTrail.GetSevSnp().GetAttestationReport(), 0x00)
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedSEVSNPRoots: p384Roots}, evTrail, nonce, now); err == nil {
			t.Fatal("SEV-SNP verifier accepted report with trailing byte")
		}
		// Swapping P-256 VCEK cert onto a valid report MUST reject.
		evP256Cert := proto.Clone(ev).(*api.HardwareEvidence)
		evP256Cert.GetSevSnp().VcekCertChain = p256Chain
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedSEVSNPRoots: p256Roots}, evP256Cert, nonce, now); err == nil {
			t.Fatal("SEV-SNP verifier accepted P-256 VCEK certificate")
		}
	})

	t.Run("tdx_rejects_trailing_bytes_and_ca_leaf", func(t *testing.T) {
		tdxRoots, tdxChain, tdxSigner := generateTestTDXPCKChain(t)
		mrtd := sha512.Sum384([]byte("tdx-edge-mrtd"))
		ev, _, err := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, mrtd[:], nil, false, false, tdxChain, tdxSigner)
		if err != nil {
			t.Fatal(err)
		}
		// Trailing bytes MUST reject.
		evTrail := proto.Clone(ev).(*api.HardwareEvidence)
		evTrail.GetTdx().Quote = append(evTrail.GetTdx().GetQuote(), 0x01)
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedTDXRoots: tdxRoots}, evTrail, nonce, now); err == nil {
			t.Fatal("TDX verifier accepted quote with trailing bytes")
		}
		// Nil roots MUST fail closed (never silently fall back to embedded roots).
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{}, ev, nonce, now); err == nil {
			t.Fatal("TDX verifier accepted quote with nil TrustedTDXRoots")
		}

		// CA-marked PCK leaf MUST be rejected.
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(99),
			Subject:               pkix.Name{CommonName: "Intel SGX PCK Certificate"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		caCert, _ := x509.ParseCertificate(caDER)
		caPool := x509.NewCertPool()
		caPool.AddCert(caCert)
		caEv, _, err := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, mrtd[:], nil, false, false, [][]byte{caDER, tdxChain[1], tdxChain[2]}, caKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedTDXRoots: caPool}, caEv, nonce, now); err == nil {
			t.Fatal("TDX verifier accepted CA certificate as PCK leaf")
		}
	})

	t.Run("tdx_offline_qe_identity_seam_and_attributes_hardening", func(t *testing.T) {
		tdxRoots, tdxChain, tdxSigner := generateTestTDXPCKChain(t)
		mrtd := sha512.Sum384([]byte("tdx-qe-hardening-mrtd"))
		tdxCfg := HardwareAttestationConfig{TrustedTDXRoots: tdxRoots}
		baseEv, _, err := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, mrtd[:], nil, false, false, tdxChain, tdxSigner)
		if err != nil {
			t.Fatal(err)
		}

		resignQuote := func(mutate func(*tdxpb.QuoteV4)) *api.HardwareEvidence {
			parsedAny, pErr := tdxabi.QuoteToProto(baseEv.GetTdx().GetQuote())
			if pErr != nil {
				t.Fatal(pErr)
			}
			q := parsedAny.(*tdxpb.QuoteV4)
			mutate(q)
			akKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			akECDH, _ := akKey.PublicKey.ECDH()
			akPub64 := append([]byte(nil), akECDH.Bytes()[1:]...)
			hdrBytes, _ := tdxabi.HeaderToAbiBytes(q.Header)
			bodyBytes, _ := tdxabi.TdQuoteBodyToAbiBytes(q.TdQuoteBody)
			qSig, _ := signRawECDSAP256(akKey, append(hdrBytes, bodyBytes...))
			q.SignedData.Signature = qSig
			q.SignedData.EcdsaAttestationKey = akPub64
			qeReport := q.SignedData.CertificationData.QeReportCertificationData.QeReport
			d := sha256.Sum256(akPub64)
			qeReport.ReportData = append(append([]byte(nil), d[:]...), make([]byte, 32)...)
			qeBytes, _ := tdxabi.EnclaveReportToAbiBytes(qeReport)
			qeSig, _ := signRawECDSAP256(tdxSigner, qeBytes)
			q.SignedData.CertificationData.QeReportCertificationData.QeReportSignature = qeSig
			raw, mErr := tdxabi.QuoteToAbiBytes(q)
			if mErr != nil {
				t.Fatal(mErr)
			}
			ev := proto.Clone(baseEv).(*api.HardwareEvidence)
			ev.GetTdx().Quote = raw
			return ev
		}

		// F-04: SEPT_VE_DISABLE (bit 28) is permitted; MIGRATABLE (bit 29), PERFMON (bit 63), and unknown bits reject.
		evSeptVE := resignQuote(func(q *tdxpb.QuoteV4) {
			q.TdQuoteBody.TdAttributes = []byte{0, 0, 0, 0x10, 0, 0, 0, 0} // 1 << 28
		})
		if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, evSeptVE, nonce, now); err != nil {
			t.Fatalf("TDX SEPT_VE_DISABLE rejected: %v", err)
		}

		negCases := []struct {
			name   string
			mutate func(*tdxpb.QuoteV4)
		}{
			{
				name:   "td_attr_migratable_bit29",
				mutate: func(q *tdxpb.QuoteV4) { q.TdQuoteBody.TdAttributes = []byte{0, 0, 0, 0x20, 0, 0, 0, 0} },
			},
			{
				name:   "td_attr_perfmon_bit63",
				mutate: func(q *tdxpb.QuoteV4) { q.TdQuoteBody.TdAttributes = []byte{0, 0, 0, 0, 0, 0, 0, 0x80} },
			},
			{
				name:   "td_attr_unknown_bit15",
				mutate: func(q *tdxpb.QuoteV4) { q.TdQuoteBody.TdAttributes = []byte{0, 0x80, 0, 0, 0, 0, 0, 0} },
			},
			{
				name:   "non_zero_mrsignerseam",
				mutate: func(q *tdxpb.QuoteV4) { q.TdQuoteBody.MrSignerSeam[0] = 0x01 },
			},
			{
				name: "rogue_qe_mrsigner",
				mutate: func(q *tdxpb.QuoteV4) {
					q.SignedData.CertificationData.QeReportCertificationData.QeReport.MrSigner[0] ^= 0xff
				},
			},
			{
				name: "rogue_qe_isvprodid",
				mutate: func(q *tdxpb.QuoteV4) {
					q.SignedData.CertificationData.QeReportCertificationData.QeReport.IsvProdId = 99
				},
			},
			{
				name: "debug_qe_attributes",
				mutate: func(q *tdxpb.QuoteV4) {
					q.SignedData.CertificationData.QeReportCertificationData.QeReport.Attributes[0] = 0x13
				},
			},
			{
				name: "non_zero_qe_miscselect",
				mutate: func(q *tdxpb.QuoteV4) {
					q.SignedData.CertificationData.QeReportCertificationData.QeReport.MiscSelect = 1
				},
			},
		}
		for _, tc := range negCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, resignQuote(tc.mutate), nonce, now); err == nil {
					t.Fatalf("TDX verifier accepted %s", tc.name)
				}
			})
		}

		// F-02: malformed QuoteV4 with SignedDataSize=0 MUST NOT panic.
		zeroSignedQuote := make([]byte, tdxabi.QuoteMinSize)
		zeroSignedQuote[0] = 4 // QuoteVersion=4
		if _, err := tdxQuoteToProtoSafe(zeroSignedQuote); err == nil {
			t.Fatal("tdxQuoteToProtoSafe accepted malformed zero-SignedDataSize quote")
		}
		if _, err := tdxQuoteToProtoSafe(make([]byte, maxHardwareTDXQuoteSize+1)); err == nil {
			t.Fatal("tdxQuoteToProtoSafe accepted oversized quote")
		}

		// F-06: SEVSNPVerifyOptions & TDXVerifyOptions fail closed on empty roots or unbounded network fetching.
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{
			TDXVerifyOptions: &tdxverify.Options{TrustedRoots: tdxRoots, GetCollateral: true},
		}, baseEv, nonce, now); err == nil {
			t.Fatal("TDXVerifyOptions with GetCollateral=true and nil Getter did not fail closed")
		}
		p384Roots, p384Chain, p384Signer := generateTestCertChainWithCurve(t, "SEV-Opt-Root", "SEV-Opt-P384", 16, elliptic.P384())
		sevMeas := sha512.Sum384([]byte("sev-opt-meas"))
		sevEv, _, err := BuildSEVSNPHardwareEvidence(nonce, &hwKey.PublicKey, sevMeas[:], 0, false, p384Chain, p384Signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{
			TrustedSEVSNPRoots:  p384Roots,
			SEVSNPVerifyOptions: &sevsnpverify.Options{DisableCertFetching: true},
		}, sevEv, nonce, now); err == nil {
			t.Fatal("SEVSNPVerifyOptions with empty TrustedRoots fell back to embedded roots instead of failing closed")
		}
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{
			SEVSNPVerifyOptions: &sevsnpverify.Options{
				TrustedRoots: map[string][]*trust.AMDRootCerts{"Milan": {}},
			},
		}, sevEv, nonce, now); err == nil {
			t.Fatal("SEVSNPVerifyOptions with DisableCertFetching=false and nil Getter did not fail closed")
		}
	})

	t.Run("rsa_pss_fips_safe_and_cert_chain_cap", func(t *testing.T) {
		// F-08: RSA-2048 PSS must sign & verify cleanly under both default and GODEBUG=fips140=only.
		rsaRootKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rsaRootTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RSA-PIV-Root"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}
		rsaRootDER, err := x509.CreateCertificate(rand.Reader, rsaRootTmpl, rsaRootTmpl, &rsaRootKey.PublicKey, rsaRootKey)
		if err != nil {
			t.Fatal(err)
		}
		rsaRootCert, _ := x509.ParseCertificate(rsaRootDER)
		rsaLeafKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rsaLeafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "RSA-PIV-Leaf"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		}
		rsaLeafDER, err := x509.CreateCertificate(rand.Reader, rsaLeafTmpl, rsaRootCert, &rsaLeafKey.PublicKey, rsaRootKey)
		if err != nil {
			t.Fatal(err)
		}
		rsaPool := x509.NewCertPool()
		rsaPool.AddCert(rsaRootCert)
		pivEv, _, err := BuildPIVHardwareEvidence(nonce, rsaLeafKey, [][]byte{rsaLeafDER, rsaRootDER})
		if err != nil {
			t.Fatalf("BuildPIVHardwareEvidence(RSA-2048): %v", err)
		}
		if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedPIVRoots: rsaPool}, pivEv, nonce, now); err != nil {
			t.Fatalf("VerifyHardwareEvidenceWithConfig(RSA-2048 PIV): %v", err)
		}
		// Small RSA key MUST be rejected by validateHardwareRSAKey & verifyHardwareSignature.
		if err := verifyHardwareSignature(&rsa.PublicKey{N: big.NewInt(17), E: 65537}, []byte("m"), []byte("s")); err == nil {
			t.Fatal("verifyHardwareSignature accepted tiny RSA key")
		}
		// F-11: Chain > maxHardwareCertChainLen MUST reject.
		longChain := make([][]byte, maxHardwareCertChainLen+1)
		for i := range longChain {
			longChain[i] = rsaLeafDER
		}
		if _, err := verifyCertChain(rsaPool, longChain, now); err == nil {
			t.Fatal("verifyCertChain accepted chain exceeding maxHardwareCertChainLen")
		}
	})
}

func TestMeasuredTupleDigestsAndCryptoSignHelpers(t *testing.T) {
	p0 := sha512.Sum384([]byte("pcr0"))
	p1 := sha512.Sum384([]byte("pcr1"))
	p2 := sha512.Sum384([]byte("pcr2"))
	codeA := sha256.Sum256([]byte("dice-code-a"))
	codeB := sha256.Sum256([]byte("dice-code-b"))

	t.Run("domain_separated_measured_tuple_digests", func(t *testing.T) {
		nitro1 := NitroMeasuredTupleDigest(p0[:], p1[:], p2[:])
		nitro2 := NitroMeasuredTupleDigest(p1[:], p0[:], p2[:])
		if nitro1 == nitro2 {
			t.Fatal("NitroMeasuredTupleDigest did not distinguish PCR ordering")
		}
		diceA := OpenDICEMeasuredTupleDigest(codeA[:])
		diceB := OpenDICEMeasuredTupleDigest(codeB[:])
		if diceA == diceB {
			t.Fatal("OpenDICEMeasuredTupleDigest did not distinguish distinct code hashes")
		}
		// Distinct domains for identical input bytes.
		sev := SEVSNPMeasuredTupleDigest(p0[:])
		diceSameBytes := OpenDICEMeasuredTupleDigest(p0[:])
		if sev == diceSameBytes {
			t.Fatal("SEV-SNP and OpenDICE measured tuple digests collided on identical bytes")
		}
	})

	t.Run("sign_raw_ecdsa_p256", func(t *testing.T) {
		p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		msg := []byte("tdx-raw-sig-test")

		sig, err := signRawECDSAP256(p256Key, msg)
		if err != nil {
			t.Fatalf("signRawECDSAP256(P-256): %v", err)
		}
		if len(sig) != 64 {
			t.Fatalf("raw signature len = %d, want 64", len(sig))
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(msg)
		if !ecdsa.Verify(&p256Key.PublicKey, h[:], r, s) {
			t.Fatal("signRawECDSAP256 signature failed ecdsa.Verify")
		}
		if _, err := signRawECDSAP256(p384Key, msg); err == nil {
			t.Fatal("signRawECDSAP256 accepted non-P-256 key")
		}
	})

	t.Run("tpm2_marshal_safe_recovers_panic", func(t *testing.T) {
		// Uninitialized union with mismatched selector triggers a panic inside tpm2.Marshal;
		// tpm2MarshalSafe must convert it into a clean error.
		badAttest := &tpm2.TPMSAttest{
			Magic: tpm2.TPMGeneratedValue,
			Type:  tpm2.TPMST(0x9999),
		}
		if _, err := tpm2MarshalSafe(badAttest); err == nil {
			t.Fatal("tpm2MarshalSafe unexpectedly succeeded on invalid attest union selector")
		}
	})
}
