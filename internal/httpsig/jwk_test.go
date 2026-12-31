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

package httpsig

import (
	"encoding/base64"
	"strings"
	"testing"
)

// flipBase64URLTrailingBit flips the least-significant unused bit in a 43-char
// unpadded base64url encoding of a 32-byte value (258 bits -> 2 unused bits).
func flipBase64URLTrailingBit(t *testing.T, enc string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := enc[len(enc)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 {
		t.Fatalf("unexpected base64url char %q in %q", last, enc)
	}
	mutated := enc[:len(enc)-1] + string(alphabet[idx^1])
	if _, err := base64.RawURLEncoding.Strict().DecodeString(mutated); err == nil {
		t.Fatalf("mutated base64url %q unexpectedly passed strict decoding", mutated)
	}
	return mutated
}

func TestParseJoseJWK(t *testing.T) {
	ecKey, err := GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	edKey, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	cases := []struct {
		name    string
		jwk     JWK
		wantErr bool
	}{
		{"valid ES256", ecKey.JWK, false},
		{"valid Ed25519", edKey.JWK, false},
		{"unsupported kty", JWK{Kty: "RSA", Crv: "P-256", X: "AAAA"}, true},
		{"unsupported EC curve", JWK{Kty: "EC", Crv: "P-384", X: ecKey.JWK.X, Y: ecKey.JWK.Y}, true},
		{"EC alg mismatch", JWK{Kty: "EC", Crv: "P-256", Alg: AlgEdDSA, X: ecKey.JWK.X, Y: ecKey.JWK.Y}, true},
		{"EC missing y", JWK{Kty: "EC", Crv: "P-256", X: ecKey.JWK.X}, true},
		{"EC short coordinate", JWK{Kty: "EC", Crv: "P-256", X: "AQ", Y: "AQ"}, true},
		{"EC non-canonical trailing bits in x", JWK{Kty: "EC", Crv: "P-256", X: flipBase64URLTrailingBit(t, ecKey.JWK.X), Y: ecKey.JWK.Y}, true},
		{"EC non-canonical trailing bits in y", JWK{Kty: "EC", Crv: "P-256", X: ecKey.JWK.X, Y: flipBase64URLTrailingBit(t, ecKey.JWK.Y)}, true},
		{"OKP with y coordinate", JWK{Kty: "OKP", Crv: "Ed25519", X: edKey.JWK.X, Y: "AAAA"}, true},
		{"OKP alg mismatch", JWK{Kty: "OKP", Crv: "Ed25519", Alg: AlgES256, X: edKey.JWK.X}, true},
		{"OKP non-canonical trailing bits in x", JWK{Kty: "OKP", Crv: "Ed25519", X: flipBase64URLTrailingBit(t, edKey.JWK.X)}, true},
		{"whitespace in base64url", JWK{Kty: "OKP", Crv: "Ed25519", X: edKey.JWK.X[:8] + "\n" + edKey.JWK.X[8:]}, true},
		{"unsupported OKP curve", JWK{Kty: "OKP", Crv: "Ed448", X: edKey.JWK.X}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jk, err := parseJoseJWK(tc.jwk)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseJoseJWK() err=%v, wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantErr && jk.Key == nil {
				t.Fatal("parseJoseJWK() returned nil Key")
			}
			if _, tErr := Thumbprint(tc.jwk); (tErr != nil) != tc.wantErr {
				t.Fatalf("Thumbprint() err=%v, wantErr=%v", tErr, tc.wantErr)
			}
		})
	}
}
