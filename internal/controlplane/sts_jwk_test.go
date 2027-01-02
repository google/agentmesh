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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestES256PublicJWK(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}

	cases := []struct {
		name    string
		pub     *ecdsa.PublicKey
		kid     string
		wantErr bool
	}{
		{"valid P-256", &p256.PublicKey, "kid-1", false},
		{"nil key", nil, "kid-2", true},
		{"non-P256 key", &p384.PublicKey, "kid-3", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jwk, err := es256PublicJWK(tc.pub, tc.kid)
			if (err != nil) != tc.wantErr {
				t.Fatalf("es256PublicJWK() err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.Alg != "ES256" || jwk.Use != "sig" || jwk.Kid != tc.kid {
				t.Fatalf("unexpected JWK fields: %+v", jwk)
			}
			xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
			if err != nil || len(xb) != 32 {
				t.Fatalf("invalid X length=%d err=%v", len(xb), err)
			}
			yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
			if err != nil || len(yb) != 32 {
				t.Fatalf("invalid Y length=%d err=%v", len(yb), err)
			}
		})
	}
}
