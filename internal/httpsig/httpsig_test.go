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
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerifyES256AndEd25519(t *testing.T) {
	esKey, err := GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	edKey, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  *Key
	}{
		{"ES256", esKey},
		{"Ed25519", edKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			body := []byte(`{"item":"roses","qty":1}`)
			req, err := http.NewRequest(http.MethodPost, "https://flowers.example/ucp/checkout-sessions?currency=USD", bytes.NewReader(body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer upstream-token")
			req.Header.Set("UCP-Agent", `profile="https://router.example/ingress/peer1/.well-known/ucp-profile.json"`)
			req.Header.Set("Idempotency-Key", "idem-123")
			req.Header.Set("Signature-Agent", `sig1="https://router.example/ingress/peer1/.well-known/http-message-signatures-directory"`)

			nonce, err := NewNonce()
			if err != nil {
				t.Fatalf("NewNonce: %v", err)
			}
			err = SignRequest(req, body, SignOptions{
				Key:          tc.key,
				Created:      now,
				Expires:      now.Add(5 * time.Minute),
				Nonce:        nonce,
				Tag:          TagWebBotAuth,
				ExtraHeaders: []string{"ucp-agent", "idempotency-key"},
			})
			if err != nil {
				t.Fatalf("SignRequest: %v", err)
			}

			verified, err := VerifyRequest(req, body, []JWK{tc.key.JWK}, now.Add(time.Minute))
			if err != nil {
				t.Fatalf("VerifyRequest: %v", err)
			}
			if verified.KeyID != tc.key.KID {
				t.Errorf("KeyID = %q, want %q", verified.KeyID, tc.key.KID)
			}
			for _, comp := range []string{"@method", "@authority", "@path", "@query", "authorization", "content-digest", "signature-agent", "ucp-agent", "idempotency-key"} {
				if !verified.HasComponent(comp) {
					t.Errorf("verified signature missing covered component %q", comp)
				}
			}

			// Tampered body must fail Content-Digest check.
			if _, err := VerifyRequest(req, []byte(`{"item":"roses","qty":99}`), []JWK{tc.key.JWK}, now); err == nil {
				t.Fatal("expected VerifyRequest to reject tampered body")
			}
			// Expired signature must fail.
			if _, err := VerifyRequest(req, body, []JWK{tc.key.JWK}, now.Add(10*time.Minute)); err == nil {
				t.Fatal("expected VerifyRequest to reject expired signature")
			}
		})
	}
}

func TestLoadPEMBundleRotation(t *testing.T) {
	k1, err := GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256 (k1): %v", err)
	}
	k2, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 (k2): %v", err)
	}
	pem1, err := MarshalPKCS8PEM(k1)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM (k1): %v", err)
	}
	pem2, err := MarshalPKCS8PEM(k2)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM (k2): %v", err)
	}

	path := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(path, append(pem1, pem2...), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	keys, err := LoadPEMBundle(path)
	if err != nil {
		t.Fatalf("LoadPEMBundle: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("loaded %d keys, want 2", len(keys))
	}
	if keys[0].KID != k1.KID || keys[1].KID != k2.KID {
		t.Fatalf("loaded KIDs = [%s, %s], want [%s, %s]", keys[0].KID, keys[1].KID, k1.KID, k2.KID)
	}
}

func TestSignDirectoryResponse(t *testing.T) {
	k, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	body := []byte(`{"keys":[]}`)
	now := time.Now().UTC().Truncate(time.Second)
	sigInput, sig, digest, err := SignDirectoryResponse("hub.sam-mesh.dev", body, k, now, time.Hour)
	if err != nil {
		t.Fatalf("SignDirectoryResponse: %v", err)
	}
	if !strings.Contains(sigInput, `tag="http-message-signatures-directory"`) {
		t.Errorf("Signature-Input = %q, missing directory tag", sigInput)
	}
	if digest != ComputeContentDigest(body) {
		t.Errorf("digest = %q, want %q", digest, ComputeContentDigest(body))
	}
	if !strings.HasPrefix(sig, "sig1=:") || !strings.HasSuffix(sig, ":") {
		t.Errorf("Signature = %q, malformed byte sequence", sig)
	}
}
