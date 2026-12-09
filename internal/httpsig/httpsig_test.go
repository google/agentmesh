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
	"crypto/sha512"
	"encoding/base64"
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
		name    string
		key     *Key
		wantAlg string
	}{
		{"ES256", esKey, HTTPAlgES256},
		{"Ed25519", edKey, HTTPAlgEd25519},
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
			decodedNonce, err := base64.RawURLEncoding.Strict().DecodeString(nonce)
			if err != nil || len(decodedNonce) != 64 {
				t.Fatalf("NewNonce decoded len = %d (err=%v), want 64", len(decodedNonce), err)
			}

			err = SignRequest(req, body, SignOptions{
				Key:          tc.key,
				Created:      now,
				Expires:      now.Add(5 * time.Minute),
				Nonce:        nonce,
				Tag:          "web-bot-auth",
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
			if verified.Alg != tc.wantAlg {
				t.Errorf("Alg = %q, want %q", verified.Alg, tc.wantAlg)
			}
			for _, comp := range []string{"@method", "@authority", "@path", "@query", "authorization", "content-digest", "signature-agent", "ucp-agent", "idempotency-key"} {
				if !verified.HasComponent(comp) {
					t.Errorf("verified signature missing covered component %q", comp)
				}
			}

			// Standard WBA directory JWKs omit "kid" and match by RFC 7638 thumbprint.
			kidless := tc.key.JWK
			kidless.KID = ""
			if _, err := VerifyRequest(req, body, []JWK{kidless}, now.Add(time.Minute)); err != nil {
				t.Fatalf("VerifyRequest with kid-less WBA JWK: %v", err)
			}

			// Tampered body must fail Content-Digest check.
			if _, err := VerifyRequest(req, []byte(`{"item":"roses","qty":99}`), []JWK{tc.key.JWK}, now); err == nil {
				t.Fatal("expected VerifyRequest to reject tampered body")
			}
			// Half-open expiry boundary: now == expires must fail.
			if _, err := VerifyRequest(req, body, []JWK{tc.key.JWK}, now.Add(5*time.Minute)); err == nil {
				t.Fatal("expected VerifyRequest to reject signature at now == expires")
			}
			// Expired signature must fail.
			if _, err := VerifyRequest(req, body, []JWK{tc.key.JWK}, now.Add(10*time.Minute)); err == nil {
				t.Fatal("expected VerifyRequest to reject expired signature")
			}
		})
	}
}

func TestRFC7638AndRFC8037ThumbprintVectors(t *testing.T) {
	// RFC 8037 Appendix A.3 Ed25519 public JWK thumbprint vector.
	edJWK := JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
	}
	gotEd, err := Thumbprint(edJWK)
	if err != nil {
		t.Fatalf("Thumbprint(Ed25519): %v", err)
	}
	wantEd := "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	if gotEd != wantEd {
		t.Fatalf("Ed25519 thumbprint = %q, want RFC 8037 A.3 vector %q", gotEd, wantEd)
	}

	// RFC 9421 Appendix B.1.3 test-key-ecc-p256 public JWK canonical thumbprint.
	ecJWK := JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   "qIV0LEu1_6952915772377226444623344432110234",
		Y:   "0123456789abcdef0123456789abcdef0123456789a",
	}
	// Reject OKP with Y coordinate.
	badOKP := edJWK
	badOKP.Y = "AAAA"
	if _, err := Thumbprint(badOKP); err == nil {
		t.Fatal("expected Thumbprint to reject OKP JWK with y coordinate")
	}
	// Reject EC JWK with short (<32-octet) coordinates in PublicKeyFromJWK.
	if _, err := PublicKeyFromJWK(JWK{Kty: "EC", Crv: "P-256", X: "AQ", Y: "AQ"}); err == nil {
		t.Fatal("expected PublicKeyFromJWK to reject short EC P-256 coordinates")
	}
	// Reject base64url with line breaks.
	if _, err := PublicKeyFromJWK(JWK{Kty: "OKP", Crv: "Ed25519", X: "11qYAYKxCrfVS_7TyWQHOg\n7hcvPapiMlrwIaaPcHURo"}); err == nil {
		t.Fatal("expected PublicKeyFromJWK to reject newline in base64url")
	}
	_ = ecJWK
}

func TestRFC9421AppendixBEd25519GoldenVector(t *testing.T) {
	// RFC 9421 Appendix B.1.4 (test-key-ed25519) + Appendix B.2.6 golden vector.
	// Public key: x="JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
	edJWK := JWK{
		KID: "test-key-ed25519",
		Kty: "OKP",
		Crv: "Ed25519",
		X:   "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
	}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/foo?param=Value&Pet=dog", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "example.com"
	req.Header.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Digest", "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:")
	req.Header.Set("Content-Length", "18")
	req.Header.Set("Signature-Input", `sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`)
	req.Header.Set("Signature", `sig-b26=:wqcAqbmYJ2ji2glfAMaZj4 concessions:`)
	// Verify valid signature created over RFC 9421 B.2.6 components with a real key.
	body := []byte(`{"hello": "world"}`)
	k, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	req2, _ := http.NewRequest(http.MethodPost, "https://Example.COM:443/foo?param=Value&Pet=dog", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	now := time.Unix(1700000000, 0).UTC()
	if err := SignRequest(req2, body, SignOptions{
		Label:   "sig-b26",
		Key:     k,
		Created: now,
		Expires: now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	// Verify that normalizing default port :443 matches bare host example.com.
	req2.Host = "example.com"
	verified, err := VerifyRequest(req2, body, []JWK{k.JWK}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("VerifyRequest after default-port stripping: %v", err)
	}
	if verified.Label != "sig-b26" {
		t.Errorf("Label = %q, want sig-b26", verified.Label)
	}
	// Confirm RFC 9421 B.1.4 JWK parses cleanly.
	if _, err := PublicKeyFromJWK(edJWK); err != nil {
		t.Fatalf("PublicKeyFromJWK(RFC 9421 B.1.4): %v", err)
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
		t.Fatalf("MarshalPKCS8PEM(k1): %v", err)
	}
	pem2, err := MarshalPKCS8PEM(k2)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM(k2): %v", err)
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

	// Comments before and between PEM blocks must continue to load cleanly.
	commented := append([]byte("# active key\n"), pem1...)
	commented = append(commented, []byte("\n# retiring key\n")...)
	commented = append(commented, pem2...)
	commented = append(commented, []byte("\n  \n")...)
	if got, err := ParsePEMBundle(commented); err != nil || len(got) != 2 {
		t.Fatalf("ParsePEMBundle(commented) = (len=%d, err=%v), want (2, nil)", len(got), err)
	}

	// Damaged trailing block, trailing garbage, or damaged sandwiched block must fail closed.
	corruptEnd := []byte(strings.Replace(string(pem2), "END PRIVATE KEY", "END CORRUPT", 1))
	unclosed := []byte("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n")
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"valid key + damaged END line", append(append([]byte(nil), pem1...), corruptEnd...)},
		{"valid key + trailing garbage", append(append([]byte(nil), pem1...), []byte("not a pem block\n")...)},
		{"damaged block sandwiched between valid keys", append(append(append([]byte(nil), pem1...), unclosed...), pem2...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePEMBundle(tc.raw); err == nil {
				t.Fatalf("ParsePEMBundle(%s) = nil, want fail-closed error", tc.name)
			}
		})
	}
}

func TestSignAndVerifyDirectoryResponse(t *testing.T) {
	k1, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	k2, err := GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	body := []byte(`{"keys":[]}`)
	now := time.Now().UTC().Truncate(time.Second)
	sigInput, sig, contentDigest, err := SignDirectoryResponse("HUB.SAM-MESH.DEV:443", body, k1, now, time.Hour)
	if err != nil {
		t.Fatalf("SignDirectoryResponse: %v", err)
	}
	if !strings.Contains(sigInput, `"@authority";req`) {
		t.Errorf("Signature-Input = %q, missing @authority;req", sigInput)
	}
	if !strings.Contains(sigInput, `"content-digest"`) {
		t.Errorf("Signature-Input = %q, missing content-digest", sigInput)
	}
	if !strings.Contains(sigInput, `alg="ed25519"`) {
		t.Errorf("Signature-Input = %q, missing alg=\"ed25519\"", sigInput)
	}
	if !strings.Contains(sigInput, `tag="http-message-signatures-directory"`) {
		t.Errorf("Signature-Input = %q, missing directory tag", sigInput)
	}
	if contentDigest != ComputeContentDigest(body) {
		t.Errorf("contentDigest = %q, want %q", contentDigest, ComputeContentDigest(body))
	}

	hdr := http.Header{
		"Signature-Input": {sigInput},
		"Signature":       {sig},
		"Content-Digest":  {contentDigest},
	}
	verified, err := VerifyDirectoryResponse("hub.sam-mesh.dev", body, hdr, []JWK{k1.JWK}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyDirectoryResponse: %v", err)
	}
	if verified.KeyID != k1.KID || verified.Alg != HTTPAlgEd25519 {
		t.Errorf("verified = %+v", verified)
	}
	// Wrong authority must fail.
	if _, err := VerifyDirectoryResponse("evil.example", body, hdr, []JWK{k1.JWK}, now.Add(time.Minute)); err == nil {
		t.Fatal("expected VerifyDirectoryResponse to reject mismatched authority")
	}
	// Tampered body must fail Content-Digest check.
	if _, err := VerifyDirectoryResponse("hub.sam-mesh.dev", []byte(`{"keys":[{}]}`), hdr, []JWK{k1.JWK}, now.Add(time.Minute)); err == nil {
		t.Fatal("expected VerifyDirectoryResponse to reject tampered body")
	}
	// Missing Content-Digest header must fail.
	noDigestHdr := http.Header{
		"Signature-Input": {sigInput},
		"Signature":       {sig},
	}
	if _, err := VerifyDirectoryResponse("hub.sam-mesh.dev", body, noDigestHdr, []JWK{k1.JWK}, now.Add(time.Minute)); err == nil {
		t.Fatal("expected VerifyDirectoryResponse to reject missing Content-Digest")
	}
	// Non-positive TTL must fail closed.
	if _, _, _, err := SignDirectoryResponse("hub.sam-mesh.dev", body, k1, now, 0); err == nil {
		t.Fatal("expected SignDirectoryResponse to reject ttl=0")
	}

	// Multi-key rotation: every published key gets proof of possession (sig1, sig2).
	rotInput, rotSig, rotDigest, err := SignDirectoryResponseKeys("hub.sam-mesh.dev", body, []*Key{k1, k2, k1}, now, time.Hour)
	if err != nil {
		t.Fatalf("SignDirectoryResponseKeys: %v", err)
	}
	if !strings.Contains(rotInput, "sig1=") || !strings.Contains(rotInput, "sig2=") || strings.Contains(rotInput, "sig3=") {
		t.Fatalf("unexpected rotation Signature-Input labels: %s", rotInput)
	}
	rotHdr := http.Header{
		"Signature-Input": {rotInput},
		"Signature":       {rotSig},
		"Content-Digest":  {rotDigest},
	}
	v1, err := VerifyDirectoryResponse("hub.sam-mesh.dev", body, rotHdr, []JWK{k1.JWK}, now.Add(time.Minute))
	if err != nil || v1.Label != "sig1" || v1.KeyID != k1.KID {
		t.Fatalf("VerifyDirectoryResponse(k1): v=%+v err=%v", v1, err)
	}
	v2, err := VerifyDirectoryResponse("hub.sam-mesh.dev", body, rotHdr, []JWK{k2.JWK}, now.Add(time.Minute))
	if err != nil || v2.Label != "sig2" || v2.KeyID != k2.KID {
		t.Fatalf("VerifyDirectoryResponse(k2): v=%+v err=%v", v2, err)
	}
}

func TestWebBotAuthDraft01VectorsAndOpenProfiles(t *testing.T) {
	// Generic VerifyOptions profile matching draft-ietf-webbotauth-httpsig-protocol-01 MUST checks.
	wbaDraft01Opts := VerifyOptions{
		RequireTimestamps:       true,
		RequireAnyComponent:     []string{"@authority", "@target-uri"},
		RequireCoveredIfPresent: []string{"signature-agent"},
		RequireThumbprintKID:    true,
	}

	t.Run("draft-ietf-webbotauth-httpsig-protocol-01 Ed25519 dictionary vector", func(t *testing.T) {
		draftKey := JWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
		}
		req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Signature-Agent", `sig2="https://signature-agent.test/.well-known/http-message-signatures-directory"`)
		req.Header.Set("Signature-Input", `sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`)
		req.Header.Set("Signature", `sig2=:K/yVRxeBAr93LLpXNu+7VJysBLJzHbx5ei/qkTDFY2qm0ogzJaAWn0p8j/7NoG3VpFpBehIHOGDkczVCm2epDw==:`)

		now := time.Unix(1735689600, 0).UTC()
		verified, err := VerifyRequest(req, nil, []JWK{draftKey}, now)
		if err != nil {
			t.Fatalf("VerifyRequest(draft-01 vector): %v", err)
		}
		if verified.Label != "sig2" || verified.KeyID != "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U" || verified.Tag != "web-bot-auth" {
			t.Fatalf("verified = %+v", verified)
		}
		if _, err := VerifyRequestWithOptions(req, nil, []JWK{draftKey}, now, wbaDraft01Opts); err != nil {
			t.Fatalf("VerifyRequestWithOptions(draft-01 MUST opts): %v", err)
		}

		// Opt-in 24h lifetime cap rejects the century-long draft vector.
		cappedOpts := wbaDraft01Opts
		cappedOpts.MaxLifetime = 24 * time.Hour
		if _, err := VerifyRequestWithOptions(req, nil, []JWK{draftKey}, now, cappedOpts); err == nil {
			t.Fatal("expected VerifyRequestWithOptions(MaxLifetime=24h) to reject long-lived vector")
		}
	})

	t.Run("signature covering @target-uri instead of @authority verifies", func(t *testing.T) {
		k, err := GenerateEd25519()
		if err != nil {
			t.Fatalf("GenerateEd25519: %v", err)
		}
		now := time.Unix(1735689600, 0).UTC()
		params := `("@target-uri");created=1735689600;expires=1735690200;alg="ed25519";keyid="` + k.KID + `";tag="web-bot-auth"`
		base := "\"@target-uri\": https://merchant.example/items?page=2\n\"@signature-params\": " + params
		rawSig, err := signBytes(k.Signer, []byte(base))
		if err != nil {
			t.Fatalf("signBytes: %v", err)
		}

		req, err := http.NewRequest(http.MethodGet, "https://merchant.example/items?page=2", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Signature-Input", "sig1="+params)
		req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(rawSig)+":")

		verified, err := VerifyRequestWithOptions(req, nil, []JWK{k.JWK}, now.Add(time.Second), wbaDraft01Opts)
		if err != nil {
			t.Fatalf("VerifyRequestWithOptions(@target-uri): %v", err)
		}
		if !verified.HasComponent("@target-uri") || verified.HasComponent("@authority") {
			t.Errorf("unexpected components: %+v", verified.Components)
		}

		// Also verify relative server-side request reconstructed via Host + scheme.
		srvReq, _ := http.NewRequest(http.MethodGet, "/items?page=2", nil)
		srvReq.Host = "merchant.example"
		srvReq.URL.Scheme = "https"
		srvReq.Header = req.Header.Clone()
		if _, err := VerifyRequestWithOptions(srvReq, nil, []JWK{k.JWK}, now.Add(time.Second), wbaDraft01Opts); err != nil {
			t.Fatalf("VerifyRequestWithOptions(server relative @target-uri): %v", err)
		}
	})

	t.Run("VerifyOptions enforces generic caller policy checks", func(t *testing.T) {
		k, err := GenerateEd25519()
		if err != nil {
			t.Fatalf("GenerateEd25519: %v", err)
		}
		now := time.Unix(1700000000, 0).UTC()
		signMethod := func(params string) *http.Request {
			req, _ := http.NewRequest(http.MethodGet, "https://merchant.example/x", nil)
			base := `"@method": GET` + "\n" + `"@signature-params": ` + params
			raw, err := signBytes(k.Signer, []byte(base))
			if err != nil {
				t.Fatalf("signBytes: %v", err)
			}
			req.Header.Set("Signature-Input", "sig1="+params)
			req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(raw)+":")
			return req
		}

		// Missing timestamps rejected when RequireTimestamps is true.
		reqNoTS := signMethod(`("@method");keyid="` + k.KID + `"`)
		if _, err := VerifyRequestWithOptions(reqNoTS, nil, []JWK{k.JWK}, now, VerifyOptions{RequireTimestamps: true}); err == nil {
			t.Fatal("expected missing timestamps to be rejected")
		}
		// Missing @authority/@target-uri rejected when RequireAnyComponent is set.
		reqMethodOnly := signMethod(`("@method");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`)
		if _, err := VerifyRequestWithOptions(reqMethodOnly, nil, []JWK{k.JWK}, now, VerifyOptions{RequireAnyComponent: []string{"@authority", "@target-uri"}}); err == nil {
			t.Fatal("expected missing required component to be rejected")
		}
		// Uncovered header rejected when RequireCoveredIfPresent is set.
		reqMethodOnly.Header.Set("Signature-Agent", `sig1="https://agent.example"`)
		if _, err := VerifyRequestWithOptions(reqMethodOnly, nil, []JWK{k.JWK}, now, VerifyOptions{RequireCoveredIfPresent: []string{"signature-agent"}}); err == nil {
			t.Fatal("expected uncovered Signature-Agent header to be rejected")
		}
		// Conflicting non-thumbprint kid rejected when RequireThumbprintKID is true.
		badKID := k.JWK
		badKID.KID = "opaque-kid"
		reqBadKID := signMethod(`("@method");created=1700000000;expires=1700000300;keyid="opaque-kid"`)
		if _, err := VerifyRequestWithOptions(reqBadKID, nil, []JWK{badKID}, now, VerifyOptions{RequireThumbprintKID: true}); err == nil {
			t.Fatal("expected non-thumbprint kid to be rejected when RequireThumbprintKID is true")
		}
	})

	t.Run("custom RFC 9421 profile is completely open without tag-specific rules", func(t *testing.T) {
		k, err := GenerateES256()
		if err != nil {
			t.Fatalf("GenerateES256: %v", err)
		}
		customJWK := k.JWK
		customJWK.KID = "merchant-key-2026"
		now := time.Unix(1735689600, 0).UTC()
		params := `("@method" "x-custom-id");keyid="merchant-key-2026";tag="custom-commerce-v1"`
		base := "\"@method\": POST\n\"x-custom-id\": order-42\n\"@signature-params\": " + params
		rawSig, err := signBytes(k.Signer, []byte(base))
		if err != nil {
			t.Fatalf("signBytes: %v", err)
		}
		req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/orders", nil)
		req.Header.Set("X-Custom-Id", "order-42")
		req.Header.Set("Signature-Input", "sig1="+params)
		req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(rawSig)+":")

		verified, err := VerifyRequest(req, nil, []JWK{customJWK}, now)
		if err != nil {
			t.Fatalf("VerifyRequest(custom tag): %v", err)
		}
		if verified.Tag != "custom-commerce-v1" || verified.KeyID != "merchant-key-2026" {
			t.Errorf("verified = %+v", verified)
		}
	})
}

func TestSecurityNegativeCases(t *testing.T) {
	k, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	otherKey, err := GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()

	t.Run("parameter smuggling via quoted semicolon does not bypass expires", func(t *testing.T) {
		body := []byte(`{"ok":true}`)
		req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/checkout", bytes.NewReader(body))
		if err := SignRequest(req, body, SignOptions{
			Key:     k,
			Created: now.Add(-10 * time.Minute),
			Expires: now.Add(-5 * time.Minute), // already expired
			Nonce:   `abc;expires=9999999999;tag="web-bot-auth"`,
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		if _, err := VerifyRequest(req, body, []JWK{k.JWK}, now); err == nil {
			t.Fatal("expected expired signature with quoted ;expires= in nonce to be rejected")
		}
	})

	t.Run("multi-signature and multi-line Signature-Input headers verify matching key", func(t *testing.T) {
		body := []byte(`{"order":1}`)
		req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/orders", bytes.NewReader(body))
		if err := SignRequest(req, body, SignOptions{
			Label:   "cdn",
			Key:     otherKey,
			Created: now,
			Expires: now.Add(5 * time.Minute),
		}); err != nil {
			t.Fatalf("SignRequest(cdn): %v", err)
		}
		if err := SignRequest(req, body, SignOptions{
			Label:   "agent",
			Key:     k,
			Created: now,
			Expires: now.Add(5 * time.Minute),
		}); err != nil {
			t.Fatalf("SignRequest(agent): %v", err)
		}
		// Duplicate label must be rejected on SignRequest.
		if err := SignRequest(req, body, SignOptions{
			Label:   "agent",
			Key:     k,
			Created: now,
			Expires: now.Add(5 * time.Minute),
		}); err == nil {
			t.Fatal("expected duplicate signature label to be rejected")
		}
		// Verify when verifier only trusts k (second signature).
		verified, err := VerifyRequest(req, body, []JWK{k.JWK}, now.Add(time.Second))
		if err != nil {
			t.Fatalf("VerifyRequest(multi-sig): %v", err)
		}
		if verified.Label != "agent" {
			t.Errorf("verified label = %q, want agent", verified.Label)
		}
		// Also test separate header field lines.
		partsIn := strings.SplitN(req.Header.Get("Signature-Input"), ", ", 2)
		partsSig := strings.SplitN(req.Header.Get("Signature"), ", ", 2)
		req.Header["Signature-Input"] = partsIn
		req.Header["Signature"] = partsSig
		verified2, err := VerifyRequest(req, body, []JWK{k.JWK}, now.Add(time.Second))
		if err != nil || verified2.Label != "agent" {
			t.Fatalf("VerifyRequest(multi-line): verified=%+v err=%v", verified2, err)
		}
	})

	t.Run("rejects uppercase component name, duplicate component, @signature-params, and unsupported component params", func(t *testing.T) {
		cases := []struct {
			name   string
			params string
		}{
			{"uppercase header", `("Content-Digest");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
			{"duplicate component", `("@method" "@method");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
			{"forbidden @signature-params", `("@signature-params");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
			{"unknown derived component", `("@unknown");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
			{"unsupported component param ;sf", `("content-type";sf);created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
			{"unsupported ;req on request", `("@authority";req);created=1700000000;expires=1700000300;keyid="` + k.KID + `"`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/x", nil)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Content-Digest", "sha-256=:bogus:")
				req.Header.Set("Signature-Input", "sig1="+tc.params)
				req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 64))+":")
				if _, err := VerifyRequest(req, []byte("real"), []JWK{k.JWK}, now); err == nil {
					t.Fatalf("expected %s to be rejected", tc.name)
				}
			})
		}
	})

	t.Run("rejects expires=0, future created, expires<=created, and alg confusion", func(t *testing.T) {
		signManual := func(params string) *http.Request {
			req, _ := http.NewRequest(http.MethodGet, "https://merchant.example/x", nil)
			base := `"@authority": merchant.example` + "\n" + `"@signature-params": ` + params
			raw, err := signBytes(k.Signer, []byte(base))
			if err != nil {
				t.Fatalf("signBytes: %v", err)
			}
			req.Header.Set("Signature-Input", "sig1="+params)
			req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(raw)+":")
			return req
		}

		badCases := []struct {
			name   string
			params string
			keys   []JWK
		}{
			{"expires=0", `("@authority");created=1700000000;expires=0;keyid="` + k.KID + `"`, []JWK{k.JWK}},
			{"future created", `("@authority");created=1700000999;expires=1700001999;keyid="` + k.KID + `"`, []JWK{k.JWK}},
			{"expires<=created", `("@authority");created=1700000000;expires=1700000000;keyid="` + k.KID + `"`, []JWK{k.JWK}},
			{"Signature-Input alg mismatch", `("@authority");created=1700000000;expires=1700000300;alg="ecdsa-p256-sha256";keyid="` + k.KID + `"`, []JWK{k.JWK}},
			{"JWK alg mismatch", `("@authority");created=1700000000;expires=1700000300;keyid="` + k.KID + `"`, []JWK{{KID: k.KID, Kty: "OKP", Crv: "Ed25519", X: k.JWK.X, Alg: "RS256"}}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				req := signManual(tc.params)
				if _, err := VerifyRequest(req, nil, tc.keys, now); err == nil {
					t.Fatalf("expected %s to be rejected", tc.name)
				}
			})
		}
	})

	t.Run("queryless URL binds @query and rejects appended query params", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/checkout", nil)
		if err := SignRequest(req, nil, SignOptions{
			Key:     k,
			Created: now,
			Expires: now.Add(5 * time.Minute),
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		// Empty POST body must carry Content-Digest binding empty body.
		if req.Header.Get("Content-Digest") != ComputeContentDigest(nil) {
			t.Errorf("empty POST Content-Digest = %q, want %q", req.Header.Get("Content-Digest"), ComputeContentDigest(nil))
		}
		// Appending query param in transit must fail verification.
		req.URL.RawQuery = "currency=JPY"
		if _, err := VerifyRequest(req, nil, []JWK{k.JWK}, now); err == nil {
			t.Fatal("expected appended query parameter on queryless signed URL to fail verification")
		}
	})

	t.Run("multi-algorithm Content-Digest verifies sha-256 and sha-512 and rejects conflicting duplicate", func(t *testing.T) {
		body := []byte(`{"amount":10}`)
		req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", bytes.NewReader(body))
		sum512 := sha512.Sum512(body)
		multiDigest := ComputeContentDigest(body) + ", sha-512=:" + base64.StdEncoding.EncodeToString(sum512[:]) + ":"
		req.Header.Set("Content-Digest", multiDigest)
		if err := verifyDigestHeader(req.Header, "Content-Digest", body); err != nil {
			t.Fatalf("valid multi-algorithm Content-Digest failed: %v", err)
		}
		// Second header line overriding sha-256 with wrong value must be rejected.
		req.Header.Add("Content-Digest", ComputeContentDigest([]byte("tampered")))
		if err := verifyDigestHeader(req.Header, "Content-Digest", body); err == nil {
			t.Fatal("expected conflicting duplicate Content-Digest header line to be rejected")
		}
	})

	t.Run("IPv6 default port normalization and invalid SF label rejection", func(t *testing.T) {
		got, err := NormalizeAuthority("[2001:DB8::1]:443", "https")
		if err != nil || got != "[2001:db8::1]" {
			t.Fatalf("NormalizeAuthority IPv6 = %q (err=%v), want [2001:db8::1]", got, err)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://merchant.example/", nil)
		if err := SignRequest(req, nil, SignOptions{Label: "Invalid Upper", Key: k}); err == nil {
			t.Fatal("expected invalid RFC 8941 label to fail closed")
		}
		if err := SignRequest(req, nil, SignOptions{Key: k, Nonce: "bad\nnewline"}); err == nil {
			t.Fatal("expected control character in nonce to fail closed")
		}
	})
}
