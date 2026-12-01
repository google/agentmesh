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
	"net/http"
	"strings"
	"testing"
	"time"
)

// Test vectors from Appendix E of draft-ietf-webbotauth-httpsig-protocol,
// copied verbatim with RFC 8792 line wrapping removed:
//
//   - -01 as published:
//     https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt
//   - the working group editor's copy at commit 441a465d
//     (https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol),
//     which since 3f89ab3b uses the full directory URL as the Signature-Agent
//     value in E.2.1 and E.2.2. Its E.2.3 is unchanged from -01.
//
// The E.1 vectors use RSASSA-PSS with SHA-512, which this package does not
// implement, so only the E.2 (Ed25519) vectors are included.

// draft01Ed25519JWK is the RFC 9421 Appendix B.1.4 test key used by E.2.
var draft01Ed25519JWK = JWK{
	Kty: "OKP",
	Crv: "Ed25519",
	X:   "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
}

const (
	draft01KeyID   = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
	draft01Created = 1735689600

	draft01DictParams   = `("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`
	draft01LegacyParams = `("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"`
)

type draft01RequestVector struct {
	name           string
	signatureAgent string
	signatureInput string
	signature      string
	wantBase       string
}

// dictVector builds an E.2.1 vector (Signature-Agent dictionary member sig2).
func dictVector(name, agentURL, sig string) draft01RequestVector {
	return draft01RequestVector{
		name:           name,
		signatureAgent: `sig2="` + agentURL + `"`,
		signatureInput: "sig2=" + draft01DictParams,
		signature:      "sig2=:" + sig + ":",
		wantBase: `"@authority": example.com` + "\n" +
			`"signature-agent";key="sig2": "` + agentURL + `"` + "\n" +
			`"@signature-params": ` + draft01DictParams,
	}
}

// legacyVector builds an E.2.2 vector (Signature-Agent as a bare sf-string).
func legacyVector(name, agentURL, sig string) draft01RequestVector {
	return draft01RequestVector{
		name:           name,
		signatureAgent: `"` + agentURL + `"`,
		signatureInput: "sig2=" + draft01LegacyParams,
		signature:      "sig2=:" + sig + ":",
		wantBase: `"@authority": example.com` + "\n" +
			`"signature-agent": "` + agentURL + `"` + "\n" +
			`"@signature-params": ` + draft01LegacyParams,
	}
}

var draft01RequestVectors = []draft01RequestVector{
	dictVector("-01 E.2.1 Signature-Agent dictionary",
		"https://signature-agent.test",
		"CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ=="),
	legacyVector("-01 E.2.2 legacy Signature-Agent sf-string",
		"https://signature-agent.test",
		"jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA=="),
	dictVector("editor's copy E.2.1 Signature-Agent dictionary",
		"https://signature-agent.test/.well-known/http-message-signatures-directory",
		"K/yVRxeBAr93LLpXNu+7VJysBLJzHbx5ei/qkTDFY2qm0ogzJaAWn0p8j/7NoG3VpFpBehIHOGDkczVCm2epDw=="),
	legacyVector("editor's copy E.2.2 legacy Signature-Agent sf-string",
		"https://signature-agent.test/.well-known/http-message-signatures-directory",
		"RgpOdhNGFX7UR38+uNNf79CsAQ/ll8H7FvrSoQyjUHMg0apFVJ691/TZIu4boservbg7ciRcoDnY0XLI4j/AAA=="),
}

func (v draft01RequestVector) request(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Signature-Agent", v.signatureAgent)
	req.Header.Set("Signature-Input", v.signatureInput)
	req.Header.Set("Signature", v.signature)
	return req
}

// draft01Profile is the set of -01 MUST checks expressed as VerifyOptions.
var draft01Profile = VerifyOptions{
	RequireTimestamps:       true,
	RequireAnyComponent:     []string{"@authority", "@target-uri"},
	RequireCoveredIfPresent: []string{"signature-agent"},
	RequireThumbprintKID:    true,
}

func TestDraft01RequestVectors(t *testing.T) {
	now := time.Unix(draft01Created+60, 0).UTC()

	for _, v := range draft01RequestVectors {
		t.Run(v.name, func(t *testing.T) {
			req := v.request(t)

			// The signature base must match the draft byte for byte.
			members, _, err := parseSignatureHeaders(req.Header)
			if err != nil || len(members) != 1 {
				t.Fatalf("parseSignatureHeaders: members=%d err=%v", len(members), err)
			}
			parsed, err := parseSignatureMember(members[0], false)
			if err != nil {
				t.Fatalf("parseSignatureMember: %v", err)
			}
			base, err := buildSignatureBase(req, parsed.Components, members[0].RawValue)
			if err != nil {
				t.Fatalf("buildSignatureBase: %v", err)
			}
			if base != v.wantBase {
				t.Fatalf("signature base mismatch\n got: %q\nwant: %q", base, v.wantBase)
			}

			for _, tc := range []struct {
				name string
				opts VerifyOptions
			}{
				{"default options", VerifyOptions{}},
				{"draft-01 profile", draft01Profile},
			} {
				verified, err := VerifyRequestWithOptions(v.request(t), nil, []JWK{draft01Ed25519JWK}, now, tc.opts)
				if err != nil {
					t.Fatalf("%s: VerifyRequestWithOptions: %v", tc.name, err)
				}
				if verified.Label != "sig2" || verified.KeyID != draft01KeyID || verified.Alg != HTTPAlgEd25519 || verified.Tag != "web-bot-auth" {
					t.Errorf("%s: verified = %+v", tc.name, verified)
				}
			}

			// A different authority must not verify.
			wrongAuth := v.request(t)
			wrongAuth.Host = "example.net"
			if _, err := VerifyRequest(wrongAuth, nil, []JWK{draft01Ed25519JWK}, now); err == nil {
				t.Error("expected VerifyRequest to reject the vector under a different @authority")
			}

			// A different Signature-Agent value must not verify.
			wrongAgent := v.request(t)
			wrongAgent.Header.Set("Signature-Agent", strings.Replace(v.signatureAgent, "signature-agent.test", "signature-agent.example", 1))
			if _, err := VerifyRequest(wrongAgent, nil, []JWK{draft01Ed25519JWK}, now); err == nil {
				t.Error("expected VerifyRequest to reject the vector with a different Signature-Agent")
			}
		})
	}
}

func TestDraft01SignedDirectoryResponseVector(t *testing.T) {
	// E.2.3 (identical in -01 and the editor's copy): the response body is signed exactly as shown, with no trailing newline.
	body := []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}`)
	const (
		authority      = "signature-agent.test"
		contentDigest  = "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:"
		signatureInput = `binding=("@authority";req "content-digest");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="http-message-signatures-directory"`
		signature      = `binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:`
		wantBase       = `"@authority";req: signature-agent.test` + "\n" +
			`"content-digest": sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:` + "\n" +
			`"@signature-params": ("@authority";req "content-digest");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="http-message-signatures-directory"`
	)
	now := time.Unix(draft01Created+60, 0).UTC()

	if got := ComputeContentDigest(body); got != contentDigest {
		t.Fatalf("ComputeContentDigest = %q, want %q", got, contentDigest)
	}

	hdr := func() http.Header {
		return http.Header{
			"Content-Digest":  {contentDigest},
			"Signature-Input": {signatureInput},
			"Signature":       {signature},
		}
	}

	members, _, err := parseSignatureHeaders(hdr())
	if err != nil || len(members) != 1 {
		t.Fatalf("parseSignatureHeaders: members=%d err=%v", len(members), err)
	}
	parsed, err := parseSignatureMember(members[0], true)
	if err != nil {
		t.Fatalf("parseSignatureMember: %v", err)
	}
	base, err := buildDirectorySignatureBase(authority, hdr(), parsed.Components, members[0].RawValue)
	if err != nil {
		t.Fatalf("buildDirectorySignatureBase: %v", err)
	}
	if base != wantBase {
		t.Fatalf("signature base mismatch\n got: %q\nwant: %q", base, wantBase)
	}

	verified, err := VerifyDirectoryResponse(authority, body, hdr(), []JWK{draft01Ed25519JWK}, now)
	if err != nil {
		t.Fatalf("VerifyDirectoryResponse: %v", err)
	}
	if verified.Label != "binding" || verified.KeyID != draft01KeyID || verified.Tag != TagHTTPSigDirectory {
		t.Errorf("verified = %+v", verified)
	}

	// The binding must not transfer to another authority.
	if _, err := VerifyDirectoryResponse("signature-agent.example", body, hdr(), []JWK{draft01Ed25519JWK}, now); err == nil {
		t.Error("expected VerifyDirectoryResponse to reject the vector under a different authority")
	}
	// The key set must not be swappable under the captured signature.
	swapped := []byte(strings.Replace(string(body), `"use":"sig"`, `"use":"enc"`, 1))
	if _, err := VerifyDirectoryResponse(authority, swapped, hdr(), []JWK{draft01Ed25519JWK}, now); err == nil {
		t.Error("expected VerifyDirectoryResponse to reject a different body")
	}
}
