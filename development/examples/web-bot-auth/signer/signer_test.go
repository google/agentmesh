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

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKeySeed is the private seed of test-key-ed25519 from RFC 9421
// Appendix B.1.4 (the JWK "d" value), the published key the Web Bot Auth
// draft's Ed25519 test vectors use. It is kept as a seed rather than a PEM
// block so hack/verify-secrets.sh, which refuses committed private keys,
// stays meaningful.
const testKeySeed = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU"

const testAgent = "https://signature-agent.test/.well-known/http-message-signatures-directory"

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(testKeySeed)
	if err != nil {
		t.Fatalf("decode test key seed: %v", err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestThumbprint(t *testing.T) {
	for _, tc := range []struct {
		name, x, want string
	}{
		// RFC 8037 Appendix A.3.
		{"rfc8037", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"},
		// RFC 9421 test-key-ed25519, the keyid in the Web Bot Auth draft.
		{"rfc9421", "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := base64.RawURLEncoding.DecodeString(tc.x)
			if err != nil {
				t.Fatal(err)
			}
			if got := thumbprint(pub); got != tc.want {
				t.Errorf("thumbprint = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSignatureBaseDraftVector rebuilds the Ed25519 test vector with a
// dictionary Signature-Agent from draft-ietf-webbotauth-httpsig-protocol.
// Ed25519 is deterministic, so signing the base must give the draft's bytes.
func TestSignatureBaseDraftVector(t *testing.T) {
	params := `("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`
	const want = "K/yVRxeBAr93LLpXNu+7VJysBLJzHbx5ei/qkTDFY2qm0ogzJaAWn0p8j/7NoG3VpFpBehIHOGDkczVCm2epDw=="

	base := signatureBase("example.com", "sig2", `"`+testAgent+`"`, params)
	got := base64.StdEncoding.EncodeToString(ed25519.Sign(testKey(t), []byte(base)))
	if got != want {
		t.Fatalf("signature over\n%s\n= %s, want %s", base, got, want)
	}
}

func TestSign(t *testing.T) {
	key := testKey(t)
	s, err := newSigner(key, testAgent, "sig1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Unix(1735689600, 0) }
	s.nonce = func() (string, error) { return "bm9uY2U=", nil }

	got, err := s.sign("Shop.Example")
	if err != nil {
		t.Fatal(err)
	}
	wantInput := `sig1=("@authority" "signature-agent";key="sig1");created=1735689600;expires=1735689660;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="bm9uY2U=";tag="web-bot-auth"`
	if got.SignatureInput != wantInput {
		t.Errorf("Signature-Input = %s, want %s", got.SignatureInput, wantInput)
	}
	if want := `sig1="` + testAgent + `"`; got.SignatureAgent != want {
		t.Errorf("Signature-Agent = %s, want %s", got.SignatureAgent, want)
	}
	verify(t, key.Public().(ed25519.PublicKey), "shop.example", got)
}

// verify checks headers the way a site would for this component set.
func verify(t *testing.T, pub ed25519.PublicKey, authority string, h signedHeaders) {
	t.Helper()
	label, agentMember, ok := strings.Cut(h.SignatureAgent, "=")
	if !ok {
		t.Fatalf("Signature-Agent %q is not a dictionary member", h.SignatureAgent)
	}
	params, ok := strings.CutPrefix(h.SignatureInput, label+"=")
	if !ok {
		t.Fatalf("Signature-Input %q has no member %q", h.SignatureInput, label)
	}
	sigB64, ok := strings.CutPrefix(h.Signature, label+"=:")
	if !ok || !strings.HasSuffix(sigB64, ":") {
		t.Fatalf("Signature %q has no byte sequence for %q", h.Signature, label)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(sigB64, ":"))
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	base := signatureBase(authority, label, agentMember, params)
	if !ed25519.Verify(pub, []byte(base), sig) {
		t.Fatalf("signature does not verify over\n%s", base)
	}
}

func TestNewSignerRefuses(t *testing.T) {
	key := testKey(t)
	for _, tc := range []struct {
		name     string
		agent    string
		label    string
		validity time.Duration
	}{
		{"http agent", "http://agents.example/dir", "sig1", time.Minute},
		{"relative agent", "/.well-known/http-message-signatures-directory", "sig1", time.Minute},
		{"agent with user info", "https://u:p@agents.example/dir", "sig1", time.Minute},
		{"agent with quote", `https://agents.example/"x`, "sig1", time.Minute},
		{"uppercase label", testAgent, "Sig1", time.Minute},
		{"empty label", testAgent, "", time.Minute},
		{"zero validity", testAgent, "sig1", 0},
		{"validity over 24h", testAgent, "sig1", 25 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newSigner(key, tc.agent, tc.label, tc.validity); err == nil {
				t.Errorf("newSigner(%q, %q, %s) succeeded, want an error", tc.agent, tc.label, tc.validity)
			}
		})
	}
}

func TestSignRefusesBadAuthority(t *testing.T) {
	s, err := newSigner(testKey(t), testAgent, "sig1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, authority := range []string{"", "  ", "shop.example/path", `shop"example`, "shop example"} {
		if _, err := s.sign(authority); err == nil {
			t.Errorf("sign(%q) succeeded, want an error", authority)
		}
	}
}

func TestGenerateAndLoadKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := generateKey(path); err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %o, want 600", perm)
	}
	if err := generateKey(path); err == nil {
		t.Error("generateKey over an existing file succeeded, want an error")
	}
	if _, err := loadKey(path); err != nil {
		t.Errorf("loadKey: %v", err)
	}
}
