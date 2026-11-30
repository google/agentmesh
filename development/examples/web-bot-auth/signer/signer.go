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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// maxValidity follows the draft's recommendation that expires be no more than
// 24 hours after created. The default is far shorter.
const maxValidity = 24 * time.Hour

// signer produces Web Bot Auth signatures (draft-ietf-webbotauth-httpsig-protocol)
// over ("@authority" "signature-agent";key=<label>) with Ed25519.
type signer struct {
	key            ed25519.PrivateKey
	keyID          string
	signatureAgent string
	label          string
	validity       time.Duration
	now            func() time.Time
	nonce          func() (string, error)
}

// signedHeaders are the three request headers a signer sets.
type signedHeaders struct {
	SignatureAgent string
	SignatureInput string
	Signature      string
}

func newSigner(key ed25519.PrivateKey, signatureAgent, label string, validity time.Duration) (*signer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing key is not an Ed25519 private key")
	}
	if err := checkSignatureAgent(signatureAgent); err != nil {
		return nil, err
	}
	if !isLabel(label) {
		return nil, fmt.Errorf("label %q is not a structured field key (lowercase letters, digits, _ - . *)", label)
	}
	if validity <= 0 || validity > maxValidity {
		return nil, fmt.Errorf("validity %s is outside (0, %s]", validity, maxValidity)
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing key has no Ed25519 public key")
	}
	return &signer{
		key:            key,
		keyID:          thumbprint(pub),
		signatureAgent: signatureAgent,
		label:          label,
		validity:       validity,
		now:            time.Now,
		nonce:          randomNonce,
	}, nil
}

// sign returns the headers for a request to authority. authority is the
// destination host as the site sees it in Host.
func (s *signer) sign(authority string) (signedHeaders, error) {
	authority = strings.ToLower(strings.TrimSpace(authority))
	if authority == "" || strings.ContainsAny(authority, " \t\r\n\"\\/") {
		return signedHeaders{}, fmt.Errorf("authority %q cannot be signed", authority)
	}
	nonce, err := s.nonce()
	if err != nil {
		return signedHeaders{}, fmt.Errorf("nonce: %w", err)
	}
	created := s.now().Unix()
	expires := created + int64(s.validity/time.Second)
	params := fmt.Sprintf(`("@authority" "signature-agent";key=%q);created=%d;expires=%d;keyid=%q;nonce=%q;tag="web-bot-auth"`,
		s.label, created, expires, s.keyID, nonce)
	agentMember := strconv.Quote(s.signatureAgent)
	sig := ed25519.Sign(s.key, []byte(signatureBase(authority, s.label, agentMember, params)))
	return signedHeaders{
		SignatureAgent: s.label + "=" + agentMember,
		SignatureInput: s.label + "=" + params,
		Signature:      s.label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":",
	}, nil
}

// signatureBase is the RFC 9421 Section 2.5 signature base for the two
// covered components. agentMember is the serialized Signature-Agent member
// value, a quoted String.
func signatureBase(authority, label, agentMember, params string) string {
	return `"@authority": ` + authority + "\n" +
		`"signature-agent";key="` + label + `": ` + agentMember + "\n" +
		`"@signature-params": ` + params
}

// thumbprint is the RFC 7638 JWK SHA-256 thumbprint of an Ed25519 key as
// defined for OKP keys in RFC 8037 Appendix A.3, base64url without padding.
func thumbprint(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// checkSignatureAgent accepts an absolute https URL that can be carried as a
// structured field String.
func checkSignatureAgent(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("signature agent %q must be an absolute https URL without user info", raw)
	}
	for _, c := range raw {
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return fmt.Errorf("signature agent %q has a character a structured field String cannot carry", raw)
		}
	}
	return nil
}

// isLabel reports whether s is a structured field key (RFC 9651 Section 3.1.2).
func isLabel(s string) bool {
	if s == "" || strings.ContainsRune("0123456789_-.", rune(s[0])) {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_-.*", c) {
			return false
		}
	}
	return true
}

// loadKey reads an Ed25519 private key from a PKCS#8 PEM file.
func loadKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s is not a PKCS#8 PEM private key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, want an Ed25519 key", path, parsed)
	}
	return key, nil
}

// generateKey writes a new Ed25519 key to path, readable by the owner only.
// It refuses to overwrite an existing file.
func generateKey(path string) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// directory is the JWKS a site fetches from the Signature-Agent URL, served
// as application/http-message-signatures-directory+json.
func directory(pub ed25519.PublicKey) ([]byte, error) {
	type jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Kid string `json:"kid"`
	}
	return json.MarshalIndent(struct {
		Keys []jwk `json:"keys"`
	}{Keys: []jwk{{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
		Kid: thumbprint(pub),
	}}}, "", "  ")
}
