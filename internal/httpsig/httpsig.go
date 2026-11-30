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

// Package httpsig implements stateless RFC 9421 HTTP Message Signatures,
// RFC 9530 Content-Digest, and RFC 7638 JWK SHA-256 thumbprints using only
// the Go standard library.
package httpsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// AlgES256 is ECDSA over NIST P-256 with SHA-256.
	AlgES256 = "ES256"
	// AlgEdDSA is Ed25519.
	AlgEdDSA = "EdDSA"
	// DefaultLabel is the default RFC 9421 signature label.
	DefaultLabel = "sig1"
	// TagWebBotAuth is the Web Bot Auth RFC 9421 signature tag.
	TagWebBotAuth = "web-bot-auth"
	// TagHTTPSigDirectory is the HTTP Message Signatures Directory response tag.
	TagHTTPSigDirectory = "http-message-signatures-directory"
	// ContentTypeHTTPSigDirectory is the media type for WBA key directories.
	ContentTypeHTTPSigDirectory = "application/http-message-signatures-directory+json"
)

// JWK is a public JSON Web Key (RFC 7517 / RFC 8037) for EC P-256 or Ed25519.
type JWK struct {
	KID string `json:"kid,omitempty"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// JWKS is a JSON Web Key Set (RFC 7517 §5).
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// Key holds a signing private key alongside its public JWK and RFC 7638 KID.
type Key struct {
	Signer crypto.Signer
	Alg    string
	KID    string
	JWK    JWK
}

// GenerateES256 creates a fresh P-256 signing key whose KID is its RFC 7638 thumbprint.
func GenerateES256() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ES256 key: %w", err)
	}
	return keyFromSigner(priv)
}

// GenerateEd25519 creates a fresh Ed25519 signing key whose KID is its RFC 7638 thumbprint.
func GenerateEd25519() (*Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	return keyFromSigner(priv)
}

// MarshalPKCS8PEM encodes k's private key as a PKCS#8 PEM block.
func MarshalPKCS8PEM(k *Key) ([]byte, error) {
	if k == nil || k.Signer == nil {
		return nil, errors.New("signing key is nil")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k.Signer)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS8 key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadPEMBundle loads one or more PKCS#8 or SEC1 EC PEM private keys from path.
// The first key signs outbound requests; all keys are published in JWKS to
// support zero-downtime key rotation.
func LoadPEMBundle(path string) ([]*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
	return ParsePEMBundle(raw)
}

// ParsePEMBundle parses one or more PEM-encoded private keys from raw bytes.
func ParsePEMBundle(raw []byte) ([]*Key, error) {
	var keys []*Key
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		k, err := parsePEMBlock(block)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM private key block found")
	}
	return keys, nil
}

// LoadPEMFile loads the primary private key from a PEM file.
func LoadPEMFile(path string) (*Key, error) {
	keys, err := LoadPEMBundle(path)
	if err != nil {
		return nil, err
	}
	return keys[0], nil
}

func parsePEMBlock(block *pem.Block) (*Key, error) {
	if pkcs8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := pkcs8.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T", pkcs8)
		}
		return keyFromSigner(signer)
	}
	if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return keyFromSigner(ecKey)
	}
	return nil, fmt.Errorf("unsupported PEM private key block %q", block.Type)
}

// PublicJWKFromSigner extracts the public JWK (including RFC 7638 KID) from an
// ECDSA P-256 or Ed25519 private key.
func PublicJWKFromSigner(s crypto.Signer) (JWK, error) {
	k, err := keyFromSigner(s)
	if err != nil {
		return JWK{}, err
	}
	return k.JWK, nil
}

func keyFromSigner(s crypto.Signer) (*Key, error) {
	switch k := s.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("unsupported EC curve %s (only P-256 is supported)", k.Curve.Params().Name)
		}
		rawPub, err := k.PublicKey.Bytes()
		if err != nil || len(rawPub) != 65 || rawPub[0] != 0x04 {
			return nil, fmt.Errorf("encode EC P-256 public key: %w", err)
		}
		jwk := JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(rawPub[1:33]),
			Y:   base64.RawURLEncoding.EncodeToString(rawPub[33:65]),
			Use: "sig",
			Alg: AlgES256,
		}
		kid, err := Thumbprint(jwk)
		if err != nil {
			return nil, err
		}
		jwk.KID = kid
		return &Key{Signer: k, Alg: AlgES256, KID: kid, JWK: jwk}, nil
	case ed25519.PrivateKey:
		pub := k.Public().(ed25519.PublicKey)
		jwk := JWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(pub),
			Use: "sig",
			Alg: AlgEdDSA,
		}
		kid, err := Thumbprint(jwk)
		if err != nil {
			return nil, err
		}
		jwk.KID = kid
		return &Key{Signer: k, Alg: AlgEdDSA, KID: kid, JWK: jwk}, nil
	default:
		return nil, fmt.Errorf("unsupported signing key type %T", s)
	}
}

// Thumbprint computes the RFC 7638 JWK SHA-256 thumbprint (base64url, unpadded).
func Thumbprint(jwk JWK) (string, error) {
	var canonical string
	switch jwk.Kty {
	case "EC":
		if jwk.Crv == "" || jwk.X == "" || jwk.Y == "" {
			return "", errors.New("EC JWK requires crv, x, and y")
		}
		b, err := json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{Crv: jwk.Crv, Kty: jwk.Kty, X: jwk.X, Y: jwk.Y})
		if err != nil {
			return "", err
		}
		canonical = string(b)
	case "OKP":
		if jwk.Crv == "" || jwk.X == "" {
			return "", errors.New("OKP JWK requires crv and x")
		}
		b, err := json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{Crv: jwk.Crv, Kty: jwk.Kty, X: jwk.X})
		if err != nil {
			return "", err
		}
		canonical = string(b)
	default:
		return "", fmt.Errorf("unsupported JWK kty %q", jwk.Kty)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ComputeContentDigest computes the RFC 9530 SHA-256 Content-Digest header value
// over raw body bytes using RFC 8941 standard base64 byte-sequence syntax.
func ComputeContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// NewNonce generates a 128-bit random base64url nonce for RFC 9421 signatures.
func NewNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate signature nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Component identifies one RFC 9421 covered component, with an optional
// RFC 9421 §2.1.2 dictionary member key parameter (e.g. "signature-agent";key="sig1").
type Component struct {
	Name string
	Key  string
}

func (c Component) format() string {
	if c.Key != "" {
		return fmt.Sprintf("%q;key=%q", c.Name, c.Key)
	}
	return fmt.Sprintf("%q", c.Name)
}

// SignOptions configures how SignRequest constructs RFC 9421 headers.
type SignOptions struct {
	Label                string
	Key                  *Key
	Created              time.Time
	Expires              time.Time
	Nonce                string
	Tag                  string
	DisableContentDigest bool
	ExtraHeaders         []string
}

var coreCoveredHeaders = []string{
	"signature-agent",
	"authorization",
	"content-digest",
	"content-type",
}

// SignRequest computes Content-Digest (when body is non-empty and enabled) and
// adds RFC 9421 Signature-Input and Signature headers to req.
func SignRequest(req *http.Request, body []byte, opts SignOptions) error {
	if req == nil {
		return errors.New("request is nil")
	}
	if opts.Key == nil || opts.Key.Signer == nil {
		return errors.New("signing key is required")
	}
	label := opts.Label
	if label == "" {
		label = DefaultLabel
	}
	if len(body) > 0 && !opts.DisableContentDigest {
		req.Header.Set("Content-Digest", ComputeContentDigest(body))
	}

	components := selectComponents(req, label, opts.ExtraHeaders)
	params := formatSignatureParams(components, opts.Key.KID, opts.Created, opts.Expires, opts.Nonce, opts.Tag)
	base, err := buildSignatureBase(req, components, params)
	if err != nil {
		return err
	}

	rawSig, err := signBytes(opts.Key.Signer, []byte(base))
	if err != nil {
		return err
	}

	req.Header.Set("Signature-Input", label+"="+params)
	req.Header.Set("Signature", label+"=:"+base64.StdEncoding.EncodeToString(rawSig)+":")
	return nil
}

// SignDirectoryResponse pre-signs a WBA HTTP Message Signatures Directory
// response for authority using key, covering @authority and content-digest.
func SignDirectoryResponse(authority string, body []byte, key *Key, now time.Time, ttl time.Duration) (sigInput, sig, digest string, err error) {
	if key == nil || key.Signer == nil {
		return "", "", "", errors.New("signing key is required")
	}
	if authority == "" {
		return "", "", "", errors.New("authority is required")
	}
	digest = ComputeContentDigest(body)
	components := []Component{
		{Name: "@authority"},
		{Name: "content-digest"},
	}
	params := formatSignatureParams(components, key.KID, now.UTC(), now.UTC().Add(ttl), "", TagHTTPSigDirectory)
	var base strings.Builder
	base.WriteString(`"@authority": `)
	base.WriteString(strings.ToLower(authority))
	base.WriteByte('\n')
	base.WriteString(`"content-digest": `)
	base.WriteString(digest)
	base.WriteByte('\n')
	base.WriteString(`"@signature-params": `)
	base.WriteString(params)

	rawSig, err := signBytes(key.Signer, []byte(base.String()))
	if err != nil {
		return "", "", "", err
	}
	sigInput = DefaultLabel + "=" + params
	sig = DefaultLabel + "=:" + base64.StdEncoding.EncodeToString(rawSig) + ":"
	return sigInput, sig, digest, nil
}

func selectComponents(req *http.Request, label string, extra []string) []Component {
	comps := []Component{
		{Name: "@method"},
		{Name: "@authority"},
		{Name: "@path"},
	}
	if req.URL != nil && req.URL.RawQuery != "" {
		comps = append(comps, Component{Name: "@query"})
	}
	seen := make(map[string]bool, len(coreCoveredHeaders)+len(extra))
	addHeader := func(h string) {
		lower := strings.ToLower(strings.TrimSpace(h))
		if lower == "" || seen[lower] || req.Header.Get(lower) == "" {
			return
		}
		seen[lower] = true
		comp := Component{Name: lower}
		if lower == "signature-agent" {
			if _, ok := extractDictionaryMember(req.Header.Get(lower), label); ok {
				comp.Key = label
			}
		}
		comps = append(comps, comp)
	}
	for _, h := range coreCoveredHeaders {
		addHeader(h)
	}
	for _, h := range extra {
		addHeader(h)
	}
	return comps
}

func formatSignatureParams(components []Component, keyID string, created, expires time.Time, nonce, tag string) string {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range components {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(c.format())
	}
	b.WriteByte(')')
	if !created.IsZero() {
		b.WriteString(";created=")
		b.WriteString(strconv.FormatInt(created.Unix(), 10))
	}
	if !expires.IsZero() {
		b.WriteString(";expires=")
		b.WriteString(strconv.FormatInt(expires.Unix(), 10))
	}
	if keyID != "" {
		fmt.Fprintf(&b, ";keyid=%q", keyID)
	}
	if nonce != "" {
		fmt.Fprintf(&b, ";nonce=%q", nonce)
	}
	if tag != "" {
		fmt.Fprintf(&b, ";tag=%q", tag)
	}
	return b.String()
}

func buildSignatureBase(req *http.Request, components []Component, sigParams string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		val, err := resolveComponentValue(req, c)
		if err != nil {
			return "", err
		}
		b.WriteString(c.format())
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParams)
	return b.String(), nil
}

func resolveComponentValue(req *http.Request, c Component) (string, error) {
	switch c.Name {
	case "@method":
		return strings.ToUpper(req.Method), nil
	case "@authority":
		auth := req.Host
		if auth == "" && req.URL != nil {
			auth = req.URL.Host
		}
		if auth == "" {
			return "", errors.New("request has no authority/Host")
		}
		return strings.ToLower(auth), nil
	case "@path":
		if req.URL == nil || req.URL.Path == "" {
			return "/", nil
		}
		return req.URL.EscapedPath(), nil
	case "@query":
		if req.URL == nil || req.URL.RawQuery == "" {
			return "?", nil
		}
		return "?" + req.URL.RawQuery, nil
	default:
		vals := req.Header.Values(c.Name)
		if len(vals) == 0 {
			return "", fmt.Errorf("covered header %q is missing", c.Name)
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			trimmed[i] = strings.TrimSpace(v)
		}
		joined := strings.Join(trimmed, ", ")
		if c.Key != "" {
			member, ok := extractDictionaryMember(joined, c.Key)
			if !ok {
				return "", fmt.Errorf("dictionary header %q has no member %q", c.Name, c.Key)
			}
			return member, nil
		}
		return joined, nil
	}
}

func extractDictionaryMember(headerVal, key string) (string, bool) {
	parts := splitTopLevelComma(headerVal)
	prefix := key + "="
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if rest, ok := strings.CutPrefix(p, prefix); ok {
			return strings.TrimSpace(rest), true
		}
	}
	return "", false
}

func splitTopLevelComma(s string) []string {
	var out []string
	start := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch ch {
		case '"':
			inQuote = true
		case ',':
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func signBytes(signer crypto.Signer, msg []byte) ([]byte, error) {
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("unsupported EC curve %s", k.Curve.Params().Name)
		}
		sum := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[0:32])
		s.FillBytes(sig[32:64])
		return sig, nil
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg), nil
	default:
		return nil, fmt.Errorf("unsupported signer %T", signer)
	}
}

// VerifiedSignature describes a cryptographically verified RFC 9421 signature.
type VerifiedSignature struct {
	Label      string
	KeyID      string
	Tag        string
	Nonce      string
	Created    int64
	Expires    int64
	Components []Component
}

// HasComponent reports whether the verified signature covered name.
func (v *VerifiedSignature) HasComponent(name string) bool {
	lower := strings.ToLower(name)
	for _, c := range v.Components {
		if c.Name == lower {
			return true
		}
	}
	return false
}

// VerifyRequest verifies the RFC 9421 Signature-Input and Signature headers on
// req against keys, including RFC 9530 Content-Digest verification when covered.
func VerifyRequest(req *http.Request, body []byte, keys []JWK, now time.Time) (*VerifiedSignature, error) {
	if req == nil {
		return nil, errors.New("request is nil")
	}
	sigInputHdr := strings.TrimSpace(req.Header.Get("Signature-Input"))
	sigHdr := strings.TrimSpace(req.Header.Get("Signature"))
	if sigInputHdr == "" || sigHdr == "" {
		return nil, errors.New("missing Signature-Input or Signature header")
	}

	label, sigParams, ok := strings.Cut(sigInputHdr, "=")
	if !ok || strings.TrimSpace(label) == "" {
		return nil, errors.New("malformed Signature-Input header")
	}
	label = strings.TrimSpace(label)
	sigParams = strings.TrimSpace(sigParams)

	parsed, err := parseSignatureParams(label, sigParams)
	if err != nil {
		return nil, err
	}
	if parsed.Expires > 0 && now.Unix() > parsed.Expires {
		return nil, errors.New("signature expired")
	}

	if parsed.HasComponent("content-digest") {
		expected := ComputeContentDigest(body)
		if got := strings.TrimSpace(req.Header.Get("Content-Digest")); got != expected {
			return nil, fmt.Errorf("content-digest mismatch: got %q, want %q", got, expected)
		}
	}

	sigVal, ok := extractDictionaryMember(sigHdr, label)
	if !ok || !strings.HasPrefix(sigVal, ":") || !strings.HasSuffix(sigVal, ":") {
		return nil, fmt.Errorf("missing or malformed Signature entry for label %q", label)
	}
	rawSig, err := base64.StdEncoding.DecodeString(sigVal[1 : len(sigVal)-1])
	if err != nil {
		return nil, fmt.Errorf("decode signature bytes: %w", err)
	}

	pubKey, err := findJWKByKID(keys, parsed.KeyID)
	if err != nil {
		return nil, err
	}
	if parsed.Tag == TagWebBotAuth {
		thumb, err := Thumbprint(pubKey)
		if err != nil || thumb != parsed.KeyID {
			return nil, errors.New("web-bot-auth keyid does not match RFC 7638 thumbprint")
		}
	}

	base, err := buildSignatureBase(req, parsed.Components, sigParams)
	if err != nil {
		return nil, err
	}
	if err := verifyBytes(pubKey, []byte(base), rawSig); err != nil {
		return nil, err
	}
	return parsed, nil
}

func parseSignatureParams(label, params string) (*VerifiedSignature, error) {
	if !strings.HasPrefix(params, "(") {
		return nil, errors.New("Signature-Input params must start with '('")
	}
	closeIdx := strings.IndexByte(params, ')')
	if closeIdx < 0 {
		return nil, errors.New("Signature-Input missing closing ')'")
	}
	inner := strings.TrimSpace(params[1:closeIdx])
	comps, err := parseCoveredComponents(inner)
	if err != nil {
		return nil, err
	}
	out := &VerifiedSignature{
		Label:      label,
		Components: comps,
	}
	rest := strings.TrimSpace(params[closeIdx+1:])
	for _, seg := range strings.Split(rest, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		k, v, ok := strings.Cut(seg, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "keyid":
			out.KeyID = strings.Trim(v, `"`)
		case "tag":
			out.Tag = strings.Trim(v, `"`)
		case "nonce":
			out.Nonce = strings.Trim(v, `"`)
		case "created":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid created param %q: %w", v, err)
			}
			out.Created = n
		case "expires":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid expires param %q: %w", v, err)
			}
			out.Expires = n
		}
	}
	return out, nil
}

func parseCoveredComponents(inner string) ([]Component, error) {
	if inner == "" {
		return nil, nil
	}
	var comps []Component
	i := 0
	for i < len(inner) {
		for i < len(inner) && inner[i] == ' ' {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] != '"' {
			return nil, fmt.Errorf("expected quoted component at offset %d in %q", i, inner)
		}
		end := strings.IndexByte(inner[i+1:], '"')
		if end < 0 {
			return nil, errors.New("unterminated quoted component")
		}
		name := inner[i+1 : i+1+end]
		i = i + 1 + end + 1
		comp := Component{Name: name}
		for i < len(inner) && inner[i] == ';' {
			i++
			nextSpace := strings.IndexAny(inner[i:], " ;")
			var token string
			if nextSpace < 0 {
				token = inner[i:]
				i = len(inner)
			} else {
				token = inner[i : i+nextSpace]
				i += nextSpace
			}
			if pk, pv, ok := strings.Cut(token, "="); ok && pk == "key" {
				comp.Key = strings.Trim(pv, `"`)
			}
		}
		comps = append(comps, comp)
	}
	return comps, nil
}

func findJWKByKID(keys []JWK, kid string) (JWK, error) {
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.KID == kid {
			return k, nil
		}
	}
	return JWK{}, fmt.Errorf("signing key %q not found", kid)
}

// PublicKeyFromJWK parses a public EC P-256 or Ed25519 key from a JWK.
func PublicKeyFromJWK(jwk JWK) (crypto.PublicKey, error) {
	switch jwk.Kty {
	case "EC":
		if jwk.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", jwk.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode EC x: %w", err)
		}
		yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil {
			return nil, fmt.Errorf("decode EC y: %w", err)
		}
		if len(xb) == 0 || len(xb) > 32 || len(yb) == 0 || len(yb) > 32 {
			return nil, errors.New("EC P-256 coordinate has invalid length")
		}
		var uncompressed [65]byte
		uncompressed[0] = 0x04
		copy(uncompressed[1+32-len(xb):33], xb)
		copy(uncompressed[33+32-len(yb):65], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
		if err != nil {
			return nil, fmt.Errorf("EC JWK point is not valid on P-256: %w", err)
		}
		return pub, nil
	case "OKP":
		if jwk.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", jwk.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode Ed25519 x: %w", err)
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(xb))
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", jwk.Kty)
	}
}

func verifyBytes(jwk JWK, msg, sig []byte) error {
	pub, err := PublicKeyFromJWK(jwk)
	if err != nil {
		return err
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return fmt.Errorf("expected 64-byte raw ECDSA P-256 signature, got %d", len(sig))
		}
		sum := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[0:32])
		s := new(big.Int).SetBytes(sig[32:64])
		if !ecdsa.Verify(k, sum[:], r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("expected 64-byte Ed25519 signature, got %d", len(sig))
		}
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("invalid EdDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key %T", pub)
	}
}
