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
// RFC 9530 Content-Digest / Repr-Digest, RFC 8941 Structured Fields, and
// RFC 7638 JWK SHA-256 thumbprints using only the Go standard library.
package httpsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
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
	// AlgES256 is JOSE ECDSA over NIST P-256 with SHA-256.
	AlgES256 = "ES256"
	// AlgEdDSA is JOSE Ed25519.
	AlgEdDSA = "EdDSA"
	// HTTPAlgES256 is the RFC 9421 IANA HTTP signature algorithm for ECDSA P-256 + SHA-256.
	HTTPAlgES256 = "ecdsa-p256-sha256"
	// HTTPAlgEd25519 is the RFC 9421 IANA HTTP signature algorithm for Ed25519.
	HTTPAlgEd25519 = "ed25519"
	// DefaultLabel is the default RFC 9421 signature label.
	DefaultLabel = "sig1"
	// TagHTTPSigDirectory is the HTTP Message Signatures Directory response tag.
	TagHTTPSigDirectory = "http-message-signatures-directory"
	// ContentTypeHTTPSigDirectory is the media type for HTTP Message Signatures key directories.
	ContentTypeHTTPSigDirectory = "application/http-message-signatures-directory+json"

	maxCreatedFutureSkewSec = 60
)

var p256HalfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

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

// HTTPAlg returns the RFC 9421 §3.3 HTTP Signature Algorithm identifier for k.
func (k *Key) HTTPAlg() string {
	if k == nil {
		return ""
	}
	return joseToHTTPAlg(k.Alg)
}

func joseToHTTPAlg(joseAlg string) string {
	switch joseAlg {
	case AlgES256:
		return HTTPAlgES256
	case AlgEdDSA:
		return HTTPAlgEd25519
	default:
		return ""
	}
}

func expectedHTTPAlgForJWK(jwk JWK) string {
	switch jwk.Kty {
	case "EC":
		if jwk.Crv == "P-256" {
			return HTTPAlgES256
		}
	case "OKP":
		if jwk.Crv == "Ed25519" {
			return HTTPAlgEd25519
		}
	}
	return ""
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

// ParsePEMBundle parses one or more PEM-encoded private keys from raw bytes,
// failing closed if any PEM block is damaged or followed by trailing non-whitespace data.
func ParsePEMBundle(raw []byte) ([]*Key, error) {
	var keys []*Key
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		consumed := rest[:len(rest)-len(next)]
		if bytes.Count(consumed, []byte("-----BEGIN ")) > 1 {
			return nil, fmt.Errorf("malformed PEM block before private key %d", len(keys))
		}
		k, err := parsePEMBlock(block)
		if err != nil {
			return nil, fmt.Errorf("private key block %d: %w", len(keys), err)
		}
		keys = append(keys, k)
		rest = next
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM private key block found")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("trailing or malformed PEM data after %d private key(s)", len(keys))
	}
	return keys, nil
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
		if k == nil || k.Curve == nil {
			return nil, errors.New("EC private key is nil")
		}
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("unsupported EC curve %s (only P-256 is supported)", k.Curve.Params().Name)
		}
		rawPub, err := k.PublicKey.Bytes()
		if err != nil {
			return nil, fmt.Errorf("encode EC P-256 public key: %w", err)
		}
		if len(rawPub) != 65 || rawPub[0] != 0x04 {
			return nil, fmt.Errorf("unexpected EC P-256 uncompressed public key length %d", len(rawPub))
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
		if len(k) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(k))
		}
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

func marshalCanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Thumbprint computes the RFC 7638 JWK SHA-256 thumbprint (base64url, unpadded).
func Thumbprint(jwk JWK) (string, error) {
	var canonical []byte
	var err error
	switch jwk.Kty {
	case "EC":
		if jwk.Crv == "" || jwk.X == "" || jwk.Y == "" {
			return "", errors.New("EC JWK requires crv, x, and y")
		}
		canonical, err = marshalCanonicalJSON(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{Crv: jwk.Crv, Kty: jwk.Kty, X: jwk.X, Y: jwk.Y})
	case "OKP":
		if jwk.Crv == "" || jwk.X == "" {
			return "", errors.New("OKP JWK requires crv and x")
		}
		if jwk.Y != "" {
			return "", errors.New("OKP JWK must not include y coordinate")
		}
		canonical, err = marshalCanonicalJSON(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{Crv: jwk.Crv, Kty: jwk.Kty, X: jwk.X})
	default:
		return "", fmt.Errorf("unsupported JWK kty %q", jwk.Kty)
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ComputeContentDigest computes the RFC 9530 SHA-256 Content-Digest / Repr-Digest
// header value over raw body bytes using RFC 8941 standard base64 byte-sequence syntax.
func ComputeContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// NewNonce generates a 64-byte random base64url RFC 9421 §2.3 signature nonce.
func NewNonce() (string, error) {
	var b [64]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate signature nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Component identifies one RFC 9421 covered component, with optional
// RFC 9421 §2.1.2 dictionary member key (;key="...") and §2.4 request-binding (;req).
type Component struct {
	Name string
	Key  string
	Req  bool
}

func (c Component) format() (string, error) {
	nameStr, err := FormatSFString(c.Name)
	if err != nil {
		return "", fmt.Errorf("component name: %w", err)
	}
	var b strings.Builder
	b.WriteString(nameStr)
	if c.Key != "" {
		keyStr, err := FormatSFString(c.Key)
		if err != nil {
			return "", fmt.Errorf("component key parameter: %w", err)
		}
		b.WriteString(";key=")
		b.WriteString(keyStr)
	}
	if c.Req {
		b.WriteString(";req")
	}
	return b.String(), nil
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

func methodExpectsBodyDigest(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

// SignRequest computes Content-Digest (when enabled and either body is non-empty
// or method is POST/PUT/PATCH) and attaches RFC 9421 Signature-Input and
// Signature headers to req. Existing signatures with distinct labels are
// preserved; duplicate labels return an error.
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
	if err := ValidateSFKey(label); err != nil {
		return fmt.Errorf("invalid signature label: %w", err)
	}

	effectiveMethod := req.Method
	if effectiveMethod == "" {
		effectiveMethod = http.MethodGet
	}
	if !opts.DisableContentDigest {
		if len(body) > 0 || methodExpectsBodyDigest(effectiveMethod) {
			req.Header.Set("Content-Digest", ComputeContentDigest(body))
		} else {
			req.Header.Del("Content-Digest")
		}
	}

	components := selectComponents(req, label, opts.ExtraHeaders, opts.DisableContentDigest)
	params, err := formatSignatureParams(components, opts.Key.HTTPAlg(), opts.Key.KID, opts.Created, opts.Expires, opts.Nonce, opts.Tag)
	if err != nil {
		return err
	}
	base, err := buildSignatureBase(req, components, params)
	if err != nil {
		return err
	}

	rawSig, err := signBytes(opts.Key.Signer, []byte(base))
	if err != nil {
		return err
	}

	sigInputEntry := label + "=" + params
	sigEntry := label + "=:" + base64.StdEncoding.EncodeToString(rawSig) + ":"
	if err := appendSignatureHeader(req.Header, "Signature-Input", label, sigInputEntry); err != nil {
		return err
	}
	if err := appendSignatureHeader(req.Header, "Signature", label, sigEntry); err != nil {
		return err
	}
	return nil
}

func appendSignatureHeader(hdr http.Header, name, label, entry string) error {
	existing := combineHeaderValues(hdr.Values(name))
	if existing == "" {
		hdr.Set(name, entry)
		return nil
	}
	members, err := parseSFDictionary(existing, false, false)
	if err != nil {
		return fmt.Errorf("existing %s header is malformed: %w", name, err)
	}
	for _, m := range members {
		if m.Key == label {
			return fmt.Errorf("%s already contains label %q", name, label)
		}
	}
	hdr.Set(name, existing+", "+entry)
	return nil
}

// SignDirectoryResponse pre-signs an HTTP Message Signatures Directory
// response for authority using key, covering ("@authority";req "content-digest")
// per RFC 9421 §2.4, RFC 9530, and draft-ietf-webbotauth-httpsig-protocol-01
// Appendix B.
func SignDirectoryResponse(authority string, body []byte, key *Key, now time.Time, ttl time.Duration) (sigInput, sig, contentDigest string, err error) {
	if key == nil || key.Signer == nil {
		return "", "", "", errors.New("signing key is required")
	}
	return SignDirectoryResponseKeys(authority, body, []*Key{key}, now, ttl)
}

// SignDirectoryResponseKeys pre-signs an HTTP Message Signatures Directory
// response for authority with every unique key in keys (sig1, sig2, ...) so
// each published key provides proof of possession during rotation, covering
// ("@authority";req "content-digest") per draft-ietf-webbotauth-httpsig-protocol-01
// Appendix B.
func SignDirectoryResponseKeys(authority string, body []byte, keys []*Key, now time.Time, ttl time.Duration) (sigInput, sig, contentDigest string, err error) {
	if ttl <= 0 {
		return "", "", "", fmt.Errorf("directory signature TTL must be positive, got %s", ttl)
	}
	normAuth, err := NormalizeAuthority(authority, "https")
	if err != nil {
		return "", "", "", fmt.Errorf("directory authority: %w", err)
	}
	validKeys := make([]*Key, 0, len(keys))
	seenKIDs := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k == nil || k.Signer == nil || seenKIDs[k.KID] {
			continue
		}
		seenKIDs[k.KID] = true
		validKeys = append(validKeys, k)
	}
	if len(validKeys) == 0 {
		return "", "", "", errors.New("signing key is required")
	}

	contentDigest = ComputeContentDigest(body)
	components := []Component{
		{Name: "@authority", Req: true},
		{Name: "content-digest"},
	}
	sigInputs := make([]string, 0, len(validKeys))
	sigs := make([]string, 0, len(validKeys))
	for i, k := range validKeys {
		label := fmt.Sprintf("sig%d", i+1)
		params, err := formatSignatureParams(components, k.HTTPAlg(), k.KID, now.UTC(), now.UTC().Add(ttl), "", TagHTTPSigDirectory)
		if err != nil {
			return "", "", "", err
		}
		var base strings.Builder
		base.WriteString(`"@authority";req: `)
		base.WriteString(normAuth)
		base.WriteByte('\n')
		base.WriteString(`"content-digest": `)
		base.WriteString(contentDigest)
		base.WriteByte('\n')
		base.WriteString(`"@signature-params": `)
		base.WriteString(params)

		rawSig, err := signBytes(k.Signer, []byte(base.String()))
		if err != nil {
			return "", "", "", err
		}
		sigInputs = append(sigInputs, label+"="+params)
		sigs = append(sigs, label+"=:"+base64.StdEncoding.EncodeToString(rawSig)+":")
	}
	return strings.Join(sigInputs, ", "), strings.Join(sigs, ", "), contentDigest, nil
}

// VerifyDirectoryResponse verifies a signed HTTP Message Signatures Directory
// response for authority against keys per draft-ietf-webbotauth-httpsig-protocol-01
// Appendix B (requiring "@authority";req and "content-digest").
func VerifyDirectoryResponse(authority string, body []byte, hdr http.Header, keys []JWK, now time.Time) (*VerifiedSignature, error) {
	if hdr == nil {
		return nil, errors.New("response headers are nil")
	}
	normAuth, err := NormalizeAuthority(authority, "https")
	if err != nil {
		return nil, fmt.Errorf("directory authority: %w", err)
	}
	sigInputs, sigs, err := parseSignatureHeaders(hdr)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, member := range sigInputs {
		parsed, err := parseSignatureMember(member, true)
		if err != nil {
			lastErr = err
			continue
		}
		rawSig, ok := sigs[member.Key]
		if !ok {
			lastErr = fmt.Errorf("missing Signature entry for label %q", member.Key)
			continue
		}
		if err := validateSignatureTimestamps(parsed, now); err != nil {
			lastErr = err
			continue
		}
		if parsed.Tag != TagHTTPSigDirectory {
			lastErr = fmt.Errorf("unexpected directory tag %q", parsed.Tag)
			continue
		}
		if !parsed.hasExactComponent(Component{Name: "@authority", Req: true}) {
			lastErr = errors.New(`directory signature must cover "@authority";req`)
			continue
		}
		if !parsed.hasExactComponent(Component{Name: "content-digest"}) {
			lastErr = errors.New(`directory signature must cover "content-digest"`)
			continue
		}
		if err := verifyDigestHeader(hdr, "Content-Digest", body); err != nil {
			lastErr = err
			continue
		}
		pubKey, err := findJWKByKID(keys, parsed.KeyID, false)
		if err != nil {
			lastErr = err
			continue
		}
		if err := validateSignatureAlg(parsed, pubKey); err != nil {
			return nil, err
		}
		base, err := buildDirectorySignatureBase(normAuth, hdr, parsed.Components, member.RawValue)
		if err != nil {
			return nil, err
		}
		if err := verifyBytes(pubKey, []byte(base), rawSig); err != nil {
			return nil, err
		}
		return parsed, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no verifiable directory signature found")
}

func buildDirectorySignatureBase(normAuth string, hdr http.Header, components []Component, sigParams string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		var val string
		var err error
		if c.Name == "@authority" && c.Req {
			val = normAuth
		} else if strings.HasPrefix(c.Name, "@") {
			return "", fmt.Errorf("unsupported directory derived component %q", c.Name)
		} else {
			val, err = resolveHeaderComponentValue(hdr, c)
			if err != nil {
				return "", err
			}
		}
		formatted, err := c.format()
		if err != nil {
			return "", err
		}
		b.WriteString(formatted)
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParams)
	return b.String(), nil
}

func selectComponents(req *http.Request, label string, extra []string, disableContentDigest bool) []Component {
	comps := []Component{
		{Name: "@method"},
		{Name: "@authority"},
		{Name: "@path"},
		{Name: "@query"},
	}
	seen := make(map[string]bool, len(coreCoveredHeaders)+len(extra))
	addHeader := func(h string) {
		lower := strings.ToLower(strings.TrimSpace(h))
		if lower == "" || seen[lower] {
			return
		}
		if disableContentDigest && lower == "content-digest" {
			return
		}
		vals := req.Header.Values(lower)
		if len(vals) == 0 {
			return
		}
		seen[lower] = true
		comp := Component{Name: lower}
		if lower == "signature-agent" {
			joined := combineHeaderValues(vals)
			if _, ok := extractCanonicalDictMember(joined, label); ok {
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

func formatSignatureParams(components []Component, httpAlg, keyID string, created, expires time.Time, nonce, tag string) (string, error) {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range components {
		if i > 0 {
			b.WriteByte(' ')
		}
		formatted, err := c.format()
		if err != nil {
			return "", err
		}
		b.WriteString(formatted)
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
	if httpAlg != "" {
		algStr, err := FormatSFString(httpAlg)
		if err != nil {
			return "", fmt.Errorf("alg parameter: %w", err)
		}
		b.WriteString(";alg=")
		b.WriteString(algStr)
	}
	if keyID != "" {
		kidStr, err := FormatSFString(keyID)
		if err != nil {
			return "", fmt.Errorf("keyid parameter: %w", err)
		}
		b.WriteString(";keyid=")
		b.WriteString(kidStr)
	}
	if nonce != "" {
		nonceStr, err := FormatSFString(nonce)
		if err != nil {
			return "", fmt.Errorf("nonce parameter: %w", err)
		}
		b.WriteString(";nonce=")
		b.WriteString(nonceStr)
	}
	if tag != "" {
		tagStr, err := FormatSFString(tag)
		if err != nil {
			return "", fmt.Errorf("tag parameter: %w", err)
		}
		b.WriteString(";tag=")
		b.WriteString(tagStr)
	}
	return b.String(), nil
}

func buildSignatureBase(req *http.Request, components []Component, sigParams string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		val, err := resolveComponentValue(req, c)
		if err != nil {
			return "", err
		}
		formatted, err := c.format()
		if err != nil {
			return "", err
		}
		b.WriteString(formatted)
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParams)
	return b.String(), nil
}

func requestScheme(req *http.Request) string {
	if req.URL != nil && req.URL.Scheme != "" {
		return strings.ToLower(req.URL.Scheme)
	}
	if req.TLS != nil {
		return "https"
	}
	return "http"
}

func resolveComponentValue(req *http.Request, c Component) (string, error) {
	if c.Req {
		return "", fmt.Errorf("component %q carries ;req on a request signature", c.Name)
	}
	if strings.HasPrefix(c.Name, "@") {
		if c.Key != "" {
			return "", fmt.Errorf("derived component %q cannot carry ;key parameter", c.Name)
		}
		switch c.Name {
		case "@method":
			if req.Method == "" {
				return http.MethodGet, nil
			}
			return req.Method, nil
		case "@authority":
			auth := req.Host
			if auth == "" && req.URL != nil {
				auth = req.URL.Host
			}
			if auth == "" {
				return "", errors.New("request has no authority/Host")
			}
			return NormalizeAuthority(auth, requestScheme(req))
		case "@scheme":
			return requestScheme(req), nil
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
		case "@target-uri":
			if req.URL == nil {
				return "", errors.New("request has no target URI")
			}
			if req.URL.Scheme != "" && req.URL.Host != "" {
				return req.URL.String(), nil
			}
			auth := req.Host
			if auth == "" {
				auth = req.URL.Host
			}
			if auth == "" {
				return "", errors.New("request has no absolute target URI")
			}
			scheme := requestScheme(req)
			normAuth, err := NormalizeAuthority(auth, scheme)
			if err != nil {
				return "", err
			}
			return scheme + "://" + normAuth + req.URL.RequestURI(), nil
		default:
			return "", fmt.Errorf("unsupported derived component %q", c.Name)
		}
	}
	return resolveHeaderComponentValue(req.Header, c)
}

func combineHeaderValues(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	trimmed := make([]string, len(vals))
	for i, v := range vals {
		trimmed[i] = normalizeHTTPFieldValue(v)
	}
	return strings.Join(trimmed, ", ")
}

func resolveHeaderComponentValue(hdr http.Header, c Component) (string, error) {
	vals := hdr.Values(c.Name)
	if len(vals) == 0 {
		return "", fmt.Errorf("covered header %q is missing", c.Name)
	}
	joined := combineHeaderValues(vals)
	if c.Key != "" {
		member, ok := extractCanonicalDictMember(joined, c.Key)
		if !ok {
			return "", fmt.Errorf("dictionary header %q has no member %q", c.Name, c.Key)
		}
		return member, nil
	}
	return joined, nil
}

func extractCanonicalDictMember(headerVal, key string) (string, bool) {
	members, err := parseSFDictionary(headerVal, false, false)
	if err != nil {
		return "", false
	}
	for _, m := range members {
		if m.Key == key {
			s, err := m.serializeValue()
			if err != nil {
				return "", false
			}
			return s, true
		}
	}
	return "", false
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
		// Normalize to low-S (s <= N/2) when signing to prevent local ECDSA malleability.
		// Note: VerifyRequest accepts both low-S and high-S for RFC 9421 §3.3.4 interop;
		// replay caches MUST key on (keyid, nonce) rather than raw signature bytes.
		if s.Cmp(p256HalfN) > 0 {
			s = new(big.Int).Sub(elliptic.P256().Params().N, s)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[0:32])
		s.FillBytes(sig[32:64])
		return sig, nil
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(k))
		}
		return ed25519.Sign(k, msg), nil
	default:
		return nil, fmt.Errorf("unsupported signer %T", signer)
	}
}

// VerifiedSignature describes a cryptographically verified RFC 9421 signature.
type VerifiedSignature struct {
	Label      string
	Alg        string
	KeyID      string
	Tag        string
	Nonce      string
	Created    int64
	HasCreated bool
	Expires    int64
	HasExpires bool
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

func (v *VerifiedSignature) hasExactComponent(want Component) bool {
	for _, c := range v.Components {
		if c == want {
			return true
		}
	}
	return false
}

// VerifyOptions configures optional verification policy checks for
// VerifyRequestWithOptions beyond core RFC 9421 and RFC 9530 validation.
type VerifyOptions struct {
	// RequireTimestamps requires both created and expires signature parameters.
	RequireTimestamps bool
	// MaxLifetime caps expires - created when positive (and requires both
	// created and expires parameters).
	MaxLifetime time.Duration
	// RequireAnyComponent requires at least one of these component names
	// (e.g. "@authority", "@target-uri") to be covered by the signature.
	RequireAnyComponent []string
	// RequireCoveredIfPresent requires each named HTTP header to be covered
	// whenever that header is present on the request.
	RequireCoveredIfPresent []string
	// RequireThumbprintKID requires keyid to equal the JWK's RFC 7638 SHA-256
	// thumbprint and rejects conflicting JWK kid values.
	RequireThumbprintKID bool
}

// VerifyRequest verifies the RFC 9421 Signature-Input and Signature headers on
// req against keys using default verification options.
func VerifyRequest(req *http.Request, body []byte, keys []JWK, now time.Time) (*VerifiedSignature, error) {
	return VerifyRequestWithOptions(req, body, keys, now, VerifyOptions{})
}

// VerifyRequestWithOptions verifies the RFC 9421 Signature-Input and Signature
// headers on req against keys, including multi-signature headers, strict
// RFC 8941 parsing, RFC 9530 Content-Digest verification when covered,
// algorithm binding, and any caller-supplied VerifyOptions policy checks.
func VerifyRequestWithOptions(req *http.Request, body []byte, keys []JWK, now time.Time, opts VerifyOptions) (*VerifiedSignature, error) {
	if req == nil {
		return nil, errors.New("request is nil")
	}
	sigInputs, sigs, err := parseSignatureHeaders(req.Header)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, member := range sigInputs {
		parsed, err := parseSignatureMember(member, false)
		if err != nil {
			lastErr = err
			if len(sigInputs) == 1 {
				return nil, err
			}
			continue
		}
		rawSig, ok := sigs[member.Key]
		if !ok {
			lastErr = fmt.Errorf("missing Signature entry for label %q", member.Key)
			if len(sigInputs) == 1 {
				return nil, lastErr
			}
			continue
		}
		pubKey, err := findJWKByKID(keys, parsed.KeyID, opts.RequireThumbprintKID)
		if err != nil {
			lastErr = err
			// In multi-signature requests, another label may be signed by our key.
			continue
		}
		if err := validateSignatureTimestamps(parsed, now); err != nil {
			return nil, err
		}
		if err := validateSignatureAlg(parsed, pubKey); err != nil {
			return nil, err
		}
		if err := validateVerifyOptions(req, parsed, pubKey, opts); err != nil {
			return nil, err
		}
		if parsed.HasComponent("content-digest") {
			if err := verifyDigestHeader(req.Header, "Content-Digest", body); err != nil {
				return nil, err
			}
		}

		base, err := buildSignatureBase(req, parsed.Components, member.RawValue)
		if err != nil {
			return nil, err
		}
		if err := verifyBytes(pubKey, []byte(base), rawSig); err != nil {
			return nil, err
		}
		return parsed, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no verifiable signature found")
}

func parseSignatureHeaders(hdr http.Header) ([]sfDictMember, map[string][]byte, error) {
	sigInputHdr := combineHeaderValues(hdr.Values("Signature-Input"))
	sigHdr := combineHeaderValues(hdr.Values("Signature"))
	if sigInputHdr == "" || sigHdr == "" {
		return nil, nil, errors.New("missing Signature-Input or Signature header")
	}
	sigInputs, err := parseSFDictionary(sigInputHdr, false, true)
	if err != nil {
		return nil, nil, fmt.Errorf("malformed Signature-Input header: %w", err)
	}
	if len(sigInputs) == 0 {
		return nil, nil, errors.New("empty Signature-Input header")
	}
	sigMembers, err := parseSFDictionary(sigHdr, false, false)
	if err != nil {
		return nil, nil, fmt.Errorf("malformed Signature header: %w", err)
	}
	sigs := make(map[string][]byte, len(sigMembers))
	for _, m := range sigMembers {
		if m.IsInnerList || m.Item.Bare.Kind != sfKindByteSeq {
			return nil, nil, fmt.Errorf("malformed Signature entry for label %q: expected byte sequence", m.Key)
		}
		sigs[m.Key] = m.Item.Bare.Bytes
	}
	return sigInputs, sigs, nil
}

func parseSignatureMember(member sfDictMember, allowReq bool) (*VerifiedSignature, error) {
	if !member.IsInnerList {
		return nil, fmt.Errorf("Signature-Input entry %q must be an inner list", member.Key)
	}
	comps, err := parseCoveredComponentsFromItems(member.Items, allowReq)
	if err != nil {
		return nil, err
	}
	out := &VerifiedSignature{
		Label:      member.Key,
		Components: comps,
	}
	for _, p := range member.Params {
		switch p.Key {
		case "keyid":
			if p.Val.Kind != sfKindString {
				return nil, errors.New("keyid parameter must be a string")
			}
			out.KeyID = p.Val.Str
		case "alg":
			if p.Val.Kind != sfKindString {
				return nil, errors.New("alg parameter must be a string")
			}
			out.Alg = p.Val.Str
		case "tag":
			if p.Val.Kind != sfKindString {
				return nil, errors.New("tag parameter must be a string")
			}
			out.Tag = p.Val.Str
		case "nonce":
			if p.Val.Kind != sfKindString {
				return nil, errors.New("nonce parameter must be a string")
			}
			out.Nonce = p.Val.Str
		case "created":
			if p.Val.Kind != sfKindInt {
				return nil, errors.New("created parameter must be an integer")
			}
			out.Created = p.Val.Int
			out.HasCreated = true
		case "expires":
			if p.Val.Kind != sfKindInt {
				return nil, errors.New("expires parameter must be an integer")
			}
			out.Expires = p.Val.Int
			out.HasExpires = true
		}
	}
	return out, nil
}

func parseCoveredComponentsFromItems(items []sfItem, allowReq bool) ([]Component, error) {
	comps := make([]Component, 0, len(items))
	seen := make(map[Component]bool, len(items))
	for _, it := range items {
		if it.Bare.Kind != sfKindString {
			return nil, errors.New("covered component identifier must be a string")
		}
		name := it.Bare.Str
		if name == "" {
			return nil, errors.New("covered component identifier is empty")
		}
		if name != strings.ToLower(name) {
			return nil, fmt.Errorf("covered component %q must be lowercase", name)
		}
		if name == "@signature-params" {
			return nil, errors.New(`"@signature-params" is forbidden in covered components`)
		}
		comp := Component{Name: name}
		for _, p := range it.Params {
			switch p.Key {
			case "key":
				if p.Val.Kind != sfKindString || p.Val.Str == "" {
					return nil, fmt.Errorf("component %q has invalid ;key parameter", name)
				}
				comp.Key = p.Val.Str
			case "req":
				if !allowReq {
					return nil, fmt.Errorf("component %q carries unsupported ;req parameter on request signature", name)
				}
				if p.Val.Kind != sfKindBool || !p.Val.Bool {
					return nil, fmt.Errorf("component %q has invalid ;req parameter", name)
				}
				comp.Req = true
			default:
				return nil, fmt.Errorf("component %q carries unsupported parameter %q", name, p.Key)
			}
		}
		if seen[comp] {
			return nil, fmt.Errorf("duplicate covered component %q", name)
		}
		seen[comp] = true
		comps = append(comps, comp)
	}
	return comps, nil
}

func validateSignatureTimestamps(parsed *VerifiedSignature, now time.Time) error {
	nowUnix := now.Unix()
	if parsed.HasCreated {
		if parsed.Created < 0 {
			return fmt.Errorf("negative created timestamp %d", parsed.Created)
		}
		if parsed.Created > nowUnix+maxCreatedFutureSkewSec {
			return fmt.Errorf("signature created timestamp %d is in the future", parsed.Created)
		}
	}
	if parsed.HasExpires {
		if parsed.Expires <= 0 {
			return fmt.Errorf("invalid expires timestamp %d", parsed.Expires)
		}
		if nowUnix >= parsed.Expires {
			return errors.New("signature expired")
		}
	}
	if parsed.HasCreated && parsed.HasExpires && parsed.Expires <= parsed.Created {
		return fmt.Errorf("signature expires (%d) must be after created (%d)", parsed.Expires, parsed.Created)
	}
	return nil
}

func validateSignatureAlg(parsed *VerifiedSignature, pubKey JWK) error {
	if parsed.Alg == "" {
		return nil
	}
	want := expectedHTTPAlgForJWK(pubKey)
	if want == "" || parsed.Alg != want {
		return fmt.Errorf("signature alg %q does not match key algorithm %q", parsed.Alg, want)
	}
	return nil
}

func validateVerifyOptions(req *http.Request, parsed *VerifiedSignature, pubKey JWK, opts VerifyOptions) error {
	if (opts.RequireTimestamps || opts.MaxLifetime > 0) && (!parsed.HasCreated || !parsed.HasExpires) {
		return errors.New("signature requires both created and expires parameters")
	}
	if opts.MaxLifetime > 0 {
		maxSec := int64(opts.MaxLifetime / time.Second)
		if maxSec <= 0 {
			maxSec = 1
		}
		if parsed.Expires-parsed.Created > maxSec {
			return fmt.Errorf("signature lifetime %ds exceeds maximum %ds", parsed.Expires-parsed.Created, maxSec)
		}
	}
	if len(opts.RequireAnyComponent) > 0 {
		matched := false
		for _, comp := range opts.RequireAnyComponent {
			if parsed.HasComponent(comp) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("signature must cover at least one of %v", opts.RequireAnyComponent)
		}
	}
	for _, hdrName := range opts.RequireCoveredIfPresent {
		if len(req.Header.Values(hdrName)) > 0 && !parsed.HasComponent(hdrName) {
			return fmt.Errorf("signature must cover %q when header is present", strings.ToLower(hdrName))
		}
	}
	if opts.RequireThumbprintKID {
		thumb, err := Thumbprint(pubKey)
		if err != nil || thumb != parsed.KeyID {
			return errors.New("signature keyid does not match RFC 7638 thumbprint")
		}
		if pubKey.KID != "" && pubKey.KID != thumb {
			return errors.New("JWK kid conflicts with RFC 7638 thumbprint")
		}
	}
	return nil
}

func verifyDigestHeader(hdr http.Header, headerName string, body []byte) error {
	combined := combineHeaderValues(hdr.Values(headerName))
	if combined == "" {
		return fmt.Errorf("missing %s header", headerName)
	}
	members, err := parseSFDictionary(combined, true, false)
	if err != nil {
		return fmt.Errorf("malformed %s header: %w", headerName, err)
	}
	verifiedAny := false
	for _, m := range members {
		if m.IsInnerList || m.Item.Bare.Kind != sfKindByteSeq {
			return fmt.Errorf("malformed %s entry %q: expected byte sequence", headerName, m.Key)
		}
		switch m.Key {
		case "sha-256":
			sum := sha256.Sum256(body)
			if subtle.ConstantTimeCompare(m.Item.Bare.Bytes, sum[:]) != 1 {
				return fmt.Errorf("%s sha-256 mismatch", headerName)
			}
			verifiedAny = true
		case "sha-512":
			sum := sha512.Sum512(body)
			if subtle.ConstantTimeCompare(m.Item.Bare.Bytes, sum[:]) != 1 {
				return fmt.Errorf("%s sha-512 mismatch", headerName)
			}
			verifiedAny = true
		}
	}
	if !verifiedAny {
		return fmt.Errorf("%s header contains no supported digest algorithm (sha-256, sha-512)", headerName)
	}
	return nil
}

func findJWKByKID(keys []JWK, kid string, requireThumbprint bool) (JWK, error) {
	if kid == "" {
		return JWK{}, errors.New("signature missing keyid parameter")
	}
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.KID != "" {
			if k.KID == kid {
				return k, nil
			}
			if !requireThumbprint {
				continue
			}
		}
		// Standard WBA directories omit "kid" and match by RFC 7638 thumbprint.
		if thumb, err := Thumbprint(k); err == nil && thumb == kid {
			if k.KID != "" && k.KID != thumb {
				return JWK{}, fmt.Errorf("JWK kid %q conflicts with RFC 7638 thumbprint %q", k.KID, thumb)
			}
			return k, nil
		}
	}
	return JWK{}, fmt.Errorf("signing key %q not found", kid)
}

func decodeStrictRawURLBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n \t") {
		return nil, errors.New("base64url value contains whitespace or line breaks")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// PublicKeyFromJWK parses a public EC P-256 or Ed25519 key from a JWK.
func PublicKeyFromJWK(jwk JWK) (crypto.PublicKey, error) {
	switch jwk.Kty {
	case "EC":
		if jwk.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", jwk.Crv)
		}
		if jwk.Alg != "" && jwk.Alg != AlgES256 {
			return nil, fmt.Errorf("EC P-256 JWK has incompatible alg %q", jwk.Alg)
		}
		xb, err := decodeStrictRawURLBase64(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode EC x: %w", err)
		}
		yb, err := decodeStrictRawURLBase64(jwk.Y)
		if err != nil {
			return nil, fmt.Errorf("decode EC y: %w", err)
		}
		// RFC 7518 §6.2.1.2-3: P-256 coordinates MUST be full 32-octet fixed-width values.
		if len(xb) != 32 || len(yb) != 32 {
			return nil, fmt.Errorf("EC P-256 coordinates must be 32 octets each (got x=%d, y=%d)", len(xb), len(yb))
		}
		var uncompressed [65]byte
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
		if err != nil {
			return nil, fmt.Errorf("EC JWK point is not valid on P-256: %w", err)
		}
		return pub, nil
	case "OKP":
		if jwk.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", jwk.Crv)
		}
		if jwk.Alg != "" && jwk.Alg != AlgEdDSA {
			return nil, fmt.Errorf("Ed25519 JWK has incompatible alg %q", jwk.Alg)
		}
		if jwk.Y != "" {
			return nil, errors.New("OKP Ed25519 JWK must not include y coordinate")
		}
		xb, err := decodeStrictRawURLBase64(jwk.X)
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
