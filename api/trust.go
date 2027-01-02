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

package api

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
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ErrInsecureControlPlaneURL marks a plaintext control-plane URL to a host
// that is not loopback. Whoever answers that URL becomes the trust root
// (/keys, enrollment, router addresses), so without TLS that is whoever sits
// on the path.
var ErrInsecureControlPlaneURL = errors.New("plaintext http:// control plane URL to a non-loopback host")

// NormalizeControlPlaneURL canonicalizes a control plane URL: it trims surrounding
// whitespace, prepends https:// if no scheme is present, strips all trailing slashes,
// and returns an empty string when the input is empty.
func NormalizeControlPlaneURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	for strings.HasSuffix(raw, "/") && !strings.HasSuffix(raw, "://") {
		raw = strings.TrimSuffix(raw, "/")
	}
	return raw
}

// ValidateControlPlaneTransport accepts https://, accepts http:// only to a
// loopback host, and otherwise refuses unless allowInsecure is set by the
// operator (the --insecure-control-plane flag) for a network they trust.
func ValidateControlPlaneTransport(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid control plane URL %q: %w", rawURL, err)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("control plane URL %q has no host", rawURL)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowInsecure || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%w: %q (use https://, or pass --insecure-control-plane to accept plaintext on a network you trust)", ErrInsecureControlPlaneURL, rawURL)
	default:
		return fmt.Errorf("control plane URL %q must use http:// or https://", rawURL)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// KeysResponseFreshness bounds how far a signed /keys or /revocations
// response's timestamp may be from the receiver's clock: a captured response
// must not be able to keep a retired key trusted or replay a stale revocation
// snapshot.
const KeysResponseFreshness = 5 * time.Minute

const (
	keysResponseV2DomainTag      = "agentmesh:keys-resp:v2\x00"
	revocationsResponseDomainTag = "agentmesh:revocations-resp:v1\x00"
	policyResponseDomainTag      = "agentmesh:policy-resp:v1\x00"
	policyRulesDigestDomainTag   = "agentmesh:policy-rules:v1\x00"
	intermediateCertDomainTag    = "agentmesh:intermediate-cert:v1\x00"
	meshEventV2DomainTag         = "agentmesh:mesh-event:v2\x00"
	meshEventHashDomainTag       = "agentmesh:mesh-event-hash:v1\x00"
	maxRootKeyEpoch              = 0xFFFF
	maxP256DERSigBytes           = 72
	maxP384DERSigBytes           = 104
	maxP521DERSigBytes           = 141
)

// ErrStaleMeshEvent indicates a cryptographically valid MeshEvent whose
// event_time lies outside the receiver's freshness window. GossipSub validators
// treat this as ValidationIgnore rather than ValidationReject so honest relays
// forwarding a delayed event are not penalized.
var ErrStaleMeshEvent = errors.New("mesh event is outside the freshness window")

var (
	p256Order     = elliptic.P256().Params().N
	p256HalfOrder = new(big.Int).Rsh(p256Order, 1)

	validThirdPartyPurposes = map[string]bool{
		"auditor_verdict": true,
		"declassify":      true,
		"step_up_attest":  true,
		"rot_attest":      true,
	}
)

type ecdsaDERSignature struct {
	R, S *big.Int
}

// IsNilInterfaceOrValue reports whether v is nil or holds a typed nil
// pointer, interface, slice, map, func, or chan.
func IsNilInterfaceOrValue(v any) bool {
	return isNilInterfaceOrValue(v)
}

func isNilInterfaceOrValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func ecdsaCurveParams(curve elliptic.Curve) (order, halfOrder *big.Int, maxDER int, hashFn func([]byte) []byte, err error) {
	switch curve {
	case elliptic.P256():
		return p256Order, p256HalfOrder, maxP256DERSigBytes, func(m []byte) []byte { d := sha256.Sum256(m); return d[:] }, nil
	case elliptic.P384():
		n := elliptic.P384().Params().N
		return n, new(big.Int).Rsh(n, 1), maxP384DERSigBytes, func(m []byte) []byte { d := sha512.Sum384(m); return d[:] }, nil
	case elliptic.P521():
		n := elliptic.P521().Params().N
		return n, new(big.Int).Rsh(n, 1), maxP521DERSigBytes, func(m []byte) []byte { d := sha512.Sum512(m); return d[:] }, nil
	default:
		return nil, nil, 0, nil, fmt.Errorf("unsupported ecdsa curve %v", curve)
	}
}

// NormalizeECDSALowS re-encodes a valid canonical ASN.1 DER ECDSA signature
// for P-256, P-384, or P-521 into strict canonical low-S form (1 <= s <= N/2).
func NormalizeECDSALowS(curve elliptic.Curve, derSig []byte) ([]byte, error) {
	order, halfOrder, maxDER, _, err := ecdsaCurveParams(curve)
	if err != nil {
		return nil, err
	}
	if len(derSig) == 0 || len(derSig) > maxDER {
		return nil, errors.New("invalid ASN.1 DER ecdsa signature length")
	}
	var parsed ecdsaDERSignature
	rest, err := asn1.Unmarshal(derSig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, errors.New("malformed ASN.1 DER ecdsa signature")
	}
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(order) >= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(order) >= 0 {
		return nil, errors.New("ecdsa signature scalar out of range")
	}
	canonicalIn, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(derSig, canonicalIn) {
		return nil, errors.New("non-canonical ASN.1 DER ecdsa signature")
	}
	if parsed.S.Cmp(halfOrder) > 0 {
		parsed.S = new(big.Int).Sub(order, parsed.S)
		return asn1.Marshal(parsed)
	}
	return slices.Clone(derSig), nil
}

// VerifyECDSAStrictLowS verifies that sig is a canonical ASN.1 DER, low-S
// ECDSA signature by pub over the curve-matched SHA-2 digest of payload
// (SHA-256 for P-256, SHA-384 for P-384, SHA-512 for P-521).
func VerifyECDSAStrictLowS(pub *ecdsa.PublicKey, payload, sig []byte) error {
	if pub == nil || pub.X == nil || pub.Y == nil { //nolint:staticcheck // SA1019: stdlib pub.ECDH() panics in pointFromAffine when X or Y is nil
		return errors.New("ecdsa verifying key is nil")
	}
	order, halfOrder, maxDER, hashFn, err := ecdsaCurveParams(pub.Curve)
	if err != nil {
		return err
	}
	if len(sig) == 0 || len(sig) > maxDER {
		return errors.New("invalid ASN.1 DER ecdsa signature length")
	}
	if _, err := pub.ECDH(); err != nil {
		return fmt.Errorf("invalid ecdsa verifying key: %w", err)
	}
	var parsed ecdsaDERSignature
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return errors.New("malformed ASN.1 DER ecdsa signature")
	}
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(order) >= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(halfOrder) > 0 {
		return errors.New("ecdsa signature must be canonical low-S")
	}
	reencoded, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(sig, reencoded) {
		return errors.New("non-canonical ASN.1 DER ecdsa signature")
	}
	if !ecdsa.Verify(pub, hashFn(payload), parsed.R, parsed.S) {
		return errors.New("ecdsa signature verification failed")
	}
	return nil
}

func normalizeP256LowS(derSig []byte) ([]byte, error) {
	return NormalizeECDSALowS(elliptic.P256(), derSig)
}

// VerifyP256StrictLowS verifies that sig is a canonical ASN.1 DER, low-S
// secp256r1 ECDSA signature by pub over SHA-256(payload).
func VerifyP256StrictLowS(pub *ecdsa.PublicKey, payload, sig []byte) error {
	return verifyP256StrictLowS(pub, payload, sig)
}

// VerifyEd25519Strict verifies an RFC 8032 Ed25519 signature over payload,
// additionally rejecting non-canonical R encodings and small-order keys.
func VerifyEd25519Strict(pub ed25519.PublicKey, payload, sig []byte) error {
	return verifyCanonicalPayload(pub, payload, sig)
}

// ParseSigningPublicKey parses a canonical "ed25519" (32B) or "secp256r1"
// (33B SEC1 compressed) signing public key.
func ParseSigningPublicKey(alg string, raw []byte) (crypto.PublicKey, error) {
	return parseSigningPublicKey(alg, raw)
}

// PolicyConfigDigest computes the deterministic SHA-256 digest of a rendered
// PolicyConfigGetResponse's datalog_rules and optional gateway_policy.
func PolicyConfigDigest(rules []string, gw *GatewayPolicy) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	h := sha256.New()
	_, _ = h.Write([]byte(policyRulesDigestDomainTag))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(rules)))
	_, _ = h.Write(lenBuf[:])
	for _, r := range rules {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(r)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(r))
	}
	if gw != nil {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(gw)
		if err != nil {
			return zero, fmt.Errorf("marshal gateway_policy for digest: %w", err)
		}
		_, _ = h.Write([]byte{0x01})
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(raw)
	} else {
		_, _ = h.Write([]byte{0x00})
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

// PolicyConfigGetResponsePayload returns the domain-separated deterministic
// bytes signed by PolicyConfigGetResponse.signature (field 5). Only signature
// (field 5) and post-sign transparency_receipt (field 6) are cleared.
func PolicyConfigGetResponsePayload(resp *PolicyConfigGetResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("policy response is nil")
	}
	clone := proto.Clone(resp).(*PolicyConfigGetResponse)
	clone.Signature = nil
	clone.TransparencyReceipt = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(policyResponseDomainTag)+len(raw))
	out = append(out, policyResponseDomainTag...)
	out = append(out, raw...)
	return out, nil
}

// SignPolicyResponse stamps PolicyEpoch, PolicyDigest, SigningKeyId (0 or
// Tier-0), SignTime, and Signature onto resp atomically.
func SignPolicyResponse(resp *PolicyConfigGetResponse, policyEpoch uint64, signingKeyID uint32, signer crypto.Signer, now time.Time) error {
	if resp == nil {
		return errors.New("policy response is nil")
	}
	if policyEpoch == 0 {
		return errors.New("policy_epoch must be >= 1")
	}
	if signingKeyID != 0 && !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("policy response signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", signingKeyID)
	}
	digest, err := PolicyConfigDigest(resp.GetDatalogRules(), resp.GetGatewayPolicy())
	if err != nil {
		return err
	}
	candidate := proto.Clone(resp).(*PolicyConfigGetResponse)
	candidate.PolicyEpoch = policyEpoch
	candidate.PolicyDigest = digest[:]
	candidate.SigningKeyId = signingKeyID
	candidate.SignTime = timestamppb.New(now)
	payload, err := PolicyConfigGetResponsePayload(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	resp.PolicyEpoch = candidate.PolicyEpoch
	resp.PolicyDigest = candidate.PolicyDigest
	resp.SigningKeyId = signingKeyID
	resp.SignTime = candidate.SignTime
	resp.Signature = sig
	return nil
}

// VerifyPolicyResponse verifies freshness, cryptographic signature (Tier-0 or
// legacy), and PolicyDigest consistency on a PolicyConfigGetResponse.
func VerifyPolicyResponse(resp *PolicyConfigGetResponse, trustedLegacy []ed25519.PublicKey, trustedTier0 map[uint32]crypto.PublicKey, now time.Time) error {
	if resp == nil {
		return errors.New("policy response is nil")
	}
	if resp.GetPolicyEpoch() == 0 {
		return errors.New("policy response policy_epoch must be >= 1")
	}
	if err := checkResponseFreshness(resp.GetSignTime(), now, "policy response"); err != nil {
		return err
	}
	payload, err := PolicyConfigGetResponsePayload(resp)
	if err != nil {
		return err
	}
	if kid := resp.GetSigningKeyId(); kid != 0 {
		if !IsTier0RootKeyID(kid) {
			return fmt.Errorf("policy response signing_key_id 0x%08x is not a valid Tier-0 root key ID", kid)
		}
		pub, ok := trustedTier0[kid]
		if !ok {
			return fmt.Errorf("policy response signing_key_id 0x%08x is not trusted", kid)
		}
		if err := verifyCanonicalPayload(pub, payload, resp.GetSignature()); err != nil {
			return fmt.Errorf("policy response signature invalid: %w", err)
		}
	} else {
		if len(trustedTier0) > 0 {
			return errors.New("policy response signing_key_id == 0 rejected when Tier-0 root keys are trusted")
		}
		if len(trustedLegacy) == 0 {
			return errors.New("no trusted control plane key to verify /policies against")
		}
		verified := false
		for _, pub := range trustedLegacy {
			if verifyCanonicalPayload(pub, payload, resp.GetSignature()) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return errors.New("policy response is not signed by any trusted control plane key")
		}
	}
	wantDigest, err := PolicyConfigDigest(resp.GetDatalogRules(), resp.GetGatewayPolicy())
	if err != nil {
		return err
	}
	if !bytes.Equal(resp.GetPolicyDigest(), wantDigest[:]) {
		return errors.New("policy response policy_digest does not match datalog_rules and gateway_policy")
	}
	return nil
}

func verifyP256StrictLowS(pub *ecdsa.PublicKey, payload, sig []byte) error {
	if pub == nil || pub.Curve != elliptic.P256() {
		return errors.New("ecdsa verifying key must be P-256")
	}
	if _, err := safeECDSAPublicKeyBytes(pub); err != nil {
		return fmt.Errorf("invalid P-256 verifying key: %w", err)
	}
	return VerifyECDSAStrictLowS(pub, payload, sig)
}

func validateConcreteEd25519PrivateKey(k ed25519.PrivateKey) error {
	if len(k) != ed25519.PrivateKeySize {
		return fmt.Errorf("ed25519 private key must be %d bytes (got %d)", ed25519.PrivateKeySize, len(k))
	}
	derived := ed25519.NewKeyFromSeed(k[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(k[ed25519.SeedSize:], derived[ed25519.SeedSize:]) != 1 {
		return errors.New("ed25519 private key seed and public half do not match")
	}
	return validateEd25519PublicKey(derived[ed25519.SeedSize:])
}

func signCanonicalPayload(signer crypto.Signer, payload []byte) ([]byte, error) {
	if isNilInterfaceOrValue(signer) {
		return nil, errors.New("signing key is nil")
	}
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		if err := validateConcreteEd25519PrivateKey(k); err != nil {
			return nil, err
		}
	case *ed25519.PrivateKey:
		if err := validateConcreteEd25519PrivateKey(*k); err != nil {
			return nil, err
		}
		signer = *k
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("ecdsa signing key must be a valid P-256 private key")
		}
		if _, err := safeECDSAPrivateKeyBytes(k); err != nil {
			return nil, fmt.Errorf("invalid P-256 private key: %w", err)
		}
		if _, err := k.ECDH(); err != nil {
			return nil, fmt.Errorf("invalid P-256 private key: %w", err)
		}
	}

	pub := signer.Public()
	var (
		rawSig []byte
		err    error
	)
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return nil, fmt.Errorf("invalid ed25519 signing key: %w", err)
		}
		rawSig, err = signer.Sign(rand.Reader, slices.Clone(payload), crypto.Hash(0))
	case *ed25519.PublicKey:
		if k == nil {
			return nil, errors.New("ed25519 public key pointer is nil")
		}
		if err := validateEd25519PublicKey(*k); err != nil {
			return nil, fmt.Errorf("invalid ed25519 signing key: %w", err)
		}
		pub = *k
		rawSig, err = signer.Sign(rand.Reader, slices.Clone(payload), crypto.Hash(0))
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return nil, errors.New("ecdsa signing key must be P-256")
		}
		if _, err := safeECDSAPublicKeyBytes(k); err != nil {
			return nil, fmt.Errorf("invalid P-256 signing key: %w", err)
		}
		if _, err := k.ECDH(); err != nil {
			return nil, fmt.Errorf("invalid P-256 signing key: %w", err)
		}
		digest := sha256.Sum256(payload)
		rawSig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err == nil {
			rawSig, err = normalizeP256LowS(rawSig)
		}
	default:
		return nil, fmt.Errorf("unsupported signing key public type %T", pub)
	}
	if err != nil {
		return nil, err
	}
	sig := slices.Clone(rawSig)
	if err := verifyCanonicalPayload(pub, payload, sig); err != nil {
		return nil, fmt.Errorf("signer produced invalid signature: %w", err)
	}
	return sig, nil
}

func verifyCanonicalPayload(pub crypto.PublicKey, payload, sig []byte) error {
	if len(sig) == 0 {
		return errors.New("signature is empty")
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return fmt.Errorf("invalid ed25519 public key: %w", err)
		}
		if len(sig) != ed25519.SignatureSize {
			return errors.New("invalid ed25519 signature length")
		}
		// Enforce strict RFC 8032 canonical encoding for R (rejects small-order and y >= p).
		if err := validateEd25519PublicKey(sig[:32]); err != nil {
			return fmt.Errorf("non-canonical ed25519 signature R: %w", err)
		}
		if !ed25519.Verify(k, payload, sig) {
			return errors.New("ed25519 signature verification failed")
		}
		return nil
	case *ed25519.PublicKey:
		if k == nil {
			return errors.New("ed25519 verifying key pointer is nil")
		}
		return verifyCanonicalPayload(*k, payload, sig)
	case *ecdsa.PublicKey:
		return verifyP256StrictLowS(k, payload, sig)
	default:
		return fmt.Errorf("unsupported verifying key type %T", pub)
	}
}

func parseSigningPublicKey(alg string, raw []byte) (crypto.PublicKey, error) {
	switch alg {
	case HWKeyAlgEd25519:
		if err := validateEd25519PublicKey(raw); err != nil {
			return nil, err
		}
		return ed25519.PublicKey(slices.Clone(raw)), nil
	case HWKeyAlgSecp256r1:
		return ECVRFParsePublicKey(raw)
	default:
		return nil, fmt.Errorf("unsupported signing key algorithm %q (want %q or %q)", alg, HWKeyAlgEd25519, HWKeyAlgSecp256r1)
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if pa, ok := a.(*ed25519.PublicKey); ok && pa != nil {
		a = *pa
	}
	if pb, ok := b.(*ed25519.PublicKey); ok && pb != nil {
		b = *pb
	}
	switch ka := a.(type) {
	case ed25519.PublicKey:
		kb, ok := b.(ed25519.PublicKey)
		return ok && ka.Equal(kb)
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		return ok && ka != nil && kb != nil && ka.Equal(kb)
	default:
		return false
	}
}

func checkResponseFreshness(ts *timestamppb.Timestamp, now time.Time, label string) error {
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return fmt.Errorf("%s carries missing or invalid sign_time", label)
	}
	issued := ts.AsTime()
	if now.Sub(issued) > KeysResponseFreshness || issued.Sub(now) > KeysResponseFreshness {
		return fmt.Errorf("%s sign_time %s is outside the freshness window", label, issued.UTC().Format(time.RFC3339))
	}
	return nil
}

func validateOptionalTimeWindow(notBefore, expire *timestamppb.Timestamp, requireExpire bool, label string) error {
	if notBefore != nil {
		if !notBefore.IsValid() || notBefore.AsTime().Unix() <= 0 {
			return fmt.Errorf("%s has invalid not_before_time", label)
		}
	}
	if expire != nil {
		if !expire.IsValid() || expire.AsTime().Unix() <= 0 {
			return fmt.Errorf("%s has invalid expire_time", label)
		}
	} else if requireExpire {
		return fmt.Errorf("%s missing expire_time", label)
	}
	if notBefore != nil && expire != nil && !notBefore.AsTime().Before(expire.AsTime()) {
		return fmt.Errorf("%s has inverted validity window (not_before_time >= expire_time)", label)
	}
	return nil
}

// KeysResponsePayload is the legacy payload each per-key signature in
// KeysResponse.signatures (field 3) covers: strictly {public_keys, sign_time}
// for backward compatibility with shipped Go/JS/Python clients. Callers
// consuming any v2 fields (fields 4..12) MUST verify via VerifyKeysResponseV2.
func KeysResponsePayload(resp *KeysResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("keys response is nil")
	}
	unsigned := &KeysResponse{PublicKeys: resp.PublicKeys, SignTime: resp.SignTime}
	return proto.MarshalOptions{Deterministic: true}.Marshal(unsigned)
}

// KeysResponsePayloadV2 returns the domain-separated deterministic payload
// covered by KeysResponse.threshold_signature (field 13): a full clone of resp
// with ONLY signatures (field 3), post-sign transparency_receipt (field 9),
// and threshold_signature (field 13) cleared.
func KeysResponsePayloadV2(resp *KeysResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("keys response is nil")
	}
	clone := proto.Clone(resp).(*KeysResponse)
	clone.Signatures = nil
	clone.TransparencyReceipt = nil
	clone.ThresholdSignature = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(keysResponseV2DomainTag)+len(raw))
	out = append(out, keysResponseV2DomainTag...)
	out = append(out, raw...)
	return out, nil
}

// IntermediateIssuerCertPayload returns the domain-separated deterministic
// payload signed by parent_root_key_id into cert.ParentSignature.
func IntermediateIssuerCertPayload(cert *IntermediateIssuerCert) ([]byte, error) {
	if cert == nil {
		return nil, errors.New("intermediate issuer cert is nil")
	}
	clone := proto.Clone(cert).(*IntermediateIssuerCert)
	clone.ParentSignature = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(intermediateCertDomainTag)+len(raw))
	out = append(out, intermediateCertDomainTag...)
	out = append(out, raw...)
	return out, nil
}

func validateIntermediateIssuerCertStructure(cert *IntermediateIssuerCert, label string) error {
	if cert == nil {
		return fmt.Errorf("%s is nil", label)
	}
	if _, err := DecodeRootKeyID(cert.GetKeyId()); err != nil || IsTier0RootKeyID(cert.GetKeyId()) {
		return fmt.Errorf("%s has invalid Tier-1 key_id 0x%08x", label, cert.GetKeyId())
	}
	if !IsTier0RootKeyID(cert.GetParentRootKeyId()) {
		return fmt.Errorf("%s has non-Tier-0 parent_root_key_id 0x%08x", label, cert.GetParentRootKeyId())
	}
	if _, err := parseSigningPublicKey(cert.GetAlgorithm(), cert.GetPublicKey()); err != nil {
		return fmt.Errorf("%s invalid public key: %w", label, err)
	}
	if err := validateOptionalTimeWindow(cert.GetNotBeforeTime(), cert.GetExpireTime(), true, label); err != nil {
		return err
	}
	scope := cert.GetScope()
	if scope == nil {
		return fmt.Errorf("%s missing scope constraints", label)
	}
	if err := ValidateHardwareTier(scope.GetMaxAssuredHwTier()); err != nil {
		return fmt.Errorf("%s invalid max_assured_hw_tier: %w", label, err)
	}
	if err := ValidateHardwareCapMask(scope.GetAllowedHwCapsMask()); err != nil {
		return fmt.Errorf("%s invalid allowed_hw_caps_mask: %w", label, err)
	}
	if ttl := scope.GetMaxTokenTtl(); ttl != nil {
		if !ttl.IsValid() || ttl.AsDuration() <= 0 {
			return fmt.Errorf("%s has invalid non-positive max_token_ttl", label)
		}
	}
	for _, r := range scope.GetAllowedRoles() {
		if err := ValidateRoleName(r); err != nil {
			return fmt.Errorf("%s allowed_roles: %w", label, err)
		}
	}
	for _, r := range scope.GetForbiddenRoles() {
		if err := ValidateRoleName(r); err != nil {
			return fmt.Errorf("%s forbidden_roles: %w", label, err)
		}
	}
	for _, p := range scope.GetAllowedLabelPatterns() {
		if err := ValidateLabelPattern(p); err != nil {
			return fmt.Errorf("%s allowed_label_patterns: %w", label, err)
		}
	}
	return nil
}

// SignIntermediateIssuerCert validates cert's structure and signs it with the
// Tier-0 parent root signer into cert.ParentSignature atomically.
func SignIntermediateIssuerCert(cert *IntermediateIssuerCert, parentRootKeyID uint32, parentSigner crypto.Signer) error {
	if cert == nil {
		return errors.New("intermediate issuer cert is nil")
	}
	if !IsTier0RootKeyID(parentRootKeyID) {
		return fmt.Errorf("parent_root_key_id 0x%08x must be a valid Tier-0 root key ID", parentRootKeyID)
	}
	candidate := proto.Clone(cert).(*IntermediateIssuerCert)
	candidate.ParentRootKeyId = parentRootKeyID
	if err := validateIntermediateIssuerCertStructure(candidate, "intermediate cert"); err != nil {
		return err
	}
	payload, err := IntermediateIssuerCertPayload(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(parentSigner, payload)
	if err != nil {
		return err
	}
	cert.ParentRootKeyId = parentRootKeyID
	cert.ParentSignature = sig
	return nil
}

// VerifyIntermediateIssuerCert verifies cert's Tier-0 parent signature,
// validity window at now, and scope structure.
func VerifyIntermediateIssuerCert(cert *IntermediateIssuerCert, trustedTier0 map[uint32]crypto.PublicKey, now time.Time) error {
	return VerifyIntermediateIssuerCertWithOptions(cert, trustedTier0, now, false)
}

// VerifyIntermediateIssuerCertWithOptions is VerifyIntermediateIssuerCert that
// optionally skips expire_time enforcement (strictly for control-plane refresh
// of an expired Tier-1 token whose cert was valid when issued and is not revoked).
// Parent signature, structure, and not_before are always enforced.
func VerifyIntermediateIssuerCertWithOptions(cert *IntermediateIssuerCert, trustedTier0 map[uint32]crypto.PublicKey, now time.Time, allowExpired bool) error {
	if err := validateIntermediateIssuerCertStructure(cert, "intermediate cert"); err != nil {
		return err
	}
	pub, ok := trustedTier0[cert.GetParentRootKeyId()]
	if !ok {
		return fmt.Errorf("intermediate cert parent_root_key_id 0x%08x is not trusted", cert.GetParentRootKeyId())
	}
	payload, err := IntermediateIssuerCertPayload(cert)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(pub, payload, cert.GetParentSignature()); err != nil {
		return fmt.Errorf("intermediate cert parent_signature invalid: %w", err)
	}
	if nb := cert.GetNotBeforeTime(); nb != nil && now.Before(nb.AsTime()) {
		return fmt.Errorf("intermediate cert 0x%08x is not yet valid", cert.GetKeyId())
	}
	if !allowExpired {
		if exp := cert.GetExpireTime(); exp != nil && !now.Before(exp.AsTime()) {
			return fmt.Errorf("intermediate cert 0x%08x has expired", cert.GetKeyId())
		}
	}
	return nil
}

// SignKeysResponse sets SignTime and one signature per key pair, so a
// receiver that trusts any key still valid on the control plane can verify
// the legacy PublicKeys set. Private keys must be in the same order as
// resp.PublicKeys. Callers dual-signing with SignKeysResponseV2 MUST pass the
// exact same now timestamp (or use SignKeysResponseBoth).
func SignKeysResponse(resp *KeysResponse, privateKeys []ed25519.PrivateKey, now time.Time) error {
	if resp == nil {
		return errors.New("keys response is nil")
	}
	if len(privateKeys) != len(resp.PublicKeys) {
		return fmt.Errorf("keys response has %d public keys but %d signing keys", len(resp.PublicKeys), len(privateKeys))
	}
	for i, kb := range resp.PublicKeys {
		if err := validateEd25519PublicKey(kb); err != nil {
			return fmt.Errorf("keys response public_keys[%d]: %w", i, err)
		}
		if err := validateConcreteEd25519PrivateKey(privateKeys[i]); err != nil {
			return fmt.Errorf("keys response signing key[%d]: %w", i, err)
		}
	}
	candidate := &KeysResponse{PublicKeys: resp.PublicKeys, SignTime: timestamppb.New(now)}
	payload, err := KeysResponsePayload(candidate)
	if err != nil {
		return err
	}
	sigs := make([][]byte, len(privateKeys))
	for i, priv := range privateKeys {
		sigs[i] = ed25519.Sign(priv, payload)
	}
	resp.SignTime = candidate.SignTime
	resp.Signatures = sigs
	return nil
}

// SignKeysResponseBoth atomically signs both the legacy field-3 per-key
// signatures and the v2 field-13 Tier-0 threshold signature using a single
// shared timestamp. On error, resp is left unchanged.
func SignKeysResponseBoth(resp *KeysResponse, legacyPrivateKeys []ed25519.PrivateKey, tier0KeyID uint32, tier0Signer crypto.Signer, now time.Time) error {
	if resp == nil {
		return errors.New("keys response is nil")
	}
	candidate := proto.Clone(resp).(*KeysResponse)
	if err := SignKeysResponse(candidate, legacyPrivateKeys, now); err != nil {
		return err
	}
	if err := SignKeysResponseV2(candidate, tier0KeyID, tier0Signer, now); err != nil {
		return err
	}
	resp.SignTime = candidate.SignTime
	resp.Signatures = candidate.Signatures
	resp.ThresholdSigningKeyId = candidate.ThresholdSigningKeyId
	resp.ThresholdSignature = candidate.ThresholdSignature
	return nil
}

// VerifyKeysResponse returns the legacy PublicKeys set if it is fresh, every
// listed key is a canonical RFC 8032 Ed25519 key, and at least one listed key
// is already trusted and its signature verifies.
//
// SECURITY: Legacy field-3 signatures cover ONLY PublicKeys and SignTime.
// Consumers of v2 fields MUST call VerifyKeysResponseV2.
func VerifyKeysResponse(resp *KeysResponse, trusted []ed25519.PublicKey, now time.Time) ([]ed25519.PublicKey, error) {
	if resp == nil {
		return nil, errors.New("keys response is nil")
	}
	if len(trusted) == 0 {
		return nil, errors.New("no trusted control plane key to verify /keys against")
	}
	if len(resp.Signatures) != len(resp.PublicKeys) {
		return nil, fmt.Errorf("keys response carries %d signatures for %d keys", len(resp.Signatures), len(resp.PublicKeys))
	}
	if err := checkResponseFreshness(resp.SignTime, now, "keys response"); err != nil {
		return nil, err
	}
	payload, err := KeysResponsePayload(resp)
	if err != nil {
		return nil, err
	}
	keys := make([]ed25519.PublicKey, 0, len(resp.PublicKeys))
	verified := false
	for i, kb := range resp.PublicKeys {
		if err := validateEd25519PublicKey(kb); err != nil {
			return nil, fmt.Errorf("keys response public_keys[%d]: %w", i, err)
		}
		pub := ed25519.PublicKey(slices.Clone(kb))
		keys = append(keys, pub)
		if verified {
			continue
		}
		for _, t := range trusted {
			if t.Equal(pub) && verifyCanonicalPayload(pub, payload, resp.Signatures[i]) == nil {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, errors.New("keys response is not signed by any trusted control plane key")
	}
	return keys, nil
}

func validateKeysResponseV2Entries(resp *KeysResponse, trustedTier0 map[uint32]crypto.PublicKey, verifyParentSigs bool, now time.Time) error {
	if resp.GetQuorumEpoch() > maxRootKeyEpoch {
		return fmt.Errorf("quorum_epoch %d exceeds 16-bit root key epoch limit %d", resp.GetQuorumEpoch(), maxRootKeyEpoch)
	}
	if da := resp.GetDomainAttestation(); da != nil && da.GetQuorumEpoch() != resp.GetQuorumEpoch() {
		return fmt.Errorf("domain_attestation.quorum_epoch (%d) does not match quorum_epoch (%d)", da.GetQuorumEpoch(), resp.GetQuorumEpoch())
	}
	for i, kb := range resp.GetPublicKeys() {
		if err := validateEd25519PublicKey(kb); err != nil {
			return fmt.Errorf("public_keys[%d]: %w", i, err)
		}
	}
	if len(resp.GetRootKeys()) == 0 {
		return errors.New("keys response v2 must list at least one Tier-0 root key")
	}

	rootKeysByID := make(map[uint32]crypto.PublicKey, len(resp.GetRootKeys()))
	for i, rk := range resp.GetRootKeys() {
		if rk == nil {
			return fmt.Errorf("root_keys[%d] is nil", i)
		}
		if !IsTier0RootKeyID(rk.GetRootKeyId()) {
			return fmt.Errorf("root_keys[%d] has non-Tier-0 root_key_id 0x%08x", i, rk.GetRootKeyId())
		}
		if _, dup := rootKeysByID[rk.GetRootKeyId()]; dup {
			return fmt.Errorf("root_keys contains duplicate root_key_id 0x%08x", rk.GetRootKeyId())
		}
		pub, err := parseSigningPublicKey(rk.GetAlgorithm(), rk.GetPublicKey())
		if err != nil {
			return fmt.Errorf("root_keys[%d] invalid key: %w", i, err)
		}
		if err := validateOptionalTimeWindow(rk.GetNotBeforeTime(), rk.GetExpireTime(), false, fmt.Sprintf("root_keys[%d]", i)); err != nil {
			return err
		}
		rootKeysByID[rk.GetRootKeyId()] = pub
	}

	// Ensure consistency between every already-trusted Tier-0 key and any
	// RootKeyEntry listing the same root_key_id.
	if trustedTier0 != nil {
		for id, listedPub := range rootKeysByID {
			if trustedPub, ok := trustedTier0[id]; ok && !publicKeysEqual(listedPub, trustedPub) {
				return fmt.Errorf("root_keys entry for trusted key 0x%08x does not match trusted key", id)
			}
		}
	}

	// Combined parent key lookup for intermediate cert parent_signature verification.
	parentKeys := make(map[uint32]crypto.PublicKey, len(trustedTier0)+len(rootKeysByID))
	for id, k := range rootKeysByID {
		parentKeys[id] = k
	}
	for id, k := range trustedTier0 {
		parentKeys[id] = k
	}

	seenIntermediates := make(map[uint32]bool, len(resp.GetIntermediateCerts()))
	for i, cert := range resp.GetIntermediateCerts() {
		label := fmt.Sprintf("intermediate_certs[%d]", i)
		if err := validateIntermediateIssuerCertStructure(cert, label); err != nil {
			return err
		}
		if len(cert.GetParentSignature()) == 0 {
			return fmt.Errorf("%s missing parent_signature", label)
		}
		if seenIntermediates[cert.GetKeyId()] {
			return fmt.Errorf("intermediate_certs contains duplicate key_id 0x%08x", cert.GetKeyId())
		}
		seenIntermediates[cert.GetKeyId()] = true
		if verifyParentSigs {
			if err := VerifyIntermediateIssuerCert(cert, parentKeys, now); err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
		}
	}

	seenRevoked := make(map[uint32]bool, len(resp.GetRevokedIntermediateKeyIds()))
	for i, id := range resp.GetRevokedIntermediateKeyIds() {
		if _, err := DecodeRootKeyID(id); err != nil || IsTier0RootKeyID(id) {
			return fmt.Errorf("revoked_intermediate_key_ids[%d] has invalid Tier-1 key_id 0x%08x", i, id)
		}
		if seenRevoked[id] {
			return fmt.Errorf("revoked_intermediate_key_ids contains duplicate key_id 0x%08x", id)
		}
		seenRevoked[id] = true
	}

	seenTP := make(map[string]bool, len(resp.GetTrustedThirdPartyKeys()))
	for i, tk := range resp.GetTrustedThirdPartyKeys() {
		label := fmt.Sprintf("trusted_third_party_keys[%d]", i)
		if tk == nil {
			return fmt.Errorf("%s is nil", label)
		}
		kid := tk.GetKeyId()
		if kid == "" || strings.TrimSpace(kid) != kid {
			return fmt.Errorf("%s has empty or padded key_id %q", label, kid)
		}
		if seenTP[kid] {
			return fmt.Errorf("trusted_third_party_keys contains duplicate key_id %q", kid)
		}
		seenTP[kid] = true
		if !validThirdPartyPurposes[tk.GetPurpose()] {
			return fmt.Errorf("%s has unsupported purpose %q", label, tk.GetPurpose())
		}
		if _, err := parseSigningPublicKey(tk.GetAlgorithm(), tk.GetPublicKey()); err != nil {
			return fmt.Errorf("%s invalid key: %w", label, err)
		}
		if err := ValidateHardwareTier(tk.GetApproverHwTier()); err != nil {
			return fmt.Errorf("%s invalid approver_hw_tier: %w", label, err)
		}
		if err := validateOptionalTimeWindow(tk.GetNotBeforeTime(), tk.GetExpireTime(), false, label); err != nil {
			return err
		}
	}
	return nil
}

// SignKeysResponseV2 validates v2 entries, stamps SignTime and
// ThresholdSigningKeyId (Tier-0 only), and signs KeysResponsePayloadV2 into
// resp.ThresholdSignature atomically (resp is left unchanged on error).
func SignKeysResponseV2(resp *KeysResponse, signingKeyID uint32, signer crypto.Signer, now time.Time) error {
	if resp == nil {
		return errors.New("keys response is nil")
	}
	if !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("keys response v2 must be signed by a Tier-0 root key ID (got 0x%08x)", signingKeyID)
	}
	candidate := proto.Clone(resp).(*KeysResponse)
	candidate.SignTime = timestamppb.New(now)
	candidate.ThresholdSigningKeyId = signingKeyID
	if err := validateKeysResponseV2Entries(candidate, nil, false, now); err != nil {
		return err
	}
	payload, err := KeysResponsePayloadV2(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	resp.SignTime = candidate.SignTime
	resp.ThresholdSigningKeyId = signingKeyID
	resp.ThresholdSignature = sig
	return nil
}

// VerifyKeysResponseV2 verifies freshness, Tier-0 key ownership, the full
// KeysResponsePayloadV2 signature (fields 1..12 excluding legacy signatures,
// post-sign transparency_receipt, and threshold_signature), and full structural
// + parent-signature integrity of all listed root, intermediate, and third-party keys.
func VerifyKeysResponseV2(resp *KeysResponse, trustedTier0 map[uint32]crypto.PublicKey, now time.Time) error {
	if resp == nil {
		return errors.New("keys response is nil")
	}
	if len(trustedTier0) == 0 {
		return errors.New("no trusted Tier-0 keys to verify /keys v2 against")
	}
	if !IsTier0RootKeyID(resp.GetThresholdSigningKeyId()) {
		return fmt.Errorf("keys response v2 signing key 0x%08x is not a valid Tier-0 root key ID", resp.GetThresholdSigningKeyId())
	}
	if err := checkResponseFreshness(resp.GetSignTime(), now, "keys response v2"); err != nil {
		return err
	}
	pub, ok := trustedTier0[resp.GetThresholdSigningKeyId()]
	if !ok {
		return fmt.Errorf("keys response v2 signing key 0x%08x is not trusted", resp.GetThresholdSigningKeyId())
	}
	payload, err := KeysResponsePayloadV2(resp)
	if err != nil {
		return err
	}
	if err := verifyCanonicalPayload(pub, payload, resp.GetThresholdSignature()); err != nil {
		return fmt.Errorf("keys response v2 signature invalid: %w", err)
	}
	return validateKeysResponseV2Entries(resp, trustedTier0, true, now)
}

func validateCanonicalStringList(items []string, checkSorted bool, field string) error {
	seen := make(map[string]bool, len(items))
	for i, s := range items {
		if s == "" || strings.TrimSpace(s) != s {
			return fmt.Errorf("%s[%d] is empty or has surrounding whitespace", field, i)
		}
		if seen[s] {
			return fmt.Errorf("%s contains duplicate entry %q", field, s)
		}
		seen[s] = true
		if checkSorted && i > 0 && items[i-1] > s {
			return fmt.Errorf("%s is not in canonical sorted order", field)
		}
	}
	return nil
}

func validateCanonicalDigestList(items [][]byte, checkSorted bool, field string) error {
	seen := make(map[[sha256.Size]byte]bool, len(items))
	for i, h := range items {
		if len(h) != sha256.Size {
			return fmt.Errorf("%s[%d] must be 32 bytes (got %d)", field, i, len(h))
		}
		var key [sha256.Size]byte
		copy(key[:], h)
		if seen[key] {
			return fmt.Errorf("%s contains duplicate digest", field)
		}
		seen[key] = true
		if checkSorted && i > 0 && bytes.Compare(items[i-1], h) > 0 {
			return fmt.Errorf("%s is not in canonical sorted order", field)
		}
	}
	return nil
}

func validateRevocationsEntries(resp *RevocationsResponse, checkSorted bool) error {
	if resp.GetQuorumEpoch() > maxRootKeyEpoch {
		return fmt.Errorf("quorum_epoch %d exceeds 16-bit root key epoch limit %d", resp.GetQuorumEpoch(), maxRootKeyEpoch)
	}
	if h := resp.GetRevocationHeadHash(); len(h) != 0 && len(h) != sha256.Size {
		return fmt.Errorf("revocation_head_hash must be 32 bytes when set (got %d)", len(h))
	}
	if err := validateCanonicalStringList(resp.GetRevocationIds(), checkSorted, "revocation_ids"); err != nil {
		return err
	}
	if err := validateCanonicalStringList(resp.GetBannedPeerIds(), checkSorted, "banned_peer_ids"); err != nil {
		return err
	}
	if err := validateCanonicalDigestList(resp.GetRevokedHwKeyHashes(), checkSorted, "revoked_hw_key_hashes"); err != nil {
		return err
	}
	if err := validateCanonicalDigestList(resp.GetRevokedSubjectDigests(), checkSorted, "revoked_subject_digests"); err != nil {
		return err
	}
	seenIDs := make(map[uint32]bool, len(resp.GetRevokedIntermediateKeyIds()))
	for i, id := range resp.GetRevokedIntermediateKeyIds() {
		if _, err := DecodeRootKeyID(id); err != nil || IsTier0RootKeyID(id) {
			return fmt.Errorf("revoked_intermediate_key_ids[%d] has invalid Tier-1 key_id 0x%08x", i, id)
		}
		if seenIDs[id] {
			return fmt.Errorf("revoked_intermediate_key_ids contains duplicate key_id 0x%08x", id)
		}
		seenIDs[id] = true
		if checkSorted && i > 0 && resp.GetRevokedIntermediateKeyIds()[i-1] > id {
			return errors.New("revoked_intermediate_key_ids is not in canonical sorted order")
		}
	}
	seenPeers := make(map[string]bool, len(resp.GetDowngradedPeerTiers()))
	for i, d := range resp.GetDowngradedPeerTiers() {
		if d == nil {
			return fmt.Errorf("downgraded_peer_tiers[%d] is nil", i)
		}
		pid := d.GetPeerId()
		if pid == "" || strings.TrimSpace(pid) != pid {
			return fmt.Errorf("downgraded_peer_tiers[%d] has empty or padded peer_id %q", i, pid)
		}
		if seenPeers[pid] {
			return fmt.Errorf("downgraded_peer_tiers contains duplicate peer_id %q", pid)
		}
		seenPeers[pid] = true
		if d.GetDowngradedHwTier() == HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			return fmt.Errorf("downgraded_peer_tiers[%d] for %q must not be HARDWARE_TIER_UNSPECIFIED", i, pid)
		}
		if err := ValidateHardwareTier(d.GetDowngradedHwTier()); err != nil {
			return fmt.Errorf("downgraded_peer_tiers[%d] for %q: %w", i, pid, err)
		}
		if checkSorted && i > 0 && resp.GetDowngradedPeerTiers()[i-1].GetPeerId() > pid {
			return errors.New("downgraded_peer_tiers is not in canonical sorted order")
		}
	}
	return nil
}

// RevocationsResponsePayload returns the domain-separated deterministic bytes
// covered by RevocationsResponse.signature (field 11).
func RevocationsResponsePayload(resp *RevocationsResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("revocations response is nil")
	}
	clone := proto.Clone(resp).(*RevocationsResponse)
	clone.Signature = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(revocationsResponseDomainTag)+len(raw))
	out = append(out, revocationsResponseDomainTag...)
	out = append(out, raw...)
	return out, nil
}

// SignRevocationsResponse validates and canonically sorts a cloned copy of
// resp (never mutating the caller's slice backing arrays in place), stamps
// SignTime and SigningKeyId, signs RevocationsResponsePayload, and commits the
// canonical sorted fields and signature onto resp only after signing succeeds.
func SignRevocationsResponse(resp *RevocationsResponse, signingKeyID uint32, signer crypto.Signer, now time.Time) error {
	if resp == nil {
		return errors.New("revocations response is nil")
	}
	if signingKeyID != 0 && !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("revocations response signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", signingKeyID)
	}
	candidate := proto.Clone(resp).(*RevocationsResponse)
	if err := validateRevocationsEntries(candidate, false); err != nil {
		return err
	}
	slices.Sort(candidate.RevocationIds)
	slices.Sort(candidate.BannedPeerIds)
	slices.SortFunc(candidate.RevokedHwKeyHashes, bytes.Compare)
	slices.SortFunc(candidate.RevokedSubjectDigests, bytes.Compare)
	slices.Sort(candidate.RevokedIntermediateKeyIds)
	slices.SortFunc(candidate.DowngradedPeerTiers, func(a, b *PeerTierDowngrade) int {
		return strings.Compare(a.GetPeerId(), b.GetPeerId())
	})
	candidate.SignTime = timestamppb.New(now)
	candidate.SigningKeyId = signingKeyID

	payload, err := RevocationsResponsePayload(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	resp.RevocationIds = candidate.RevocationIds
	resp.BannedPeerIds = candidate.BannedPeerIds
	resp.RevokedHwKeyHashes = candidate.RevokedHwKeyHashes
	resp.RevokedSubjectDigests = candidate.RevokedSubjectDigests
	resp.RevokedIntermediateKeyIds = candidate.RevokedIntermediateKeyIds
	resp.DowngradedPeerTiers = candidate.DowngradedPeerTiers
	resp.SignTime = candidate.SignTime
	resp.SigningKeyId = signingKeyID
	resp.Signature = sig
	return nil
}

// VerifyRevocationsResponse verifies freshness, cryptographic signature
// (BEFORE allocating per-entry validation maps), and canonical structural
// validity on a RevocationsResponse.
func VerifyRevocationsResponse(resp *RevocationsResponse, trustedLegacy []ed25519.PublicKey, trustedTier0 map[uint32]crypto.PublicKey, now time.Time) error {
	if resp == nil {
		return errors.New("revocations response is nil")
	}
	if err := checkResponseFreshness(resp.GetSignTime(), now, "revocations response"); err != nil {
		return err
	}
	payload, err := RevocationsResponsePayload(resp)
	if err != nil {
		return err
	}
	if kid := resp.GetSigningKeyId(); kid != 0 {
		if !IsTier0RootKeyID(kid) {
			return fmt.Errorf("revocations response signing_key_id 0x%08x is not a valid Tier-0 root key ID", kid)
		}
		pub, ok := trustedTier0[kid]
		if !ok {
			return fmt.Errorf("revocations response signing_key_id 0x%08x is not trusted", kid)
		}
		if err := verifyCanonicalPayload(pub, payload, resp.GetSignature()); err != nil {
			return fmt.Errorf("revocations response signature invalid: %w", err)
		}
	} else {
		if len(trustedTier0) > 0 {
			return errors.New("revocations response signing_key_id == 0 rejected when Tier-0 root keys are trusted")
		}
		if len(trustedLegacy) == 0 {
			return errors.New("no trusted control plane key to verify /revocations against")
		}
		verified := false
		for _, pub := range trustedLegacy {
			if verifyCanonicalPayload(pub, payload, resp.GetSignature()) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return errors.New("revocations response is not signed by any trusted control plane key")
		}
	}
	return validateRevocationsEntries(resp, true)
}

// SubjectRevocationDigest computes the canonical 32-byte revocation key
// SHA-256(issuer || 0x00 || subject) used for targeted SUBJECT_REVOKED events
// and RevocationsResponse.revoked_subject_digests. Neither issuer nor subject
// may be empty or contain NUL bytes.
func SubjectRevocationDigest(issuer, subject string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if issuer == "" || subject == "" {
		return zero, errors.New("subject revocation digest requires non-empty issuer and subject")
	}
	if strings.ContainsRune(issuer, 0) || strings.ContainsRune(subject, 0) {
		return zero, errors.New("subject revocation issuer and subject must not contain NUL bytes")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(issuer))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write([]byte(subject))
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

// IsPriorityRevocationEvent reports whether t is a security-critical
// revocation, quarantine, or hardware-tier downgrade event that must bypass
// general peer rate limiters once its control-plane signature is verified.
func IsPriorityRevocationEvent(t MeshEvent_Type) bool {
	switch t {
	case MeshEvent_BANNED,
		MeshEvent_INTERMEDIATE_REVOKED,
		MeshEvent_QUARANTINE_COMMIT,
		MeshEvent_HW_KEY_REVOKED,
		MeshEvent_HW_TIER_DOWNGRADED,
		MeshEvent_SUBJECT_REVOKED,
		MeshEvent_BISCUIT_REVOKED:
		return true
	default:
		return false
	}
}

// MeshEventPayload returns the canonical bytes signed by MeshEvent.signature.
// Post-sign transparency_receipt (field 9) and signature (field 5) are cleared.
// Legacy events (signing_key_id == 0) serialize the raw deterministic protobuf
// for wire compatibility with existing publishers; Tier-0 events
// (signing_key_id != 0) prepend the domain tag "agentmesh:mesh-event:v2\x00".
func MeshEventPayload(event *MeshEvent) ([]byte, error) {
	if event == nil {
		return nil, errors.New("mesh event is nil")
	}
	clone := proto.Clone(event).(*MeshEvent)
	clone.Signature = nil
	clone.TransparencyReceipt = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, err
	}
	if event.GetSigningKeyId() == 0 {
		return raw, nil
	}
	out := make([]byte, 0, len(meshEventV2DomainTag)+len(raw))
	out = append(out, meshEventV2DomainTag...)
	out = append(out, raw...)
	return out, nil
}

// MeshEventHash computes the deterministic 32-byte chain hash of event used
// for MeshEvent.prev_event_hash and equivocation detection. It hashes the
// canonical unsigned payload so randomized P-256 / threshold signatures never
// break hash-chain determinism.
func MeshEventHash(event *MeshEvent) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	payload, err := MeshEventPayload(event)
	if err != nil {
		return zero, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(meshEventHashDomainTag))
	_, _ = h.Write(payload)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}

func validateMeshEventFields(event *MeshEvent) error {
	if event == nil {
		return errors.New("mesh event is nil")
	}
	if event.GetQuorumEpoch() > maxRootKeyEpoch {
		return fmt.Errorf("mesh event quorum_epoch %d exceeds 16-bit limit %d", event.GetQuorumEpoch(), maxRootKeyEpoch)
	}
	if prev := event.GetPrevEventHash(); len(prev) != 0 && len(prev) != sha256.Size {
		return fmt.Errorf("mesh event prev_event_hash must be 32 bytes when set (got %d)", len(prev))
	}
	if exp := event.GetRevocationExpireTime(); exp != nil {
		if !exp.IsValid() || exp.AsTime().Unix() <= 0 {
			return errors.New("mesh event carries invalid revocation_expire_time")
		}
	}
	switch event.GetType() {
	case MeshEvent_BANNED:
		pid := event.GetPeerId()
		if pid == "" || strings.TrimSpace(pid) != pid {
			return errors.New("BANNED event requires non-empty trimmed peer_id")
		}
	case MeshEvent_SUBJECT_REVOKED:
		if len(event.GetRevocationDigest()) != sha256.Size {
			return fmt.Errorf("SUBJECT_REVOKED event requires 32-byte revocation_digest (got %d)", len(event.GetRevocationDigest()))
		}
	case MeshEvent_BISCUIT_REVOKED:
		n := len(event.GetRevocationDigest())
		if n != sha256.Size && n != 64 {
			return fmt.Errorf("BISCUIT_REVOKED event requires 32- or 64-byte revocation_digest (got %d)", n)
		}
	case MeshEvent_HW_KEY_REVOKED:
		if len(event.GetRevokedHwKeyHash()) != sha256.Size {
			return fmt.Errorf("HW_KEY_REVOKED event requires 32-byte revoked_hw_key_hash (got %d)", len(event.GetRevokedHwKeyHash()))
		}
	case MeshEvent_HW_TIER_DOWNGRADED:
		pid := event.GetPeerId()
		if pid == "" || strings.TrimSpace(pid) != pid {
			return errors.New("HW_TIER_DOWNGRADED event requires non-empty trimmed peer_id")
		}
		if event.GetDowngradedHwTier() == HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			return errors.New("HW_TIER_DOWNGRADED event must not use HARDWARE_TIER_UNSPECIFIED")
		}
		if err := ValidateHardwareTier(event.GetDowngradedHwTier()); err != nil {
			return fmt.Errorf("HW_TIER_DOWNGRADED event invalid tier: %w", err)
		}
	case MeshEvent_INTERMEDIATE_REVOKED:
		kid := event.GetRevokedIntermediateKeyId()
		if _, err := DecodeRootKeyID(kid); err != nil || IsTier0RootKeyID(kid) {
			return fmt.Errorf("INTERMEDIATE_REVOKED event has invalid Tier-1 key_id 0x%08x", kid)
		}
	case MeshEvent_QUARANTINE_COMMIT:
		pid := event.GetPeerId()
		if pid != "" && strings.TrimSpace(pid) != pid {
			return errors.New("QUARANTINE_COMMIT event peer_id must be trimmed when set")
		}
		hw := event.GetRevokedHwKeyHash()
		if len(hw) != 0 && len(hw) != sha256.Size {
			return fmt.Errorf("QUARANTINE_COMMIT event revoked_hw_key_hash must be 32 bytes when set (got %d)", len(hw))
		}
		if pid == "" && len(hw) != sha256.Size {
			return errors.New("QUARANTINE_COMMIT event requires peer_id or 32-byte revoked_hw_key_hash")
		}
	case MeshEvent_KEY_ROTATION:
		if len(event.GetNewPublicKey()) > 0 {
			if err := validateEd25519PublicKey(event.GetNewPublicKey()); err != nil {
				return fmt.Errorf("KEY_ROTATION event invalid new_public_key: %w", err)
			}
		}
	case MeshEvent_POLICY_UPDATE, MeshEvent_EPOCH_CHECKPOINT:
		// No additional type-specific required fields.
	default:
		return fmt.Errorf("unsupported mesh event type %v", event.GetType())
	}
	return nil
}

// ErrUnknownMeshEventKey indicates a MeshEvent failed signature verification
// because its signing key is not in the receiver's current trusted set (for
// example during a control-plane key rotation or Tier-0 rollout).
var ErrUnknownMeshEventKey = errors.New("mesh event signing key is not trusted")

// SignMeshEvent validates event fields, stamps EventTime (if unset) and
// SigningKeyId, and signs MeshEventPayload atomically onto event.Signature.
func SignMeshEvent(event *MeshEvent, signingKeyID uint32, signer crypto.Signer, now time.Time) error {
	if event == nil {
		return errors.New("mesh event is nil")
	}
	if signer == nil {
		return errors.New("mesh event signer is nil")
	}
	if signingKeyID == 0 {
		if _, ok := signer.Public().(ed25519.PublicKey); !ok {
			return errors.New("legacy mesh event (signing_key_id == 0) requires an Ed25519 signer")
		}
	} else if !IsTier0RootKeyID(signingKeyID) {
		return fmt.Errorf("mesh event signing_key_id 0x%08x must be 0 or a valid Tier-0 root key ID", signingKeyID)
	}
	candidate := proto.Clone(event).(*MeshEvent)
	candidate.SigningKeyId = signingKeyID
	if candidate.EventTime == nil {
		candidate.EventTime = timestamppb.New(now)
	}
	if !candidate.EventTime.IsValid() || candidate.EventTime.AsTime().Unix() <= 0 {
		return errors.New("mesh event carries invalid event_time")
	}
	if err := validateMeshEventFields(candidate); err != nil {
		return err
	}
	payload, err := MeshEventPayload(candidate)
	if err != nil {
		return err
	}
	sig, err := signCanonicalPayload(signer, payload)
	if err != nil {
		return err
	}
	event.SigningKeyId = candidate.SigningKeyId
	event.EventTime = candidate.EventTime
	event.Signature = sig
	return nil
}

// VerifyMeshEvent verifies cryptographic signature FIRST (so forged stale
// events fail as signature errors, never ErrStaleMeshEvent), then validates
// event_time freshness against freshness (defaulting to KeysResponseFreshness),
// and finally validates payload field invariants.
func VerifyMeshEvent(event *MeshEvent, trustedLegacy []ed25519.PublicKey, trustedTier0 map[uint32]crypto.PublicKey, now time.Time, freshness time.Duration) error {
	if event == nil {
		return errors.New("mesh event is nil")
	}
	if freshness <= 0 {
		freshness = KeysResponseFreshness
	}
	payload, err := MeshEventPayload(event)
	if err != nil {
		return err
	}
	if kid := event.GetSigningKeyId(); kid != 0 {
		if !IsTier0RootKeyID(kid) {
			return fmt.Errorf("mesh event signing_key_id 0x%08x is not a valid Tier-0 root key ID", kid)
		}
		if len(event.GetSignature()) == 0 {
			return errors.New("mesh event signature is empty")
		}
		pub, ok := trustedTier0[kid]
		if !ok {
			return fmt.Errorf("%w: signing_key_id 0x%08x", ErrUnknownMeshEventKey, kid)
		}
		if err := verifyCanonicalPayload(pub, payload, event.GetSignature()); err != nil {
			return fmt.Errorf("mesh event signature invalid: %w", err)
		}
	} else {
		if len(trustedTier0) > 0 {
			return errors.New("mesh event signing_key_id == 0 rejected when Tier-0 root keys are trusted")
		}
		// Validate structural Ed25519 signature invariants BEFORE checking
		// trustedLegacy so empty, truncated, or non-canonical signatures never
		// masquerade as ErrUnknownMeshEventKey rotation grace.
		sig := event.GetSignature()
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("mesh event legacy signature must be %d bytes (got %d)", ed25519.SignatureSize, len(sig))
		}
		if err := validateEd25519PublicKey(sig[:32]); err != nil {
			return fmt.Errorf("mesh event legacy signature R is non-canonical: %w", err)
		}
		if len(trustedLegacy) == 0 {
			return fmt.Errorf("%w: no trusted control plane key to verify mesh event against", ErrUnknownMeshEventKey)
		}
		verified := false
		for _, pub := range trustedLegacy {
			if verifyCanonicalPayload(pub, payload, sig) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return fmt.Errorf("%w: mesh event is not signed by any trusted control plane key", ErrUnknownMeshEventKey)
		}
	}
	ts := event.GetEventTime()
	if ts == nil || !ts.IsValid() || ts.AsTime().Unix() <= 0 {
		return errors.New("mesh event missing or invalid event_time")
	}
	eventTime := ts.AsTime()
	if now.Sub(eventTime) > freshness || eventTime.Sub(now) > freshness {
		return fmt.Errorf("%w: %s", ErrStaleMeshEvent, eventTime.UTC().Format(time.RFC3339))
	}
	return validateMeshEventFields(event)
}
