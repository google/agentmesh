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
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// IngressDocumentSignatureDomain prefixes the serialized IngressDocumentBundle
	// bytes before Ed25519 signing with the owning peer's libp2p identity key.
	IngressDocumentSignatureDomain = "mesh:ingress-docs:"

	// WellKnownJWKSPath is the standard RFC 7517 JWKS document path served under
	// /ingress/<peer_id>/.well-known/jwks.json.
	WellKnownJWKSPath = ".well-known/jwks.json"

	// WellKnownHTTPSigDirPath is the HTTP Message Signatures Directory path
	// (Web Bot Auth) served under
	// /ingress/<peer_id>/.well-known/http-message-signatures-directory.
	WellKnownHTTPSigDirPath = ".well-known/http-message-signatures-directory"

	// MaxIngressDocumentsPerPeer caps how many read-only documents one peer
	// may publish in the mesh directory.
	MaxIngressDocumentsPerPeer = 8

	// MaxIngressDocumentBytes caps a single ingress document body (8 KiB).
	MaxIngressDocumentBytes = 8 * 1024

	// MaxIngressDocumentBundleBytes caps the serialized IngressDocumentBundle
	// payload carried in DirectoryProvide and PeerRecord (24 KiB).
	MaxIngressDocumentBundleBytes = 24 * 1024

	// MaxIngressDocumentPathLen caps the relative path length.
	MaxIngressDocumentPathLen = 128

	// MaxIngressDocumentHeaders caps extra response headers per document.
	MaxIngressDocumentHeaders = 8

	// MaxIngressDocumentHeaderValueLen caps each extra header value.
	MaxIngressDocumentHeaderValueLen = 2048

	// MaxIngressDocumentTTL bounds how long a signed document bundle may remain
	// valid without re-signing by the owning peer.
	MaxIngressDocumentTTL = 24 * time.Hour

	// MaxIngressDocumentClockSkew tolerates modest clock drift between nodes
	// and routers when checking sign_time.
	MaxIngressDocumentClockSkew = 5 * time.Minute

	// MaxIngressDocumentCacheMaxAgeSec caps the max-age directive a peer may
	// advertise in Cache-Control so revoked documents cannot be pinned in CDNs.
	MaxIngressDocumentCacheMaxAgeSec = 300
)

var (
	ingressDocPathSegmentPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	ingressDocJSONSubtypePattern = regexp.MustCompile(`^application/[a-z0-9][a-z0-9._-]{0,63}\+json$`)
	ingressDocAuthorityPattern   = regexp.MustCompile(`^[a-zA-Z0-9._:\[\]-]{1,255}$`)

	allowedIngressDocHeaders = map[string]bool{
		"signature":       true,
		"signature-input": true,
		"content-digest":  true,
		"repr-digest":     true,
		"cache-control":   true,
	}
)

// ValidateIngressDocumentPath checks a relative ingress document path. Paths
// must be clean, non-empty, free of dot segments, and must not collide with
// service-type ingress prefixes (a2a, mcp, inference, egress).
func ValidateIngressDocumentPath(p string) error {
	if p == "" || len(p) > MaxIngressDocumentPathLen {
		return fmt.Errorf("ingress document path %q must be 1..%d chars", p, MaxIngressDocumentPathLen)
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, `\`) {
		return fmt.Errorf("ingress document path %q must be a clean relative path without leading/trailing/empty slashes", p)
	}
	segments := strings.Split(p, "/")
	if len(segments) > 6 {
		return fmt.Errorf("ingress document path %q has too many segments (max 6)", p)
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("ingress document path %q contains invalid segment %q", p, seg)
		}
		if !ingressDocPathSegmentPattern.MatchString(seg) {
			return fmt.Errorf("ingress document path %q contains invalid characters in segment %q", p, seg)
		}
	}
	if svcType, err := ParseServiceType(strings.ToLower(segments[0])); err == nil && svcType != ServiceType_SERVICE_TYPE_UNSPECIFIED {
		return fmt.Errorf("ingress document path %q must not start with reserved service type %q", p, segments[0])
	}
	if strings.EqualFold(segments[0], "healthz") {
		return fmt.Errorf("ingress document path %q must not start with reserved segment %q", p, segments[0])
	}
	return nil
}

// ValidateIngressDocumentContentType enforces a strict non-executable media
// type allowlist (application/json, application/*+json, text/plain) to prevent
// XSS or active content hosting on the router's origin.
func ValidateIngressDocumentContentType(ct string) error {
	if ct == "" {
		return errors.New("ingress document content_type is required")
	}
	if ct != strings.TrimSpace(ct) || strings.ContainsAny(ct, ";\r\n\t\x00 ") {
		return fmt.Errorf("ingress document content_type %q must be a bare trimmed media type without parameters", ct)
	}
	norm := strings.ToLower(ct)
	if norm == "application/json" || norm == "text/plain" {
		return nil
	}
	if ingressDocJSONSubtypePattern.MatchString(norm) {
		return nil
	}
	return fmt.Errorf("ingress document content_type %q is not in the non-executable allowlist (application/json, application/*+json, text/plain)", ct)
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateIngressDocCacheControl(v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return errors.New("cache-control value is empty")
	}
	for _, part := range strings.Split(trimmed, ",") {
		d := strings.ToLower(strings.TrimSpace(part))
		if d == "" {
			return fmt.Errorf("cache-control %q contains empty directive", v)
		}
		switch d {
		case "public", "no-cache", "no-store", "must-revalidate":
			continue
		}
		if rest, ok := strings.CutPrefix(d, "max-age="); ok {
			sec, err := strconv.Atoi(rest)
			if err != nil || sec < 0 || sec > MaxIngressDocumentCacheMaxAgeSec {
				return fmt.Errorf("cache-control directive %q exceeds allowed max-age 0..%d", d, MaxIngressDocumentCacheMaxAgeSec)
			}
			continue
		}
		return fmt.Errorf("cache-control directive %q is not allowed (permitted: public, no-cache, no-store, must-revalidate, max-age<=%d)", d, MaxIngressDocumentCacheMaxAgeSec)
	}
	return nil
}

// ValidateIngressDocumentHeaders checks extra response headers against a
// strict allowlist so documents cannot inject cookies, redirects, CORS headers,
// case-variant duplicates, or long-lived CDN cache pinning.
func ValidateIngressDocumentHeaders(headers map[string]string) error {
	if len(headers) > MaxIngressDocumentHeaders {
		return fmt.Errorf("ingress document has %d headers, max %d", len(headers), MaxIngressDocumentHeaders)
	}
	for k, v := range headers {
		if k != strings.ToLower(k) {
			return fmt.Errorf("ingress document header %q must be lowercase", k)
		}
		if !allowedIngressDocHeaders[k] {
			return fmt.Errorf("ingress document header %q is not allowed (permitted: signature, signature-input, content-digest, repr-digest, cache-control)", k)
		}
		if len(v) > MaxIngressDocumentHeaderValueLen {
			return fmt.Errorf("ingress document header %q value exceeds %d bytes", k, MaxIngressDocumentHeaderValueLen)
		}
		if containsControlChars(k) || containsControlChars(v) {
			return fmt.Errorf("ingress document header %q contains forbidden control characters", k)
		}
		if k == "cache-control" {
			if err := validateIngressDocCacheControl(v); err != nil {
				return fmt.Errorf("ingress document header %q: %w", k, err)
			}
		}
	}
	return nil
}

// ValidateIngressDocument validates one IngressDocument before signing or serving.
func ValidateIngressDocument(doc *IngressDocument) error {
	if doc == nil {
		return errors.New("ingress document is nil")
	}
	if err := ValidateIngressDocumentPath(doc.GetPath()); err != nil {
		return err
	}
	if err := ValidateIngressDocumentContentType(doc.GetContentType()); err != nil {
		return err
	}
	if len(doc.GetBody()) > MaxIngressDocumentBytes {
		return fmt.Errorf("ingress document %q body is %d bytes, max %d", doc.GetPath(), len(doc.GetBody()), MaxIngressDocumentBytes)
	}
	normCT := strings.ToLower(strings.TrimSpace(doc.GetContentType()))
	if normCT == "application/json" || strings.HasSuffix(normCT, "+json") {
		if !json.Valid(doc.GetBody()) {
			return fmt.Errorf("ingress document %q body is not valid JSON for content_type %q", doc.GetPath(), doc.GetContentType())
		}
	}
	if err := ValidateIngressDocumentHeaders(doc.GetHeaders()); err != nil {
		return fmt.Errorf("ingress document %q: %w", doc.GetPath(), err)
	}
	if auth := doc.GetSignatureAuthority(); auth != "" && !ingressDocAuthorityPattern.MatchString(auth) {
		return fmt.Errorf("ingress document %q has invalid signature_authority %q", doc.GetPath(), auth)
	}
	return nil
}

// SignIngressDocuments validates, canonicalizes, and signs a set of read-only
// ingress documents with peerID's libp2p identity private key.
func SignIngressDocuments(priv libp2pcrypto.PrivKey, peerID peer.ID, docs []*IngressDocument, now time.Time, ttl time.Duration) (*SignedIngressDocuments, error) {
	if priv == nil {
		return nil, errors.New("private key is required to sign ingress documents")
	}
	if peerID == "" {
		return nil, errors.New("peer_id is required to sign ingress documents")
	}
	if len(docs) == 0 {
		return nil, errors.New("at least one ingress document is required")
	}
	if len(docs) > MaxIngressDocumentsPerPeer {
		return nil, fmt.Errorf("too many ingress documents (%d, max %d)", len(docs), MaxIngressDocumentsPerPeer)
	}
	if ttl <= 0 || ttl > MaxIngressDocumentTTL {
		return nil, fmt.Errorf("ingress document TTL %s must be in (0, %s]", ttl, MaxIngressDocumentTTL)
	}

	cloned := make([]*IngressDocument, 0, len(docs))
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		if d == nil {
			return nil, errors.New("ingress document is nil")
		}
		cp := proto.Clone(d).(*IngressDocument)
		cp.ContentType = strings.ToLower(strings.TrimSpace(cp.ContentType))
		if len(cp.Headers) > 0 {
			normHeaders := make(map[string]string, len(cp.Headers))
			for k, v := range cp.Headers {
				lower := strings.ToLower(k)
				if _, dup := normHeaders[lower]; dup {
					return nil, fmt.Errorf("ingress document %q has duplicate header %q", cp.GetPath(), lower)
				}
				normHeaders[lower] = v
			}
			cp.Headers = normHeaders
		}
		if err := ValidateIngressDocument(cp); err != nil {
			return nil, err
		}
		if seen[cp.GetPath()] {
			return nil, fmt.Errorf("duplicate ingress document path %q", cp.GetPath())
		}
		seen[cp.GetPath()] = true
		cloned = append(cloned, cp)
	}
	slices.SortFunc(cloned, func(a, b *IngressDocument) int {
		return strings.Compare(a.GetPath(), b.GetPath())
	})

	nowUTC := now.UTC()
	bundle := &IngressDocumentBundle{
		PeerId:     peerID.String(),
		Documents:  cloned,
		SignTime:   timestamppb.New(nowUTC),
		ExpireTime: timestamppb.New(nowUTC.Add(ttl)),
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal ingress document bundle: %w", err)
	}
	if len(payload) > MaxIngressDocumentBundleBytes {
		return nil, fmt.Errorf("ingress document bundle is %d bytes, max %d", len(payload), MaxIngressDocumentBundleBytes)
	}

	signingInput := make([]byte, 0, len(IngressDocumentSignatureDomain)+len(payload))
	signingInput = append(signingInput, IngressDocumentSignatureDomain...)
	signingInput = append(signingInput, payload...)
	sig, err := priv.Sign(signingInput)
	if err != nil {
		return nil, fmt.Errorf("sign ingress document bundle: %w", err)
	}
	return &SignedIngressDocuments{
		Payload:       payload,
		PeerSignature: sig,
	}, nil
}

// VerifySignedIngressDocuments verifies that signed was authentically signed by
// expectedPeer's libp2p identity key, has not expired, and contains only valid,
// bounded, non-executable ingress documents.
func VerifySignedIngressDocuments(expectedPeer peer.ID, signed *SignedIngressDocuments, now time.Time) (*IngressDocumentBundle, error) {
	if expectedPeer == "" {
		return nil, errors.New("expected peer_id is empty")
	}
	if signed == nil {
		return nil, errors.New("signed ingress documents is nil")
	}
	payload := signed.GetPayload()
	if len(payload) == 0 || len(payload) > MaxIngressDocumentBundleBytes {
		return nil, fmt.Errorf("signed ingress documents payload size %d outside (0, %d]", len(payload), MaxIngressDocumentBundleBytes)
	}
	sig := signed.GetPeerSignature()
	if len(sig) == 0 {
		return nil, errors.New("signed ingress documents missing peer_signature")
	}

	pubKey, err := expectedPeer.ExtractPublicKey()
	if err != nil {
		return nil, fmt.Errorf("extract public key for peer %s: %w", expectedPeer, err)
	}
	signingInput := make([]byte, 0, len(IngressDocumentSignatureDomain)+len(payload))
	signingInput = append(signingInput, IngressDocumentSignatureDomain...)
	signingInput = append(signingInput, payload...)
	ok, err := pubKey.Verify(signingInput, sig)
	if err != nil || !ok {
		return nil, fmt.Errorf("invalid peer_signature on ingress documents for peer %s", expectedPeer)
	}

	var bundle IngressDocumentBundle
	if err := proto.Unmarshal(payload, &bundle); err != nil {
		return nil, fmt.Errorf("unmarshal ingress document bundle: %w", err)
	}
	bundlePeer, err := peer.Decode(bundle.GetPeerId())
	if err != nil {
		return nil, fmt.Errorf("ingress document bundle invalid peer_id %q: %w", bundle.GetPeerId(), err)
	}
	if bundlePeer != expectedPeer {
		return nil, fmt.Errorf("ingress document bundle peer_id %s does not match %s", bundlePeer, expectedPeer)
	}
	if bundle.GetSignTime() == nil || !bundle.GetSignTime().IsValid() {
		return nil, errors.New("ingress document bundle missing valid sign_time")
	}
	if bundle.GetExpireTime() == nil || !bundle.GetExpireTime().IsValid() {
		return nil, errors.New("ingress document bundle missing valid expire_time")
	}

	signTime := bundle.GetSignTime().AsTime()
	expireTime := bundle.GetExpireTime().AsTime()
	if !expireTime.After(signTime) {
		return nil, errors.New("ingress document bundle expire_time must be after sign_time")
	}
	if expireTime.Sub(signTime) > MaxIngressDocumentTTL {
		return nil, fmt.Errorf("ingress document bundle TTL %s exceeds max %s", expireTime.Sub(signTime), MaxIngressDocumentTTL)
	}
	if signTime.After(now.Add(MaxIngressDocumentClockSkew)) {
		return nil, fmt.Errorf("ingress document bundle sign_time %s is too far in the future", signTime.Format(time.RFC3339))
	}
	if !now.Before(expireTime) {
		return nil, fmt.Errorf("ingress document bundle expired at %s", expireTime.Format(time.RFC3339))
	}

	docs := bundle.GetDocuments()
	if len(docs) == 0 || len(docs) > MaxIngressDocumentsPerPeer {
		return nil, fmt.Errorf("ingress document bundle must contain 1..%d documents, got %d", MaxIngressDocumentsPerPeer, len(docs))
	}
	seen := make(map[string]bool, len(docs))
	for _, doc := range docs {
		if err := ValidateIngressDocument(doc); err != nil {
			return nil, err
		}
		if seen[doc.GetPath()] {
			return nil, fmt.Errorf("duplicate ingress document path %q", doc.GetPath())
		}
		seen[doc.GetPath()] = true
	}
	return &bundle, nil
}

// FindIngressDocument returns the document with path in bundle, or nil if absent.
func FindIngressDocument(bundle *IngressDocumentBundle, path string) *IngressDocument {
	if bundle == nil {
		return nil
	}
	for _, doc := range bundle.GetDocuments() {
		if doc.GetPath() == path {
			return doc
		}
	}
	return nil
}

// CloneSignedIngressDocuments returns a deep copy of s, or nil if s is nil.
func CloneSignedIngressDocuments(s *SignedIngressDocuments) *SignedIngressDocuments {
	if s == nil {
		return nil
	}
	return proto.Clone(s).(*SignedIngressDocuments)
}
