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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxAdminApprovalTTL bounds the lifetime of a signed AdminApprovalBundle.
	MaxAdminApprovalTTL = 15 * time.Minute

	adminApprovalDomainTag      = "agentmesh:admin-approval:v2\x00"
	adminApprovalMaxClockSkew   = 30 * time.Second
	maxAdminApprovalsPerBundle  = 32
	maxAdminApprovalHeaderBytes = 64 * 1024
	maxWebAuthnFieldBytes       = 4096
	minWebAuthnAuthDataBytes    = 37 // rpIdHash(32) || flags(1) || signCount(4)
	maxAdminApprovalReplayCache = 8192

	// Canonical action names bound inside AdminApprovalBundle.action_digest.
	AdminActionPolicyUpdate           = "policy:update"
	AdminActionNodeUnban              = "node:unban"
	AdminActionNodeAutonomousRecovery = "node:autonomous-recovery"
	AdminActionBootstrapTokenCreate   = "bootstrap-token:create"
	AdminActionBootstrapTokenRevoke   = "bootstrap-token:revoke"
	AdminActionEnrollmentApprove      = "enrollment:approve"
	AdminActionEnrollmentReject       = "enrollment:reject"
	AdminActionRevoke                 = "node:revoke"
)

// AdminActionDigest computes the canonical, domain-separated digest signed as
// the WebAuthn challenge by each approving administrator. Binding meshID,
// policyEpoch (expected current epoch for policy:update, or 0 for non-policy
// actions), and expireTime prevents cross-mesh replay, stale policy rollback,
// and validity-window extension.
func AdminActionDigest(meshID, action string, policyEpoch uint64, payload []byte, expireTime time.Time) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(adminApprovalDomainTag))
	writeStr := func(s string) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		_, _ = h.Write(lb[:])
		_, _ = h.Write([]byte(s))
	}
	writeStr(meshID)
	writeStr(action)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], policyEpoch)
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(expireTime.UTC().UnixNano()))
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(len(payload)))
	_, _ = h.Write(u64[:])
	_, _ = h.Write(payload)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// parseStrictWebAuthnClientData parses a flat WebAuthn clientDataJSON object,
// rejecting duplicate keys, non-exact-case keys, unknown keys, wrong types,
// crossOrigin == true, and trailing non-whitespace tokens.
func parseStrictWebAuthnClientData(raw []byte) (typ, challenge, origin string, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return "", "", "", fmt.Errorf("malformed client_data_json: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return "", "", "", errors.New("client_data_json must be a JSON object")
	}
	seen := make(map[string]bool, 4)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", "", "", fmt.Errorf("malformed client_data_json key: %w", err)
		}
		key, ok := kt.(string)
		if !ok {
			return "", "", "", errors.New("client_data_json key must be string")
		}
		if seen[key] {
			return "", "", "", fmt.Errorf("duplicate client_data_json key %q", key)
		}
		seen[key] = true
		vt, err := dec.Token()
		if err != nil {
			return "", "", "", fmt.Errorf("malformed client_data_json value for %q: %w", key, err)
		}
		switch key {
		case "type":
			s, ok := vt.(string)
			if !ok {
				return "", "", "", errors.New("client_data_json type must be string")
			}
			typ = s
		case "challenge":
			s, ok := vt.(string)
			if !ok {
				return "", "", "", errors.New("client_data_json challenge must be string")
			}
			challenge = s
		case "origin":
			s, ok := vt.(string)
			if !ok {
				return "", "", "", errors.New("client_data_json origin must be string")
			}
			origin = s
		case "crossOrigin":
			b, ok := vt.(bool)
			if !ok {
				return "", "", "", errors.New("client_data_json crossOrigin must be boolean")
			}
			if b {
				return "", "", "", errors.New("crossOrigin WebAuthn assertions are forbidden")
			}
		case "tokenBinding":
			// Reject unexpected nested structures unless needed; tokenBinding
			// is unsupported for admin quorum approvals.
			return "", "", "", errors.New("client_data_json tokenBinding is unsupported")
		default:
			return "", "", "", fmt.Errorf("unknown client_data_json key %q", key)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return "", "", "", fmt.Errorf("unterminated client_data_json: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return "", "", "", errors.New("client_data_json missing closing brace")
	}
	if extra, err := dec.Token(); err != io.EOF {
		return "", "", "", fmt.Errorf("trailing content in client_data_json: %v", extra)
	}
	if !seen["type"] || !seen["challenge"] || !seen["origin"] {
		return "", "", "", errors.New("client_data_json must include type, challenge, and origin")
	}
	return typ, challenge, origin, nil
}

// verifiedAdminApproval holds a cryptographically verified AdminApprovalBundle
// checked before reading/unmarshaling an untrusted request body.
type verifiedAdminApproval struct {
	digest     [sha256.Size]byte
	expireAt   time.Time
	approvers  []string
	verifiedAt time.Time
}

func parseManifestAdminKeys(manifest *GenesisManifest) (map[string]*ecdsa.PublicKey, map[string]string, error) {
	if manifest == nil {
		return nil, nil, errors.New("genesis manifest is nil")
	}
	if strings.TrimSpace(manifest.MeshID) == "" {
		return nil, nil, errors.New("genesis manifest missing mesh_id")
	}
	if err := validateRPID(manifest.RPID); err != nil {
		return nil, nil, fmt.Errorf("genesis manifest: %w", err)
	}
	if manifest.AdminThreshold <= 0 {
		return nil, nil, errors.New("genesis manifest has admin_threshold <= 0")
	}
	if manifest.RequireBFTThreshold && manifest.AdminThreshold < 2 {
		return nil, nil, errors.New("genesis manifest requires admin_threshold >= 2 in BFT threshold mode")
	}
	keys := make(map[string]*ecdsa.PublicKey, len(manifest.Admins))
	origins := make(map[string]string, len(manifest.Admins))
	seenKeys := make(map[string]bool, len(manifest.Admins))
	defaultOrigin := "https://" + manifest.RPID
	for i, adm := range manifest.Admins {
		id := strings.TrimSpace(adm.AdminID)
		if id == "" || id != adm.AdminID {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d]: invalid admin_id", i)
		}
		if _, dup := keys[id]; dup {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d]: duplicate admin_id %q", i, id)
		}
		pub, err := api.ParseSigningPublicKey("secp256r1", adm.PublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d] (%q): %w", i, id, err)
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d] (%q): expected P-256 key", i, id)
		}
		kh := hex.EncodeToString(adm.PublicKey)
		if seenKeys[kh] {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d] (%q): duplicate admin public key", i, id)
		}
		seenKeys[kh] = true
		keys[id] = ecPub
		origin := adm.AllowedOrigin
		if origin == "" {
			origin = defaultOrigin
		} else if err := validateOriginForRPID(origin, manifest.RPID); err != nil {
			return nil, nil, fmt.Errorf("genesis manifest admins[%d] (%q): %w", i, id, err)
		}
		origins[id] = origin
	}
	if manifest.AdminThreshold > len(keys) {
		return nil, nil, fmt.Errorf("genesis manifest admin_threshold %d exceeds configured admins %d", manifest.AdminThreshold, len(keys))
	}
	return keys, origins, nil
}

func verifyAdminApprovalSignatures(bundle *api.AdminApprovalBundle, manifest *GenesisManifest, now time.Time) (*verifiedAdminApproval, error) {
	if bundle == nil {
		return nil, errors.New("admin approval bundle is nil")
	}
	if len(bundle.ProtoReflect().GetUnknown()) > 0 {
		return nil, errors.New("admin approval bundle contains unknown protobuf fields")
	}
	adminKeys, adminOrigins, err := parseManifestAdminKeys(manifest)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	expPB := bundle.GetExpireTime()
	if expPB == nil || !expPB.IsValid() {
		return nil, errors.New("admin approval bundle missing valid expire_time")
	}
	exp := expPB.AsTime()
	if !now.Before(exp) {
		return nil, errors.New("admin approval bundle expired")
	}
	if exp.Sub(now) > MaxAdminApprovalTTL+adminApprovalMaxClockSkew {
		return nil, fmt.Errorf("admin approval bundle TTL %s exceeds maximum %s", exp.Sub(now).Round(time.Second), MaxAdminApprovalTTL)
	}
	if len(bundle.GetActionDigest()) != sha256.Size {
		return nil, errors.New("admin approval bundle action_digest must be 32 bytes")
	}
	var digest [sha256.Size]byte
	copy(digest[:], bundle.GetActionDigest())

	approvals := bundle.GetApprovals()
	if len(approvals) > maxAdminApprovalsPerBundle {
		return nil, fmt.Errorf("admin approval bundle carries %d approvals (max %d)", len(approvals), maxAdminApprovalsPerBundle)
	}
	if len(approvals) < manifest.AdminThreshold {
		return nil, fmt.Errorf("admin approval bundle carries %d approvals, need %d", len(approvals), manifest.AdminThreshold)
	}

	wantRPIDHash := sha256.Sum256([]byte(manifest.RPID))
	wantChallenge := base64.RawURLEncoding.EncodeToString(digest[:])
	seen := make(map[string]bool, len(approvals))
	approvers := make([]string, 0, len(approvals))

	for i, appr := range approvals {
		if appr == nil {
			return nil, fmt.Errorf("approval[%d] is nil", i)
		}
		if len(appr.ProtoReflect().GetUnknown()) > 0 {
			return nil, fmt.Errorf("approval[%d] contains unknown protobuf fields", i)
		}
		id := appr.GetAdminId()
		pub, ok := adminKeys[id]
		if !ok {
			return nil, fmt.Errorf("approval[%d]: unknown admin_id %q", i, id)
		}
		if seen[id] {
			return nil, fmt.Errorf("approval[%d]: duplicate admin_id %q", i, id)
		}
		authData := appr.GetAuthenticatorData()
		if len(authData) < minWebAuthnAuthDataBytes || len(authData) > maxWebAuthnFieldBytes {
			return nil, fmt.Errorf("approval[%d] (%q): invalid authenticator_data length %d", i, id, len(authData))
		}
		if subtle.ConstantTimeCompare(authData[:sha256.Size], wantRPIDHash[:]) != 1 {
			return nil, fmt.Errorf("approval[%d] (%q): rpIdHash mismatch", i, id)
		}
		flags := authData[sha256.Size]
		if flags&(fido2FlagUP|fido2FlagUV) != (fido2FlagUP | fido2FlagUV) {
			return nil, fmt.Errorf("approval[%d] (%q): WebAuthn UP and UV flags are both required", i, id)
		}
		clientDataJSON := appr.GetClientDataJson()
		if len(clientDataJSON) == 0 || len(clientDataJSON) > maxWebAuthnFieldBytes {
			return nil, fmt.Errorf("approval[%d] (%q): invalid client_data_json length %d", i, id, len(clientDataJSON))
		}
		cdType, cdChallenge, cdOrigin, err := parseStrictWebAuthnClientData(clientDataJSON)
		if err != nil {
			return nil, fmt.Errorf("approval[%d] (%q): %w", i, id, err)
		}
		if cdType != "webauthn.get" {
			return nil, fmt.Errorf("approval[%d] (%q): unexpected clientData type %q", i, id, cdType)
		}
		if subtle.ConstantTimeCompare([]byte(cdChallenge), []byte(wantChallenge)) != 1 {
			return nil, fmt.Errorf("approval[%d] (%q): clientData challenge mismatch", i, id)
		}
		if cdOrigin == "" || cdOrigin != adminOrigins[id] {
			return nil, fmt.Errorf("approval[%d] (%q): clientData origin mismatch", i, id)
		}

		clientDataHash := sha256.Sum256(clientDataJSON)
		signed := make([]byte, 0, len(authData)+sha256.Size)
		signed = append(signed, authData...)
		signed = append(signed, clientDataHash[:]...)
		if err := api.VerifyP256StrictLowS(pub, signed, appr.GetSignature()); err != nil {
			return nil, fmt.Errorf("approval[%d] (%q): invalid signature: %w", i, id, err)
		}
		seen[id] = true
		approvers = append(approvers, id)
	}
	sort.Strings(approvers)
	return &verifiedAdminApproval{
		digest:     digest,
		expireAt:   exp,
		approvers:  approvers,
		verifiedAt: now,
	}, nil
}

// VerifyAdminApprovalBundle checks that bundle carries at least
// manifest.AdminThreshold distinct, valid WebAuthn P-256 assertions (UP+UV,
// matching rpIdHash, strict clientDataJSON with type "webauthn.get", pinned
// origin defaulting to https://<RPID>, crossOrigin != true, canonical low-S DER
// signature) over AdminActionDigest(manifest.MeshID, action, policyEpoch,
// payload, bundle.ExpireTime).
func VerifyAdminApprovalBundle(bundle *api.AdminApprovalBundle, manifest *GenesisManifest, action string, policyEpoch uint64, payload []byte, now time.Time) ([sha256.Size]byte, []string, error) {
	var zero [sha256.Size]byte
	if strings.TrimSpace(action) == "" {
		return zero, nil, errors.New("admin action must be non-empty")
	}
	v, err := verifyAdminApprovalSignatures(bundle, manifest, now)
	if err != nil {
		return zero, nil, err
	}
	wantDigest := AdminActionDigest(manifest.MeshID, action, policyEpoch, payload, v.expireAt)
	if subtle.ConstantTimeCompare(v.digest[:], wantDigest[:]) != 1 {
		return zero, nil, errors.New("admin approval bundle action_digest mismatch")
	}
	return wantDigest, v.approvers, nil
}

func (s *Server) requiresAdminQuorum() bool {
	return s.isBFTThresholdRequired() || (s.config.GenesisManifest != nil && s.config.GenesisManifest.AdminThreshold > 0)
}

func (s *Server) hasAdminApprovalHeader(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get(api.HeaderAdminApprovalBundle)) != ""
}

// authenticateAdminQuorumOrUser authorizes a state-changing admin endpoint.
// In BFT threshold mode, callers without an Authorization header may authenticate via a
// pre-verified X-Mesh-Admin-Approval WebAuthn quorum bundle BEFORE the server
// reads or parses the request body. When an Authorization header is present (or
// outside BFT threshold mode), standard checkAdminAuth runs first; if requiresAdminQuorum()
// is true, the approval header's WebAuthn signatures are also verified here.
func (s *Server) authenticateAdminQuorumOrUser(w http.ResponseWriter, r *http.Request, allowHeadless bool) (*verifiedAdminApproval, bool) {
	headless := allowHeadless && s.isBFTThresholdRequired() && strings.TrimSpace(r.Header.Get("Authorization")) == ""
	if headless {
		if !s.hasAdminApprovalHeader(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return nil, false
		}
		v, ok := s.verifyAdminApprovalHeaderPreBody(w, r)
		return v, ok
	}
	if !s.checkAdminAuth(w, r) {
		return nil, false
	}
	if !s.requiresAdminQuorum() {
		return nil, true
	}
	v, ok := s.verifyAdminApprovalHeaderPreBody(w, r)
	return v, ok
}

func (s *Server) verifyAdminApprovalHeaderPreBody(w http.ResponseWriter, r *http.Request) (*verifiedAdminApproval, bool) {
	if s.config.GenesisManifest == nil || s.config.GenesisManifest.AdminThreshold <= 0 {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return nil, false
	}
	rawHdr := strings.TrimSpace(r.Header.Get(api.HeaderAdminApprovalBundle))
	if rawHdr == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return nil, false
	}
	if len(rawHdr) > maxAdminApprovalHeaderBytes {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return nil, false
	}
	rawBytes, err := base64.RawURLEncoding.Strict().DecodeString(rawHdr)
	if err != nil {
		rawBytes, err = base64.StdEncoding.Strict().DecodeString(rawHdr)
		if err != nil {
			logger.Warnw("Rejected malformed base64 admin approval header", "path", r.URL.Path, "error", err)
			http.Error(w, "Bad request", http.StatusBadRequest)
			return nil, false
		}
	}
	var bundle api.AdminApprovalBundle
	if err := proto.Unmarshal(rawBytes, &bundle); err != nil {
		logger.Warnw("Rejected malformed admin approval protobuf", "path", r.URL.Path, "error", err)
		http.Error(w, "Bad request", http.StatusBadRequest)
		return nil, false
	}
	v, err := verifyAdminApprovalSignatures(&bundle, s.config.GenesisManifest, time.Now())
	if err != nil {
		logger.Warnw("Rejected admin approval bundle", "path", r.URL.Path, "error", err)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return nil, false
	}
	if s.store != nil {
		consumed, cErr := s.store.IsAdminApprovalDigestConsumed(r.Context(), v.digest, v.verifiedAt)
		if cErr != nil {
			logger.Errorf("Failed to check admin approval replay state: %v", cErr)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return nil, false
		}
		if consumed {
			logger.Warnw("Rejected already-consumed admin approval bundle pre-body", "path", r.URL.Path)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return nil, false
		}
	}
	return v, true
}

func (s *Server) matchAdminApprovalDigest(w http.ResponseWriter, v *verifiedAdminApproval, action string, policyEpoch uint64, payload []byte) bool {
	if !s.requiresAdminQuorum() {
		return true
	}
	if v == nil || s.config.GenesisManifest == nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	want := AdminActionDigest(s.config.GenesisManifest.MeshID, action, policyEpoch, payload, v.expireAt)
	if subtle.ConstantTimeCompare(v.digest[:], want[:]) != 1 {
		logger.Warnw("Rejected admin approval bundle with mismatched action digest", "action", action, "policy_epoch", policyEpoch)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	return true
}

// consumeAdminApproval verifies action digest binding and durably consumes the
// digest in storage.Store. The returned rollback function removes the digest if
// the caller's subsequent write fails transiently.
func (s *Server) consumeAdminApproval(ctx context.Context, w http.ResponseWriter, v *verifiedAdminApproval, action string, policyEpoch uint64, payload []byte) (rollback func(), ok bool) {
	if !s.requiresAdminQuorum() {
		return func() {}, true
	}
	if !s.matchAdminApprovalDigest(w, v, action, policyEpoch, payload) {
		return nil, false
	}
	consumed, err := s.store.ConsumeAdminApprovalDigest(ctx, v.digest, v.expireAt, v.verifiedAt, maxAdminApprovalReplayCache)
	if err != nil {
		logger.Errorf("Failed to record admin approval digest for %s: %v", action, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return nil, false
	}
	if !consumed {
		logger.Warnw("Rejected replayed admin approval bundle", "action", action, "approvers", slices.Clone(v.approvers))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return nil, false
	}
	digest := v.digest
	return func() {
		if dErr := s.store.DeleteAdminApprovalDigest(context.Background(), digest); dErr != nil {
			logger.Warnw("Failed to roll back consumed admin approval digest after write failure", "action", action, "error", dErr)
		}
	}, true
}
