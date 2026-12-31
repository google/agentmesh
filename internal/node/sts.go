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

package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/peer"
)

// WithCallerBiscuit attaches a verified caller Biscuit (such as a narrowed
// Task Biscuit or an exchanged Delegated Session Biscuit) to ctx so outbound
// mesh and egress handlers use it instead of the node's standing identity.
func WithCallerBiscuit(ctx context.Context, biscuitBytes []byte) context.Context {
	return credprovider.WithCallerBiscuit(ctx, biscuitBytes)
}

// CallerBiscuitFromContext returns the caller Biscuit attached to ctx, or nil.
func CallerBiscuitFromContext(ctx context.Context) []byte {
	return credprovider.CallerBiscuitFromContext(ctx)
}

// GetRequestIdentity returns the caller Biscuit from ctx when present,
// falling back to the node's own enrolled Biscuit identity.
func (n *AgentMeshNode) GetRequestIdentity(ctx context.Context) []byte {
	if b := CallerBiscuitFromContext(ctx); len(b) > 0 {
		return b
	}
	return n.GetIdentity()
}

// GetOutboundRequestIdentity returns a sealed copy of the caller Biscuit from
// ctx when present, falling back to a sealed copy of this node's standing
// Biscuit so outbound P2P requests never transmit an unsealed Biscuit to remote
// peers.
func (n *AgentMeshNode) GetOutboundRequestIdentity(ctx context.Context) []byte {
	if b := CallerBiscuitFromContext(ctx); len(b) > 0 {
		sealed, err := identity.SealBiscuitForWire(b)
		if err != nil {
			if errors.Is(err, identity.ErrNotABiscuit) {
				return b
			}
			logger.Errorw("[AuthN] Failed to seal caller biscuit for wire transmission", "error", err)
			return nil
		}
		return sealed
	}
	return n.GetSealedIdentity()
}

// trustedPublicKeys returns the Control Plane Ed25519 public keys currently
// trusted by this node, falling back to the stored mesh config key if needed.
func (n *AgentMeshNode) trustedPublicKeys() []ed25519.PublicKey {
	n.keysMu.RLock()
	keys := publicKeysOf(n.trustedKeys)
	n.keysMu.RUnlock()
	if len(keys) == 0 && n.Store != nil {
		if pubKeyBytes, _, err := n.Store.LoadMeshConfig(); err == nil && len(pubKeyBytes) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(pubKeyBytes))
		}
	}
	return keys
}

// VerifyLocalBiscuit verifies a raw Biscuit against the node's revocation
// cache, banned peer cache, and trusted Control Plane keys, returning its
// extracted claims and TaskAuthorizationRule chain.
func (n *AgentMeshNode) VerifyLocalBiscuit(rawToken []byte) (*identity.VerifiedBiscuitClaims, error) {
	if len(rawToken) == 0 {
		return nil, errors.New("empty biscuit token")
	}
	now := time.Now()
	scopedOpts := n.scopedVerifyOptions(now)
	if len(scopedOpts.TrustedTier0) == 0 && len(scopedOpts.TrustedLegacy) == 0 {
		return nil, errors.New("no trusted control plane keys available")
	}
	claims, err := identity.InspectVerifiedBiscuitWithScope(rawToken, n.BiscuitTimeout, scopedOpts)
	if err != nil {
		return nil, err
	}
	if n.IsBiscuitRevoked(claims.Biscuit) {
		return nil, errors.New("biscuit is revoked")
	}
	if err := n.checkClaimsNotRevoked(claims, now); err != nil {
		return nil, err
	}
	return claims, nil
}

// verifyLocalCallerBiscuit verifies a Biscuit presented to this node's local
// sidecar or OAuth token endpoint. Unattenuated standing node Biscuits
// (len(claims.TaskRules) == 0) must be bound to this node's localPeerID;
// task-attenuated Biscuits (len(claims.TaskRules) > 0) may be further
// attenuated or exchanged for an outbound border JWT at a PEP node.
func (n *AgentMeshNode) verifyLocalCallerBiscuit(rawToken []byte) (*identity.VerifiedBiscuitClaims, error) {
	claims, err := n.VerifyLocalBiscuit(rawToken)
	if err != nil {
		return nil, err
	}
	if slices.Contains(claims.Roles, api.RoleRouter) {
		return nil, errors.New("router biscuits cannot be used as local caller credentials")
	}
	if len(claims.TaskRules) == 0 {
		localPID, pErr := n.localPeerID()
		if pErr != nil || localPID == "" {
			return nil, errors.New("cannot verify standing biscuit binding: node peer ID unavailable")
		}
		clientPID, decErr := peer.Decode(claims.ClientPeerID)
		if claims.ClientPeerID == "" || decErr != nil || clientPID != localPID {
			return nil, fmt.Errorf("standing biscuit client_peer_id %q is not bound to this node %s", claims.ClientPeerID, localPID.String())
		}
	}
	return claims, nil
}

func (n *AgentMeshNode) localPeerID() (peer.ID, error) {
	if derived := n.DerivedPeerID(); derived != "" {
		return derived, nil
	}
	if n.Host != nil && n.Host.ID() != "" {
		return n.Host.ID(), nil
	}
	if n.config.PrivKey != nil {
		return peer.IDFromPrivateKey(n.config.PrivKey)
	}
	return "", errors.New("node has no peer ID")
}

func (n *AgentMeshNode) controlPlaneURL() (string, error) {
	if n.Store != nil {
		if u, err := n.Store.LoadControlPlaneURL(); err == nil && u != "" {
			return u, nil
		}
	}
	return "", errors.New("control plane URL not configured in node store")
}

// extractJWTSubjectDigest parses the unverified JWS payload of a compact JWT
// solely to compute SHA-256(iss || 0x00 || sub) for pre-cache revocation
// checks; cryptographic verification of the JWT still happens at the control plane.
func extractJWTSubjectDigest(compactJWT string) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	parts := strings.Split(strings.TrimSpace(compactJWT), ".")
	if len(parts) != 3 {
		return zero, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payloadBytes, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return zero, false
		}
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return zero, false
	}
	d, err := api.SubjectRevocationDigest(strings.TrimSpace(claims.Iss), strings.TrimSpace(claims.Sub))
	if err != nil {
		return zero, false
	}
	return d, true
}

func (n *AgentMeshNode) ensureDelegatedBiscuitCache() *indexedTokenCache[*api.TokenExchangeResponse] {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.delegatedBiscuitCache == nil {
		n.delegatedBiscuitCache = newIndexedTokenCache[*api.TokenExchangeResponse](1024)
	}
	return n.delegatedBiscuitCache
}

func (n *AgentMeshNode) ensureSTSTokenCache() *indexedTokenCache[*api.STSTokenResponse] {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stsTokenCache == nil {
		n.stsTokenCache = newIndexedTokenCache[*api.STSTokenResponse](1024)
	}
	return n.stsTokenCache
}

// ExchangeSubjectJWT calls POST /token/exchange on the Control Plane to verify
// an external JWT (OIDC, K8s SA, SPIFFE JWT-SVID) and mint a short-lived
// Delegated Session Biscuit bound to this node. Unattenuated, unsealed
// exchanges are cached in memory by SHA-256 of the subject JWT with secondary
// revocation indices so any peer, subject, Biscuit, hardware-key revocation,
// or hardware-tier downgrade invalidates matching cached entries synchronously.
func (n *AgentMeshNode) ExchangeSubjectJWT(ctx context.Context, subjectToken, subjectTokenType string, taskRule *api.TaskAuthorizationRule, seal bool) (*api.TokenExchangeResponse, error) {
	if n.IsRestoreFrozen() {
		return nil, ErrRestoreGateFrozen
	}
	if subjectToken == "" {
		return nil, errors.New("subject_token is required")
	}
	now := time.Now()
	jwtSubjectDigest, hasJWTSubject := extractJWTSubjectDigest(subjectToken)
	if hasJWTSubject && n.revocations.IsSubjectDigestRevoked(jwtSubjectDigest, now) {
		n.purgeAllCachesBySubject(jwtSubjectDigest)
		return nil, errors.New("subject is revoked")
	}
	if localPID, pErr := n.localPeerID(); pErr == nil && n.revocations.IsPeerIDBanned(localPID) {
		return nil, fmt.Errorf("actor node %s is banned", localPID)
	}

	cacheable := taskRule == nil && !seal
	sum := sha256.Sum256([]byte(subjectTokenType + "|" + subjectToken))
	cacheKey := hex.EncodeToString(sum[:])

	var cache *indexedTokenCache[*api.TokenExchangeResponse]
	if cacheable {
		cache = n.ensureDelegatedBiscuitCache()
		if cached, ok := cache.Get(cacheKey, now, func(tags tokenCacheTags, cachedAt time.Time) bool {
			return n.isTokenCacheTagsRevoked(tags, cachedAt, now)
		}); ok && cached != nil {
			if b, _, err := identity.UnmarshalInbound(cached.GetBiscuitToken()); err == nil && !n.IsBiscuitRevoked(b) {
				return cached, nil
			}
			cache.Remove(cacheKey)
		}
	}

	cpURL, err := n.controlPlaneURL()
	if err != nil {
		return nil, err
	}
	nodeBiscuit := n.GetIdentity()
	if len(nodeBiscuit) == 0 {
		return nil, errors.New("node has no enrolled biscuit identity")
	}
	if n.config.PrivKey == nil {
		return nil, errors.New("node has no private key")
	}
	pid, err := n.localPeerID()
	if err != nil {
		return nil, err
	}
	reqStart := time.Now()
	challengeMs := reqStart.UnixMilli()
	challenge := api.TokenExchangeChallenge(pid.String(), challengeMs)
	sig, err := n.config.PrivKey.Sign([]byte(challenge))
	if err != nil {
		return nil, fmt.Errorf("failed to sign token exchange challenge: %w", err)
	}
	req := &api.TokenExchangeRequest{
		SubjectToken:       subjectToken,
		TaskRule:           taskRule,
		Seal:               seal,
		ChallengeUnixMs:    challengeMs,
		ChallengeSignature: sig,
	}
	resp, err := n.controlPlane(cpURL).ExchangeToken(ctx, nodeBiscuit, req)
	if err != nil {
		return nil, err
	}
	// Fail closed: the exchanged Biscuit MUST verify locally against trusted
	// control-plane keys and the non-evictable revocation store before being
	// returned or cached.
	claims, cErr := n.VerifyLocalBiscuit(resp.GetBiscuitToken())
	if cErr != nil {
		return nil, fmt.Errorf("exchanged biscuit verification failed: %w", cErr)
	}
	tags := tagsFromVerifiedClaims(claims)
	if !slices.Contains(tags.PeerIDs, pid.String()) {
		tags.PeerIDs = append(tags.PeerIDs, pid.String())
	}
	if hasJWTSubject && !slices.Contains(tags.SubjectDigests, jwtSubjectDigest) {
		tags.SubjectDigests = append(tags.SubjectDigests, jwtSubjectDigest)
	}
	if cacheable && cache != nil && resp.GetExpireTime().IsValid() {
		if !cache.AddIfNotRevoked(cacheKey, resp, resp.GetExpireTime().AsTime(), tags, reqStart, func(t tokenCacheTags, at time.Time) bool {
			return n.isTokenCacheTagsRevoked(t, at, time.Now())
		}) {
			return nil, errors.New("exchanged biscuit belongs to a revoked or downgraded principal")
		}
	} else if n.isTokenCacheTagsRevoked(tags, reqStart, time.Now()) {
		return nil, errors.New("exchanged biscuit belongs to a revoked or downgraded principal")
	}
	return resp, nil
}

type declassifiedPayloadContextKey struct{}

type declassifiedPayloadContext struct {
	payloadSHA256     []byte
	consumedNonceKeys [][sha256.Size]byte
}

func withDeclassifiedPayload(ctx context.Context, digest []byte, consumedNonceKeys [][sha256.Size]byte) context.Context {
	if len(digest) != sha256.Size {
		return ctx
	}
	return context.WithValue(ctx, declassifiedPayloadContextKey{}, declassifiedPayloadContext{
		payloadSHA256:     slices.Clone(digest),
		consumedNonceKeys: slices.Clone(consumedNonceKeys),
	})
}

func declassifiedPayloadFromContext(ctx context.Context) ([]byte, [][sha256.Size]byte) {
	if ctx == nil {
		return nil, nil
	}
	v, ok := ctx.Value(declassifiedPayloadContextKey{}).(declassifiedPayloadContext)
	if !ok || len(v.payloadSHA256) != sha256.Size {
		return nil, nil
	}
	return slices.Clone(v.payloadSHA256), slices.Clone(v.consumedNonceKeys)
}

// MintBorderJWT calls POST /sts/token on the Control Plane to verify a caller
// Biscuit for an egress destination and mint a short-lived ES256 JWT for cloud
// STS federation. Minted JWTs are cached in memory with secondary revocation
// indices and checked synchronously against the non-evictable revocation store
// on EVERY cache hit.
func (n *AgentMeshNode) MintBorderJWT(ctx context.Context, callerBiscuit []byte, destination, audience string) (*api.STSTokenResponse, error) {
	return n.MintBorderJWTWithPayload(ctx, callerBiscuit, destination, audience, nil)
}

// MintBorderJWTWithPayload calls POST /sts/token on the Control Plane with an
// optional 32-byte payload SHA-256 bound to a single-use P-256 tp_declassify
// block. Enforces the caller's local enclave taint floor BEFORE hitting the
// STS cache or Control Plane, and bypasses caching whenever payloadSHA256 is
// present or the caller Biscuit carries a tp_declassify block.
func (n *AgentMeshNode) MintBorderJWTWithPayload(ctx context.Context, callerBiscuit []byte, destination, audience string, payloadSHA256 []byte) (*api.STSTokenResponse, error) {
	if n.IsRestoreFrozen() {
		return nil, ErrRestoreGateFrozen
	}
	destination = strings.TrimSpace(destination)
	if strings.HasPrefix(strings.ToLower(destination), api.EgressServicePrefix) {
		destination = destination[len(api.EgressServicePrefix):]
	}
	destination = api.NormalizeMeshHost(destination)
	if destination == "" {
		return nil, errors.New("destination is required")
	}
	if err := api.ValidateEgressName(destination); err != nil {
		return nil, fmt.Errorf("invalid destination: %w", err)
	}
	if len(payloadSHA256) == 0 {
		if ctxDigest, _ := declassifiedPayloadFromContext(ctx); len(ctxDigest) == sha256.Size {
			payloadSHA256 = ctxDigest
		}
	}
	if len(payloadSHA256) != 0 && len(payloadSHA256) != sha256.Size {
		return nil, fmt.Errorf("payload_sha256 must be %d bytes, got %d", sha256.Size, len(payloadSHA256))
	}
	targetService := api.EgressServicePrefix + destination
	flowRoles, _ := n.GetServiceFlowMetadata(targetService)
	flowRoles = defaultEgressFlowRoles(flowRoles)
	allowedScopes := []string{targetService, destination}
	if pid, pErr := n.localPeerID(); pErr == nil && pid != "" {
		allowedScopes = append([]string{targetService + "@" + pid.String()}, allowedScopes...)
	}

	var localDomainID uint64
	hasLocalDomain := false
	if attr, ok := CallerAttributionFromContext(ctx); ok && attr.TaintDomainID != 0 {
		localDomainID = attr.TaintDomainID
		hasLocalDomain = true
	}
	if len(callerBiscuit) == 0 {
		var err error
		callerBiscuit, localDomainID, hasLocalDomain, err = n.outboundBiscuitForTarget(ctx, targetService, flowRoles, allowedScopes, payloadSHA256)
		if err != nil {
			return nil, fmt.Errorf("missing biscuit for STS token minting: %w", err)
		}
	}
	if len(callerBiscuit) == 0 {
		return nil, errors.New("missing biscuit for STS token minting")
	}

	reqStart := time.Now()
	claims, err := n.VerifyLocalBiscuit(callerBiscuit)
	if err != nil {
		return nil, err
	}
	callerTags := tagsFromVerifiedClaims(claims)
	if n.isTokenCacheTagsRevoked(callerTags, reqStart, reqStart) {
		return nil, errors.New("caller biscuit is revoked")
	}

	// Enforce chronological runtime taint + enclave taint floor BEFORE checking
	// the STS cache or contacting the Control Plane.
	var enclaveFloor *identity.TaintFloor
	if hasLocalDomain {
		enclaveFloor = n.taintCtrl.Floor(localDomainID)
	}
	auth, aErr := claims.NewAuthorizer(n.BiscuitTimeout)
	if aErr != nil {
		return nil, fmt.Errorf("create authorizer for STS taint check: %w", aErr)
	}
	var allowedConsumed [][sha256.Size]byte
	if ctxDigest, ctxNonces := declassifiedPayloadFromContext(ctx); len(ctxNonces) > 0 && len(payloadSHA256) == sha256.Size && bytes.Equal(payloadSHA256, ctxDigest) {
		allowedConsumed = ctxNonces
	}
	evalReq := identity.TaintEvaluationRequest{
		TaskRequest: api.TaskRequestContext{
			ServiceType: api.ServiceTypeStringEgress,
			ServiceName: destination,
		},
		DestinationOnly:       true,
		TargetFlowRoles:       flowRoles,
		TargetScope:           targetService,
		AllowedTargetScopes:   allowedScopes,
		PayloadSHA256:         payloadSHA256,
		Now:                   reqStart,
		EnclaveFloor:          enclaveFloor,
		DeclassifyNonceCache:  n.getDeclassifyNonceCache(),
		PreCheckOnly:          true,
		AllowedConsumedNonces: allowedConsumed,
		Authorizer:            auth,
	}
	evalRes, taintErr := identity.EvaluateTaskAndTaintChain(claims.Parsed, evalReq)
	if taintErr != nil {
		return nil, taintErr
	}
	hasAnyDeclassify := evalRes.UsedDeclassify
	if !hasAnyDeclassify && claims.Parsed != nil {
		for _, tp := range claims.Parsed.ThirdPartyBlocks {
			if tp != nil && tp.Kind == api.FactTPDeclassify {
				hasAnyDeclassify = true
				break
			}
		}
	}
	// Only skip stampTaintFloorOnBiscuit when evalRes.UsedDeclassify
	// cryptographically verified and relied upon a valid current-epoch
	// tp_declassify block for this exact target & payload AND the wire token
	// itself preserves every remaining uncleared floor denied role.
	if enclaveFloor != nil && (!evalRes.UsedDeclassify || !biscuitCoversRemainingDeniedRoles(claims.Parsed, evalReq, evalRes.ActiveDeniedRoles)) {
		stamped, sErr := stampTaintFloorOnBiscuit(callerBiscuit, enclaveFloor, n.inboundVerifyOptions())
		if sErr != nil {
			return nil, sErr
		}
		callerBiscuit = stamped
	}

	cacheable := len(payloadSHA256) == 0 && !hasAnyDeclassify
	var cacheKey string
	var cache *indexedTokenCache[*api.STSTokenResponse]
	if cacheable {
		h := sha256.New()
		h.Write(callerBiscuit)
		h.Write([]byte("|" + destination + "|" + audience))
		cacheKey = hex.EncodeToString(h.Sum(nil))

		cache = n.ensureSTSTokenCache()
		if cached, ok := cache.Get(cacheKey, reqStart, func(tags tokenCacheTags, cachedAt time.Time) bool {
			return n.isTokenCacheTagsRevoked(tags, cachedAt, reqStart)
		}); ok && cached != nil {
			return cached, nil
		}
	}

	cpURL, err := n.controlPlaneURL()
	if err != nil {
		return nil, err
	}
	nodeBiscuit := n.GetIdentity()
	if len(nodeBiscuit) == 0 {
		return nil, errors.New("node has no enrolled biscuit identity")
	}
	if n.config.PrivKey == nil {
		return nil, errors.New("node has no private key")
	}
	pid, err := n.localPeerID()
	if err != nil {
		return nil, err
	}
	if n.revocations.IsPeerIDBanned(pid) {
		return nil, fmt.Errorf("egress node %s is banned", pid)
	}
	if !slices.Contains(callerTags.PeerIDs, pid.String()) {
		callerTags.PeerIDs = append(callerTags.PeerIDs, pid.String())
	}
	challengeMs := reqStart.UnixMilli()
	challenge := api.STSTokenChallenge(pid.String(), challengeMs)
	sig, err := n.config.PrivKey.Sign([]byte(challenge))
	if err != nil {
		return nil, fmt.Errorf("failed to sign STS token challenge: %w", err)
	}
	req := &api.STSTokenRequest{
		Biscuit:            callerBiscuit,
		Destination:        destination,
		Audience:           audience,
		ChallengeUnixMs:    challengeMs,
		ChallengeSignature: sig,
		PayloadSha256:      payloadSHA256,
	}
	resp, err := n.controlPlane(cpURL).MintSTSToken(ctx, nodeBiscuit, req)
	if err != nil {
		return nil, err
	}
	if cacheable && cache != nil && resp.GetExpireTime().IsValid() {
		if !cache.AddIfNotRevoked(cacheKey, resp, resp.GetExpireTime().AsTime(), callerTags, reqStart, func(t tokenCacheTags, at time.Time) bool {
			return n.isTokenCacheTagsRevoked(t, at, time.Now())
		}) {
			return nil, errors.New("caller biscuit revoked or downgraded during STS mint")
		}
	} else if n.isTokenCacheTagsRevoked(callerTags, reqStart, time.Now()) {
		return nil, errors.New("caller biscuit revoked or downgraded during STS mint")
	}
	return resp, nil
}

func decodeBiscuitTokenWithOptions(s string, opts identity.InboundVerifyOptions) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty token")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
		base64.RawStdEncoding,
	} {
		raw, err := enc.DecodeString(s)
		if err != nil || len(raw) == 0 {
			continue
		}
		if _, err := identity.UnmarshalInboundWithOptions(raw, opts); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("not a valid Agent Mesh biscuit token")
}

// isLikelyJWT reports whether s has the 3-part base64url structure of a compact
// JWS/JWT with a JSON header containing an "alg" field.
func isLikelyJWT(s string) bool {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return false
	}
	_, ok := hdr["alg"].(string)
	return ok
}

// resolveCallerCredential inspects a bearer credential presented to agentmesh-node.
// It returns:
//   - (biscuitBytes, true, nil) when the credential is a valid Biscuit or an
//     external JWT successfully exchanged into a Delegated Session Biscuit;
//   - (nil, true, err) when the credential is recognizable as a Biscuit or JWT
//     but failed verification/exchange (so the caller must fail closed);
//   - (nil, false, nil) when the credential is neither a Biscuit nor a JWT.
func (n *AgentMeshNode) resolveCallerCredential(ctx context.Context, bearer string) ([]byte, bool, error) {
	biscuitBytes, isMeshCred, _, err := n.resolveCallerCredentialWithKind(ctx, bearer)
	return biscuitBytes, isMeshCred, err
}

func (n *AgentMeshNode) resolveCallerCredentialWithKind(ctx context.Context, bearer string) ([]byte, bool, bool, error) {
	if n == nil || bearer == "" {
		return nil, false, false, nil
	}
	opts := n.inboundVerifyOptions()
	if rawBiscuit, err := decodeBiscuitTokenWithOptions(bearer, opts); err == nil {
		if _, verifyErr := n.verifyLocalCallerBiscuit(rawBiscuit); verifyErr != nil {
			return nil, true, true, verifyErr
		}
		return rawBiscuit, true, true, nil
	}
	// Check if it's a syntactically valid Biscuit whose appended blocks failed validation.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawURLEncoding, base64.RawStdEncoding} {
		if raw, err := enc.DecodeString(bearer); err == nil && len(raw) > 0 {
			if _, uErr := identity.UnmarshalInboundWithOptions(raw, opts); uErr != nil && errors.Is(uErr, identity.ErrAppendedBlocks) {
				return nil, true, true, uErr
			}
		}
	}
	if isLikelyJWT(bearer) {
		resp, err := n.ExchangeSubjectJWT(ctx, bearer, api.TokenTypeJWT, nil, false)
		if err != nil {
			return nil, true, false, err
		}
		return resp.GetBiscuitToken(), true, false, nil
	}
	return nil, false, false, nil
}

func canonicalHTTPTarget(basePath, rawQuery string) string {
	if rawQuery == "" {
		return basePath
	}
	return basePath + "?" + rawQuery
}

func resolveSidecarTargetService(path string) (svcType, svcName string) {
	if rest, ok := strings.CutPrefix(path, "/egress/"); ok {
		host, _, _ := strings.Cut(rest, "/")
		if host = api.NormalizeMeshHost(host); host != "" {
			return api.ServiceTypeStringEgress, host
		}
		return "", ""
	}
	if route, ok := parseEgressRoute(path); ok && route.serviceType != "" && route.serviceName != "" {
		return route.serviceType, route.serviceName
	}
	return "", ""
}

func (n *AgentMeshNode) enforceSidecarHTTPSHWPoP(r *http.Request, rawToken []byte) error {
	if r != nil && r.Method == http.MethodConnect {
		host, _, err := parseConnectHostPort(r)
		if err != nil {
			return err
		}
		return n.enforceSidecarHTTPSHWPoPWithService(r, rawToken, api.ServiceTypeStringEgress, host)
	}
	svcType, svcName := resolveSidecarTargetService(r.URL.Path)
	return n.enforceSidecarHTTPSHWPoPWithService(r, rawToken, svcType, svcName)
}

func (n *AgentMeshNode) enforceSidecarHTTPSHWPoPWithService(r *http.Request, rawToken []byte, svcType, svcName string) error {
	if n == nil || r == nil || len(rawToken) == 0 {
		return nil
	}
	claims, err := n.VerifyLocalBiscuit(rawToken)
	if err != nil {
		return err
	}
	now := time.Now()
	n.MeshPolicyMu.RLock()
	meshRules := n.MeshPolicyRules
	n.MeshPolicyMu.RUnlock()
	auditorFloorRank := n.auditorTierFloorForPeers(claims.PeerIDs(), now)
	target := canonicalHTTPTarget(r.URL.Path, r.URL.RawQuery)
	if r.Method == http.MethodConnect {
		if r.Host != "" {
			target = r.Host
		} else {
			target = r.URL.Host
		}
	}
	forceRequirePoP := false
	if svcType != "" && svcName != "" && n.services != nil {
		if st, err := api.ParseServiceType(svcType); err == nil {
			if svc, ok := n.services.GetTyped(st, svcName); ok && svc.Info() != nil {
				minTier := svc.Info().GetMinCallerHwTier()
				if err := api.ValidateHardwareTier(minTier); err != nil {
					return fmt.Errorf("invalid service min_caller_hw_tier: %w", err)
				}
				forceRequirePoP = api.HardwareTierRequiresHWPoP(minTier)
			}
		}
	}
	return identity.EnforceHTTPSHWPoPForTargetWithRequirement(claims, meshRules, auditorFloorRank, svcType, svcName, r.Method, target, forceRequirePoP, false, now, n.getHWPoPNonceCache(), n.BiscuitTimeout)
}

// withCallerOrTokenAuth gates a sidecar handler behind either:
//  1. the Unix domain socket / mTLS,
//  2. the static sidecar API token (AGENTMESH_API_TOKEN),
//  3. a verified Agent Mesh Biscuit (including attenuated Task Biscuits), or
//  4. an external Workload/User JWT exchanged via the Control Plane STS.
//
// Whenever a caller Biscuit or JWT is presented, the verified Biscuit is
// attached to r.Context() via WithCallerBiscuit so outbound mesh/egress calls
// execute under the caller's narrowed authority.
func withCallerOrTokenAuth(node *AgentMeshNode, token string, allowAuthorizationFallback bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Debugw("[SidecarAuth] Incoming request", "method", r.Method, "path", r.URL.Path, "remote_addr", r.RemoteAddr)

		// Extract optional X-Mesh-Authentication, X-Mesh-Biscuit (injected by an
		// upstream Envoy ext_authz / ext_proc filter), or Authorization bearer value.
		headerName := api.HeaderMeshAuthentication
		authHeader := r.Header.Get(headerName)
		var bearer string
		var hasBearer bool
		if authHeader != "" {
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
				bearer = strings.TrimSpace(parts[1])
				hasBearer = true
			}
		} else if b64 := strings.TrimSpace(r.Header.Get(api.HeaderMeshBiscuit)); b64 != "" {
			headerName = api.HeaderMeshBiscuit
			authHeader = b64
			bearer = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(b64, "Bearer "), "bearer "))
			hasBearer = bearer != ""
		} else if allowAuthorizationFallback {
			headerName = "Authorization"
			authHeader = r.Header.Get(headerName)
			if authHeader != "" {
				parts := strings.SplitN(authHeader, " ", 2)
				if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
					bearer = strings.TrimSpace(parts[1])
					hasBearer = true
				}
			}
		}

		// Local Unix socket or mTLS (token == ""): transport already authenticates
		// the local process, but if the caller also supplied a Task Biscuit or JWT,
		// bind it to the request context (and fail closed if that Biscuit/JWT is invalid/revoked).
		if fromLocalSocket(r) || token == "" {
			if hasBearer && (token == "" || headerName == api.HeaderMeshBiscuit || !constantTimeEqual(bearer, token)) {
				biscuitBytes, isMeshCred, fromBiscuit, err := node.resolveCallerCredentialWithKind(r.Context(), bearer)
				if isMeshCred {
					if err != nil {
						http.Error(w, fmt.Sprintf("Forbidden: %v", err), http.StatusForbidden)
						return
					}
					if !fromLocalSocket(r) && fromBiscuit {
						if popErr := node.enforceSidecarHTTPSHWPoP(r, biscuitBytes); popErr != nil {
							http.Error(w, fmt.Sprintf("Forbidden: %v", popErr), http.StatusForbidden)
							return
						}
					}
					r = r.WithContext(WithCallerBiscuit(r.Context(), biscuitBytes))
					r.Header.Del(headerName)
				} else if headerName == api.HeaderMeshAuthentication || headerName == api.HeaderMeshBiscuit {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
			r.Header.Del(api.HeaderMeshAuthentication)
			r.Header.Del(api.HeaderMeshBiscuit)
			stripSidecarTokenFromAuthorization(r, token)
			next.ServeHTTP(w, r)
			return
		}

		if authHeader == "" {
			accepted := fmt.Sprintf("%q", api.HeaderMeshAuthentication)
			if allowAuthorizationFallback {
				accepted += ` or "Authorization"`
			}
			logger.Warnw("[SidecarAuth] Request rejected: missing authentication header", "method", r.Method, "path", r.URL.Path, "header", accepted)
			http.Error(w, fmt.Sprintf("Unauthorized: missing %s header, e.g. %q: \"Bearer <api-token>\"", accepted, api.HeaderMeshAuthentication), http.StatusUnauthorized)
			return
		}
		if !hasBearer {
			http.Error(w, fmt.Sprintf("Invalid %q header format, expected \"Bearer <api-token>\"", headerName), http.StatusUnauthorized)
			return
		}

		if headerName != api.HeaderMeshBiscuit && constantTimeEqual(bearer, token) {
			r.Header.Del(headerName)
			stripSidecarTokenFromAuthorization(r, token)
			next.ServeHTTP(w, r)
			return
		}

		biscuitBytes, isMeshCred, fromBiscuit, err := node.resolveCallerCredentialWithKind(r.Context(), bearer)
		if !isMeshCred || err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if fromBiscuit {
			if popErr := node.enforceSidecarHTTPSHWPoP(r, biscuitBytes); popErr != nil {
				http.Error(w, fmt.Sprintf("Forbidden: %v", popErr), http.StatusForbidden)
				return
			}
		}
		r = r.WithContext(WithCallerBiscuit(r.Context(), biscuitBytes))
		r.Header.Del(headerName)
		stripSidecarTokenFromAuthorization(r, token)
		next.ServeHTTP(w, r)
	})
}

// handleNodeOAuthToken implements the token endpoint (POST /oauth/token) on
// agentmesh-node. It accepts three grant shapes, all of which end in a Biscuit:
//
//   - RFC 8693 token exchange: subject_token is a Biscuit to attenuate or an
//     external JWT to exchange at the control plane.
//   - RFC 6749 client_credentials with RFC 7523 section 2.2 client
//     authentication: client_assertion is a JWT (for example a SPIFFE JWT-SVID,
//     draft-ietf-oauth-spiffe-client-auth) that is exchanged at the control
//     plane. This is the shape OAuth clients such as NVIDIA OpenShell token
//     grants and Keycloak-style workload clients send.
//   - RFC 7523 section 2.1 jwt-bearer authorization grant: assertion is a JWT
//     authorization grant, as produced by draft-ietf-oauth-identity-chaining.
//
// A client_assertion on any grant also authenticates the caller, so a token
// exchange without a subject_token narrows the assertion's own identity.
//
// requested_token_type=jwt asks for a border JWT for an egress:// resource.
// The node returns one only on a trusted transport (fromTrustedTransport).
func handleNodeOAuthToken(node *AgentMeshNode, sidecarToken string, w http.ResponseWriter, r *http.Request) {
	handleNodeOAuthTokenWithCustody(node, sidecarToken, false, w, r)
}

func handleNodeOAuthTokenWithCustody(node *AgentMeshNode, sidecarToken string, separateOperator bool, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNodeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}
	if node == nil {
		writeNodeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Node not initialized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", "Failed to parse form body")
		return
	}

	clientAssertion, hasClientAssertion, caErr := clientAssertionFromForm(r.Form)
	if caErr != nil {
		writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", caErr.Error())
		return
	}

	subjectToken := strings.TrimSpace(r.FormValue("subject_token"))
	subjectTokenType := strings.TrimSpace(r.FormValue("subject_token_type"))
	// A rejected subject is invalid_grant, unless the subject is the client
	// assertion itself, which makes it a client authentication failure.
	subjectRejected := func(err error) {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
	}
	switch grantType := r.FormValue("grant_type"); grantType {
	case api.GrantTypeTokenExchange:
	case api.GrantTypeClientCredentials:
		if !hasClientAssertion {
			writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client_credentials requires a JWT client_assertion (RFC 7523 section 2.2)")
			return
		}
		subjectToken = clientAssertion
		subjectTokenType = api.TokenTypeJWT
		subjectRejected = func(err error) {
			writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		}
	case api.GrantTypeJWTBearer:
		assertion := strings.TrimSpace(r.FormValue("assertion"))
		if !isLikelyJWT(assertion) {
			writeNodeOAuthError(w, http.StatusBadRequest, "invalid_grant", "assertion must be a JWT (RFC 7523 section 2.1)")
			return
		}
		subjectToken = assertion
		subjectTokenType = api.TokenTypeJWT
	default:
		writeNodeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Supported grant types: "+strings.Join(nodeOAuthGrantTypes, ", "))
		return
	}

	requestedTokenType := strings.TrimSpace(r.FormValue("requested_token_type"))
	resources := r.Form["resource"]
	scope := strings.TrimSpace(r.FormValue("scope"))
	options := strings.TrimSpace(r.FormValue("options"))
	sealParam := strings.TrimSpace(r.FormValue("seal"))
	audience := strings.TrimSpace(r.FormValue("audience"))
	seal := sealParam == "true" || sealParam == "1"

	// A border JWT is a bearer credential for an egress destination: its
	// holder can exchange it at the cloud provider. An application on the
	// same host can send this request too, and only the transport tells it
	// from the gateway. Refuse before any exchange with the control plane.
	if requestedTokenType == api.TokenTypeJWT && !fromTrustedTransport(r) {
		logger.Warnw("[OAuth] Border JWT refused", "resources", truncateForLog(strings.Join(resources, ",")), "reason", borderJWTTransportRule)
		writeNodeOAuthError(w, http.StatusForbidden, "access_denied", borderJWTTransportRule)
		return
	}

	tar, err := api.BuildTARFromOAuthParams("oauth-task", options, resources, scope, nil)
	if err != nil {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	var localDomainID uint64
	hasLocalDomain := false
	var localFloor *identity.TaintFloor
	if attr, ok := CallerAttributionFromContext(r.Context()); ok && attr.TaintDomainID != 0 {
		localDomainID = attr.TaintDomainID
		hasLocalDomain = true
		localFloor = node.taintCtrl.Floor(localDomainID)
	}
	if seal && localFloor != nil {
		writeNodeOAuthError(w, http.StatusForbidden, "access_denied", "Cannot seal a Biscuit minted from a tainted workload domain")
		return
	}

	var payloadSHA256 []byte
	if pHex := strings.TrimSpace(r.FormValue("payload_sha256")); pHex != "" {
		dec, dErr := hex.DecodeString(pHex)
		if dErr != nil || len(dec) != sha256.Size {
			writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", "payload_sha256 must be a 64-character hex SHA-256 digest")
			return
		}
		payloadSHA256 = dec
	}

	var baseBiscuit []byte
	var expiresAt time.Time
	tarAppliedByCP := false

	egressSvcType, egressSvcName := "", ""
	if requestedTokenType == api.TokenTypeJWT {
		for _, res := range resources {
			if strings.HasPrefix(strings.ToLower(res), api.EgressServicePrefix) {
				egressSvcType = api.ServiceTypeStringEgress
				egressSvcName = api.NormalizeMeshHost(res[len(api.EgressServicePrefix):])
				break
			}
		}
	}

	if subjectToken != "" && subjectToken != "self" {
		if rawBiscuit, bErr := decodeBiscuitTokenWithOptions(subjectToken, node.inboundVerifyOptions()); bErr == nil {
			claims, vErr := node.verifyLocalCallerBiscuit(rawBiscuit)
			if vErr != nil {
				writeNodeOAuthError(w, http.StatusBadRequest, "invalid_grant", vErr.Error())
				return
			}
			if !fromLocalSocket(r) {
				if popErr := node.enforceSidecarHTTPSHWPoPWithService(r, rawBiscuit, egressSvcType, egressSvcName); popErr != nil {
					writeNodeOAuthError(w, http.StatusForbidden, "invalid_grant", popErr.Error())
					return
				}
			}
			baseBiscuit = rawBiscuit
			expiresAt = claims.Expiration
		} else if subjectTokenType == api.TokenTypeBiscuit {
			writeNodeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token is not a valid Biscuit")
			return
		} else {
			// External JWT: exchange at the Control Plane. Never bypass the
			// caller's local enclave taint floor with an early untainted return.
			exchangeSeal := seal && requestedTokenType != api.TokenTypeJWT && localFloor == nil
			resp, exErr := node.ExchangeSubjectJWT(r.Context(), subjectToken, subjectTokenType, tar, exchangeSeal)
			if exErr != nil {
				subjectRejected(exErr)
				return
			}
			baseBiscuit = resp.GetBiscuitToken()
			tarAppliedByCP = true
			if resp.GetExpireTime().IsValid() {
				expiresAt = resp.GetExpireTime().AsTime()
			}
			if requestedTokenType != api.TokenTypeJWT && localFloor == nil {
				expIn := int64(300)
				if !expiresAt.IsZero() {
					expIn = int64(time.Until(expiresAt).Seconds())
					if expIn <= 0 {
						expIn = 1
					}
				}
				writeNodeOAuthTokenResponse(w, base64.StdEncoding.EncodeToString(baseBiscuit), api.TokenTypeBiscuit, expIn, scope)
				return
			}
		}
	} else {
		// No subject_token (or "self"): authenticate caller via a client
		// assertion or the sidecar gate, and use the caller's Biscuit if
		// provided, or the node's own Biscuit (preserving per-domain taint).
		var callerBiscuit []byte
		if hasClientAssertion {
			resp, exErr := node.ExchangeSubjectJWT(r.Context(), clientAssertion, api.TokenTypeJWT, nil, false)
			if exErr != nil {
				writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", exErr.Error())
				return
			}
			callerBiscuit = resp.GetBiscuitToken()
		} else {
			var ok bool
			callerBiscuit, ok = authenticateSidecarCaller(node, sidecarToken, r)
			if !ok {
				writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Sidecar authentication, client_assertion, or subject_token required")
				return
			}
		}
		if len(callerBiscuit) > 0 {
			if !fromLocalSocket(r) {
				if popErr := node.enforceSidecarHTTPSHWPoPWithService(r, callerBiscuit, egressSvcType, egressSvcName); popErr != nil {
					writeNodeOAuthError(w, http.StatusForbidden, "invalid_grant", popErr.Error())
					return
				}
			}
			baseBiscuit = callerBiscuit
		} else {
			if separateOperator && !fromOperatorSocket(r) && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) {
				writeNodeOAuthError(w, http.StatusForbidden, "access_denied", "Operator custody socket or verified mTLS required to mint tokens from standing node identity")
				return
			}
			rawNode := node.GetIdentity()
			if len(rawNode) == 0 {
				writeNodeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Node has no identity biscuit")
				return
			}
			if hasLocalDomain {
				if err := node.taintCtrl.EnsureWorkingBiscuit(localDomainID, rawNode, node.inboundVerifyOptions()); err != nil {
					writeNodeOAuthError(w, http.StatusForbidden, "access_denied", fmt.Sprintf("Failed to load enclave working biscuit: %v", err))
					return
				}
				baseBiscuit = node.taintCtrl.WorkingBiscuitCopy(localDomainID)
			} else {
				baseBiscuit = rawNode
			}
		}
		if len(baseBiscuit) == 0 {
			writeNodeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Node has no identity biscuit")
			return
		}
		if claims, vErr := node.VerifyLocalBiscuit(baseBiscuit); vErr == nil {
			expiresAt = claims.Expiration
		}
	}

	if tar != nil && !tarAppliedByCP {
		if tar.GetExpireTime().IsValid() && (expiresAt.IsZero() || tar.GetExpireTime().AsTime().Before(expiresAt)) {
			expiresAt = tar.GetExpireTime().AsTime()
		}
		baseBiscuit, err = identity.AttenuateBiscuitWithOptions(rand.Reader, baseBiscuit, tar, node.inboundVerifyOptions())
		if err != nil {
			writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("Failed to attenuate biscuit: %v", err))
			return
		}
	}

	// If the caller explicitly requested an outbound border JWT for an egress resource:
	if requestedTokenType == api.TokenTypeJWT {
		if seal {
			baseBiscuit, err = identity.SealBiscuit(baseBiscuit)
			if err != nil {
				writeNodeOAuthError(w, http.StatusInternalServerError, "server_error", fmt.Sprintf("Failed to seal biscuit: %v", err))
				return
			}
		}
		dest := ""
		for _, res := range resources {
			if strings.HasPrefix(strings.ToLower(res), api.EgressServicePrefix) {
				dest = res[len(api.EgressServicePrefix):]
				break
			}
		}
		if dest == "" {
			writeNodeOAuthError(w, http.StatusBadRequest, "invalid_target", "requested_token_type=jwt requires an egress://<destination> resource")
			return
		}
		stsResp, stsErr := node.MintBorderJWTWithPayload(r.Context(), baseBiscuit, dest, audience, payloadSHA256)
		if stsErr != nil {
			writeNodeOAuthError(w, http.StatusForbidden, "access_denied", stsErr.Error())
			return
		}
		expIn := int64(300)
		if stsResp.GetExpireTime().IsValid() {
			expIn = int64(time.Until(stsResp.GetExpireTime().AsTime()).Seconds())
			if expIn <= 0 {
				expIn = 1
			}
		}
		writeNodeOAuthTokenResponse(w, stsResp.GetJwt(), api.TokenTypeJWT, expIn, scope)
		return
	}

	// Returning a Biscuit to a tainted local workload MUST cryptographically
	// stamp the enclave taint floor onto the returned Biscuit (failing closed
	// if baseBiscuit was already sealed so the floor cannot be appended).
	if hasLocalDomain && localFloor != nil {
		baseBiscuit, err = stampTaintFloorOnBiscuit(baseBiscuit, localFloor, node.inboundVerifyOptions())
		if err != nil {
			writeNodeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
			return
		}
	}
	if seal {
		baseBiscuit, err = identity.SealBiscuit(baseBiscuit)
		if err != nil {
			writeNodeOAuthError(w, http.StatusInternalServerError, "server_error", fmt.Sprintf("Failed to seal biscuit: %v", err))
			return
		}
	}

	expIn := int64(300)
	if !expiresAt.IsZero() {
		expIn = int64(time.Until(expiresAt).Seconds())
		if expIn <= 0 {
			expIn = 1
		}
	}
	writeNodeOAuthTokenResponse(w, base64.StdEncoding.EncodeToString(baseBiscuit), api.TokenTypeBiscuit, expIn, scope)
}

func authenticateSidecarCaller(node *AgentMeshNode, sidecarToken string, r *http.Request) ([]byte, bool) {
	for _, hdr := range []string{api.HeaderMeshAuthentication, "Authorization"} {
		val := r.Header.Get(hdr)
		if val == "" {
			continue
		}
		parts := strings.SplitN(val, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			continue
		}
		bearer := strings.TrimSpace(parts[1])
		if sidecarToken != "" && constantTimeEqual(bearer, sidecarToken) {
			return nil, true
		}
		if node != nil {
			biscuitBytes, isMeshCred, err := node.resolveCallerCredential(r.Context(), bearer)
			if isMeshCred {
				if err != nil {
					logger.Warnw("Sidecar caller rejected: invalid mesh credential", "header", hdr, "reason", err.Error())
					return nil, false
				}
				return biscuitBytes, true
			}
		}
	}
	if fromLocalSocket(r) || sidecarToken == "" {
		return nil, true
	}
	return nil, false
}

// handleNodeOAuthRevoke implements RFC 7009 Token Revocation (POST /oauth/revoke)
// on agentmesh-node. It caches the revocation ID of the Biscuit's last block, so
// the token and its attenuated children are rejected and its parent is not.
func handleNodeOAuthRevoke(node *AgentMeshNode, sidecarToken string, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNodeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}
	if node == nil {
		writeNodeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Node not initialized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", "Failed to parse form body")
		return
	}
	tokenStr := strings.TrimSpace(r.FormValue("token"))
	if tokenStr == "" {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", "token parameter is required")
		return
	}

	rawBiscuit, err := decodeBiscuitTokenWithOptions(tokenStr, node.inboundVerifyOptions())
	if err != nil {
		// Per RFC 7009 Section 2.2, invalid tokens still return 200 OK if the
		// client is authenticated, or 400 if unrecognizable and unauthenticated.
		if _, ok := authenticateSidecarCaller(node, sidecarToken, r); ok {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid biscuit token")
		return
	}

	// Verify signature against trusted Control Plane keys before accepting an
	// unauthenticated revocation so arbitrary bytes cannot pollute the cache.
	expiry := time.Now().Add(24 * time.Hour)
	if claims, vErr := node.VerifyLocalBiscuit(rawBiscuit); vErr == nil {
		if !claims.Expiration.IsZero() {
			expiry = claims.Expiration
		}
		isSealed := false
		if b, _, uErr := identity.UnmarshalInbound(rawBiscuit); uErr == nil {
			if _, sErr := b.Seal(rand.Reader); sErr != nil && strings.Contains(sErr.Error(), "already sealed") {
				isSealed = true
			}
		}
		isRouter := slices.Contains(claims.Roles, api.RoleRouter)
		isForeignStanding := false
		if len(claims.TaskRules) == 0 {
			localPID, pErr := node.localPeerID()
			if pErr != nil || localPID == "" || claims.ClientPeerID != localPID.String() {
				isForeignStanding = true
			}
		}
		if isSealed || isRouter || isForeignStanding {
			if _, ok := authenticateSidecarCaller(node, sidecarToken, r); !ok {
				writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_client", "caller authentication required to revoke this token")
				return
			}
		}
	} else if _, ok := authenticateSidecarCaller(node, sidecarToken, r); !ok {
		// Allow revoking an already-revoked token idempotently if its signature is valid.
		b, _, uErr := identity.UnmarshalInbound(rawBiscuit)
		if uErr != nil || !node.IsBiscuitRevoked(b) {
			writeNodeOAuthError(w, http.StatusUnauthorized, "invalid_token", vErr.Error())
			return
		}
	}

	if _, err := node.RevokeBiscuitToken(rawBiscuit, expiry); err != nil {
		writeNodeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

// nodeOAuthGrantTypes and nodeOAuthClientAuthMethods are what the node's token
// endpoint accepts and advertises (RFC 8414 and draft-ietf-oauth-spiffe-client-auth
// section 4).
var (
	nodeOAuthGrantTypes = []string{
		api.GrantTypeTokenExchange,
		api.GrantTypeClientCredentials,
		api.GrantTypeJWTBearer,
	}
	nodeOAuthClientAuthMethods = []string{"none", "private_key_jwt", "spiffe_jwt"}
)

// clientAssertionFromForm reads an RFC 7523 section 2.2 client assertion from
// the token request. It returns (assertion, true, nil) for a well-formed JWT
// assertion, (_, false, nil) when the request carries none, and an error when
// the assertion or its type is unusable.
func clientAssertionFromForm(form url.Values) (string, bool, error) {
	assertion := strings.TrimSpace(form.Get("client_assertion"))
	assertionType := strings.TrimSpace(form.Get("client_assertion_type"))
	if assertion == "" && assertionType == "" {
		return "", false, nil
	}
	if assertion == "" {
		return "", false, errors.New("client_assertion is required with client_assertion_type")
	}
	if assertionType == "" {
		return "", false, errors.New("client_assertion_type is required with client_assertion")
	}
	switch assertionType {
	case api.ClientAssertionTypeJWTBearer, api.ClientAssertionTypeJWTSPIFFE:
	default:
		return "", false, fmt.Errorf("unsupported client_assertion_type %q; use %s or %s", assertionType, api.ClientAssertionTypeJWTBearer, api.ClientAssertionTypeJWTSPIFFE)
	}
	if !isLikelyJWT(assertion) {
		return "", false, errors.New("client_assertion must be a JWT")
	}
	return assertion, true, nil
}

// nodeBaseURL is the origin a caller reached this node on, for self-referencing
// metadata documents.
func nodeBaseURL(node *AgentMeshNode, r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" && node != nil && node.BoundHTTPAddr != "" {
		host = node.BoundHTTPAddr
	}
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

// handleOAuthProtectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata
// (GET /.well-known/oauth-protected-resource).
func handleOAuthProtectedResource(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var authServers []string
	if node != nil {
		if cpURL, err := node.controlPlaneURL(); err == nil && cpURL != "" {
			authServers = append(authServers, cpURL)
		}
	}
	meta := api.OAuthProtectedResourceMetadata{
		Resource:               nodeBaseURL(node, r) + "/mcp",
		AuthorizationServers:   authServers,
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{"mcp", "inference", "egress", "a2a", "acp"},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

// handleOAuthAuthorizationServer serves RFC 8414 Authorization Server Metadata
// (GET /.well-known/oauth-authorization-server) for the node's own token
// endpoint. The node issues Biscuits only; interactive authorization lives on
// the control plane, which the protected resource metadata points at.
func handleOAuthAuthorizationServer(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := nodeBaseURL(node, r)
	meta := api.OAuthAuthorizationServerMetadata{
		Issuer:                                 issuer,
		TokenEndpoint:                          issuer + "/oauth/token",
		RevocationEndpoint:                     issuer + "/oauth/revoke",
		ResponseTypesSupported:                 []string{},
		GrantTypesSupported:                    nodeOAuthGrantTypes,
		TokenEndpointAuthMethodsSupported:      nodeOAuthClientAuthMethods,
		RevocationEndpointAuthMethodsSupported: nodeOAuthClientAuthMethods,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

func writeNodeOAuthTokenResponse(w http.ResponseWriter, accessToken, issuedTokenType string, expiresIn int64, scope string) {
	resp := map[string]any{
		"access_token":      accessToken,
		"issued_token_type": issuedTokenType,
		"token_type":        "Bearer",
		"expires_in":        expiresIn,
	}
	if scope != "" {
		resp["scope"] = scope
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeNodeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": description,
	})
}
