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

package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
)

// DecodeBase64Biscuit decodes a standard or URL-safe base64 encoded Biscuit,
// with or without '=' padding (including canonical padded base64url emitted by
// biscuit-auth / biscuit CLI).
func DecodeBase64Biscuit(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, fmt.Errorf("empty biscuit token")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(encoded); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 biscuit token")
}

// TargetFactsFromBiscuit queries api.TargetFactRules on a provider's own
// verified Biscuit to produce the target_fact(type, val) facts injected when
// evaluating BaselineTargetCheck against a caller.
func TargetFactsFromBiscuit(b *biscuit.Biscuit, trustedKeys []ed25519.PublicKey, timeout time.Duration) ([]biscuit.Fact, error) {
	var auth biscuit.Authorizer
	var lastErr error
	for _, pub := range trustedKeys {
		candidate, err := newAuthorizer(b, pub, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		candidate.AddPolicy(api.AllowIfTruePolicy)
		if err := candidate.Authorize(); err == nil {
			auth = candidate
			break
		} else {
			lastErr = err
		}
	}
	if auth == nil {
		return nil, fmt.Errorf("provider biscuit verification failed: %w", lastErr)
	}
	var out []biscuit.Fact
	for _, rule := range api.TargetFactRules {
		if factSet, err := auth.Query(rule); err == nil {
			for _, fact := range factSet {
				out = append(out, fact)
			}
		}
	}
	return out, nil
}

// TargetFactsFromBiscuitWithScope verifies a provider's own Biscuit via
// VerifyBiscuitWithScopeAuthorizer (supporting local-dev legacy keys, external KMS/HSM or BFT threshold
// Tier-0 Ed25519/P-256 roots, and Tier-1 intermediate issuer certs) and
// extracts its target_fact(type, val) facts.
func TargetFactsFromBiscuitWithScope(raw []byte, timeout time.Duration, opts ScopedVerifyOptions) ([]biscuit.Fact, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("provider biscuit verification failed: empty biscuit")
	}
	if len(raw) > maxTier1BiscuitBytes {
		return nil, fmt.Errorf("provider biscuit verification failed: size %d exceeds maximum %d bytes", len(raw), maxTier1BiscuitBytes)
	}
	if !opts.RequireStrictRootKeyID && len(opts.TrustedTier0) == 0 {
		parsed, err := UnmarshalInboundWithOptions(raw, opts.Inbound)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal node identity: %w", err)
		}
		if parsed.Biscuit.RootKeyID() == nil {
			return TargetFactsFromBiscuit(parsed.Biscuit, opts.TrustedLegacy, timeout)
		}
	}
	_, auth, _, _, _, _, err := VerifyBiscuitWithScopeAuthorizer(raw, "", timeout, opts)
	if err != nil {
		return nil, fmt.Errorf("provider biscuit verification failed: %w", err)
	}
	var out []biscuit.Fact
	for _, rule := range api.TargetFactRules {
		factSet, qErr := auth.Query(rule)
		if qErr != nil {
			return nil, fmt.Errorf("failed to query target facts: %w", qErr)
		}
		for _, fact := range factSet {
			out = append(out, fact)
		}
	}
	return out, nil
}

// IngressEvalParams configures Datalog + TAR + ServiceIngress.allow evaluation
// for an external HTTP ingress request in INGRESS_AUTH_MODE_EDGE. Method and
// Path are present on every ingress request (it is HTTP); the credential is a
// bearer over HTTPS, so there is no connection peer to bind it to.
type IngressEvalParams struct {
	ServiceType          string
	ServiceName          string
	Method               string
	Path                 string
	MCPTool              string
	AllowMCPStreamInit   bool
	TargetFacts          []biscuit.Fact
	MeshPolicyRules      []biscuit.Rule
	LocalPolicies        []biscuit.Policy
	LocalChecks          []biscuit.Check
	LocalRules           []biscuit.Rule
	Allow                []string
	RequireTaskScope     bool
	MaxTaskTTL           time.Duration
	Timeout              time.Duration
	AuditorTierFloorRank int64
	RequireHWPoP         bool
	HWPoPPreCheckOnly    bool
	HWPoPTarget          string
	HWPoPNonceCache      *HWPoPNonceCache
	TargetFlowRoles      []api.FlowRole
	TargetScope          string
	PayloadSHA256        []byte
	DeclassifyNonceCache *HWPoPNonceCache
	Now                  time.Time
}

func (p IngressEvalParams) meshRequest() MeshRequest {
	return MeshRequest{
		ServiceType:          p.ServiceType,
		ServiceName:          p.ServiceName,
		HasHTTP:              p.Method != "",
		Method:               p.Method,
		Path:                 p.Path,
		MCPTool:              p.MCPTool,
		AllowMCPStreamInit:   p.AllowMCPStreamInit,
		AuditorTierFloorRank: p.AuditorTierFloorRank,
		RequireHWPoP:         p.RequireHWPoP,
		HWPoPPreCheckOnly:    p.HWPoPPreCheckOnly,
		HWPoPTarget:          p.HWPoPTarget,
		HWPoPNonceCache:      p.HWPoPNonceCache,
		Now:                  p.Now,
	}
}

func (p IngressEvalParams) meshPolicy() MeshPolicy {
	return MeshPolicy{
		TargetFacts:   p.TargetFacts,
		LocalPolicies: p.LocalPolicies,
		LocalChecks:   p.LocalChecks,
		LocalRules:    p.LocalRules,
		MeshRules:     p.MeshPolicyRules,
	}
}

// IngressCallerResult describes an authorized external ingress caller.
type IngressCallerResult struct {
	Principal       string
	Roles           []string
	Labels          map[string]string
	Claims          map[string][]string
	TaskName        string
	ActorNodeID     string
	IdentityFacts   map[string][]string
	EffectiveHWRank int64
	EffectiveHWTier api.HardwareTier
	HWFamily        string
}

func runIngressAuthorizer(authorizer biscuit.Authorizer, p IngressEvalParams, parsed *ParsedInboundBiscuit) ([]string, error) {
	req := p.meshRequest()
	req.ParsedInbound = parsed
	if err := AuthorizeMeshRequest(authorizer, req, p.meshPolicy()); err != nil {
		return nil, err
	}

	var roles []string
	if facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_roles", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	}); err == nil {
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					roles = append(roles, string(s))
				}
			}
		}
		sort.Strings(roles)
	}
	return roles, nil
}

// ValidateIngressCallerPreDial checks the caller's verified Biscuit claims,
// TAR attenuation chain, and ServiceIngress.allow ACL locally before opening a
// network connection or /mesh/auth handshake to the serving provider.
func ValidateIngressCallerPreDial(claims *VerifiedBiscuitClaims, p IngressEvalParams) (map[string][]string, error) {
	if claims == nil || claims.Biscuit == nil {
		return nil, fmt.Errorf("missing verified biscuit claims")
	}
	if slices.Contains(claims.Roles, api.RoleRouter) {
		return nil, fmt.Errorf("router biscuits cannot be used as HTTP edge bearer tokens")
	}
	if claims.NodePeerID != "" && len(claims.TaskRules) == 0 {
		return nil, fmt.Errorf("unattenuated transport member biscuits cannot be used as HTTP edge bearer tokens; exchange at /oauth/token")
	}
	if (p.RequireTaskScope || p.MaxTaskTTL > 0) && len(claims.TaskRules) == 0 {
		return nil, fmt.Errorf("task-scoped credential (tar_block) is required")
	}
	evalNow := p.Now
	if evalNow.IsZero() {
		evalNow = time.Now()
	}
	if p.MaxTaskTTL > 0 {
		if claims.Expiration.IsZero() {
			return nil, fmt.Errorf("credential expiration is required when max_task_ttl is configured")
		}
		if remaining := claims.Expiration.Sub(evalNow); remaining > p.MaxTaskTTL {
			return nil, fmt.Errorf("credential remaining lifetime %s exceeds max_task_ttl %s", remaining.Round(time.Second), p.MaxTaskTTL)
		}
	}
	if len(claims.TaskRules) > 0 {
		if err := api.EvaluateTaskRules(claims.TaskRules, p.meshRequest().TaskRequest(), evalNow); err != nil {
			return nil, err
		}
	}
	idMap := claims.IdentityClaimsMap()
	if !api.MatchIngressAllow(p.Allow, idMap) {
		return nil, fmt.Errorf("caller does not satisfy service ingress allow list")
	}
	return idMap, nil
}

// AuthorizeIngressDelegatedBiscuit authorizes a verified Delegated Session
// Biscuit or task-attenuated Task Biscuit (minted via RFC 8693 /oauth/token,
// POST /token/exchange, or SDK task attenuation) against mesh Datalog policy,
// local node attenuation, TAR blocks, and ServiceIngress.allow. Unattenuated
// standing member/router transport Biscuits are rejected.
func AuthorizeIngressDelegatedBiscuit(claims *VerifiedBiscuitClaims, p IngressEvalParams) (*IngressCallerResult, error) {
	idMap, err := ValidateIngressCallerPreDial(claims, p)
	if err != nil {
		return nil, err
	}

	authorizer, err := claims.NewAuthorizer(p.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to create biscuit authorizer: %w", err)
	}
	roles, err := runIngressAuthorizer(authorizer, p, claims.Parsed)
	if err != nil {
		return nil, err
	}
	// Enforce chronological runtime tainting and P-256 tp_declassify on
	// external HTTP ingress (/mesh/ingress/1.0.0) using the root-verified
	// authorizer (never allowing tainted Biscuits to bypass via edge ingress).
	if claims.Parsed != nil && (len(claims.Parsed.TaskRules) > 0 || len(claims.Parsed.ThirdPartyBlocks) > 0) {
		targetScope := p.TargetScope
		if targetScope == "" && p.ServiceType != "" && p.ServiceName != "" {
			targetScope = api.CanonicalServiceKey(p.ServiceType + "://" + p.ServiceName)
		}
		if _, tErr := EvaluateTaskAndTaintChain(claims.Parsed, TaintEvaluationRequest{
			TaskRequest:          p.meshRequest().TaskRequest(),
			TargetFlowRoles:      p.TargetFlowRoles,
			TargetScope:          targetScope,
			PayloadSHA256:        p.PayloadSHA256,
			DeclassifyNonceCache: p.DeclassifyNonceCache,
			PreCheckOnly:         p.HWPoPPreCheckOnly,
			Authorizer:           authorizer,
			Now:                  p.Now,
		}); tErr != nil {
			return nil, tErr
		}
	}

	actorNodeID := claims.ActorNodePeerID
	if actorNodeID == "" {
		actorNodeID = claims.NodePeerID
	}

	var labels map[string]string
	if len(claims.Labels) > 0 {
		labels = make(map[string]string, len(claims.Labels))
		for k, v := range claims.Labels {
			labels[k] = v
		}
	}

	var attestedClaims map[string][]string
	if len(claims.Claims) > 0 {
		attestedClaims = make(map[string][]string, len(claims.Claims))
		for k, v := range claims.Claims {
			attestedClaims[k] = append([]string(nil), v...)
		}
	}

	effRank := claims.EffectiveHWRank
	if p.AuditorTierFloorRank > effRank {
		effRank = p.AuditorTierFloorRank
	}
	effTier, tErr := api.HardwareTierFromRank(effRank)
	if tErr != nil {
		effTier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
		effRank = api.HardwareRankSoftwareOnly
	}

	return &IngressCallerResult{
		Principal:       claims.Principal(),
		Roles:           roles,
		Labels:          labels,
		Claims:          attestedClaims,
		TaskName:        claims.InnermostTaskName(),
		ActorNodeID:     actorNodeID,
		IdentityFacts:   idMap,
		EffectiveHWRank: effRank,
		EffectiveHWTier: effTier,
		HWFamily:        claims.HWFamily,
	}, nil
}
