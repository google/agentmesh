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
	"fmt"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
)

// MeshRequest is what a policy enforcement point knows about one request,
// whichever path it arrived on: a mesh stream from another member, the
// node's own sidecar, router external ingress, or the control plane's
// /sts/token. Every PEP turns its request into one of these and hands it to
// AuthorizeMeshRequest, so the facts and checks a credential is evaluated
// against are decided in one place and a rule added for one path reaches
// the others. The fields a path does not have stay at their zero value, and
// the zero value always means "not present", never "unrestricted".
type MeshRequest struct {
	// ServiceType and ServiceName are the service() fact: the service the
	// request targets, or (api.SystemNamespace, <protocol>) for a bare stream
	// that names no service.
	ServiceType string
	ServiceName string

	// HasHTTP reports whether Method and Path were carried on the wire. They
	// become method() and path() only then, so a grant narrowed to methods
	// and paths (PolicyRole.http) has nothing to match on a bare stream and
	// fails closed.
	HasHTTP bool
	Method  string
	Path    string

	// HasEgress reports whether the request is an egress call to
	// EgressHost:EgressPort, which become host() and port().
	HasEgress  bool
	EgressHost string
	EgressPort int64

	// Unrestricted adds target_unrestricted: the caller is this node's own
	// sidecar, or the verifier has no provider identity to match target
	// grants against (the control plane minting a border JWT).
	Unrestricted bool

	// ConnectionPeer, when set, is the libp2p peer the credential arrived
	// from: connection_peer_id() and BaselineReplayCheck then bind
	// client_peer_id to it, so an exfiltrated token cannot be replayed from
	// another peer. It stays empty for a bearer presented over HTTPS at the
	// border, where there is no libp2p connection to bind to
	// (security-architecture, section 5.2).
	ConnectionPeer peer.ID

	// MCPTool and AllowMCPStreamInit describe the MCP call for
	// TaskAuthorizationRule evaluation (TaskRequest).
	MCPTool            string
	AllowMCPStreamInit bool

	// AuditorTierFloorRank, when positive (10/20/30/40), injects a dynamic
	// hardware-tier downgrade floor from MeshEvent_HW_TIER_DOWNGRADED.
	AuditorTierFloorRank int64

	// RequireHWPoP mandates a verified hardware-signed tp_hw_pop third-party
	// block on HTTPS/bearer paths (ConnectionPeer == ""). Policy roles with
	// require_hw_pop_on_https or min_hw_tier <= HARDWARE_TIER_3_HW_ROOTED_HOST
	// also trigger this check automatically via require_hw_pop(true).
	RequireHWPoP      bool
	HWPoPPreCheckOnly bool
	HWPoPTarget       string
	HWPoPNonceCache   *HWPoPNonceCache
	ParsedInbound     *ParsedInboundBiscuit
	Now               time.Time
}

// MeshPolicy is what the enforcement point adds to every evaluation on top
// of the credential: the provider's own target facts, its local attenuation,
// and the rules the control plane rendered from the mesh policy.
type MeshPolicy struct {
	// TargetFacts are target_fact(type, value) facts from the provider's own
	// credential (TargetFactsFromBiscuit); BaselineTargetCheck is always
	// added, so a caller whose grant names a target the provider does not
	// carry is refused, and so is every caller when the provider has none.
	TargetFacts []biscuit.Fact
	// LocalPolicies, LocalChecks and LocalRules are the enforcement point's
	// own attenuation (agentmesh-node.yaml, or a PEP's static rules).
	LocalPolicies []biscuit.Policy
	LocalChecks   []biscuit.Check
	LocalRules    []biscuit.Rule
	// MeshRules are PolicyConfigGetResponse.datalog_rules as parsed.
	MeshRules []biscuit.Rule
}

func queryHardwareTierRank(authorizer biscuit.Authorizer, factName string) (rank int64, present bool, err error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_hwt", IDs: []biscuit.Term{biscuit.Variable("r"), biscuit.Variable("n")}},
		Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("r"), biscuit.Variable("n")}}},
	})
	if err != nil {
		return api.HardwareRankSoftwareOnly, false, fmt.Errorf("query %s facts: %w", factName, err)
	}
	if len(facts) == 0 {
		return api.HardwareRankSoftwareOnly, false, nil
	}
	// Fail closed to the weakest (maximum) rank if multiple facts appear.
	worst := int64(-1)
	for _, f := range facts {
		if len(f.IDs) != 2 {
			return api.HardwareRankSoftwareOnly, false, fmt.Errorf("malformed %s fact arity %d", factName, len(f.IDs))
		}
		rTerm, okR := f.IDs[0].(biscuit.Integer)
		nTerm, okN := f.IDs[1].(biscuit.String)
		if !okR || !okN {
			return api.HardwareRankSoftwareOnly, false, fmt.Errorf("malformed %s fact term types", factName)
		}
		t, tErr := api.HardwareTierFromRank(int64(rTerm))
		if tErr != nil || api.HardwareTierName(t) != string(nTerm) {
			return api.HardwareRankSoftwareOnly, false, fmt.Errorf("inconsistent %s(%d, %q)", factName, int64(rTerm), string(nTerm))
		}
		if int64(rTerm) > worst {
			worst = int64(rTerm)
		}
	}
	if worst < 0 {
		return api.HardwareRankSoftwareOnly, false, nil
	}
	return worst, true, nil
}

func queryHardwareCapMask(authorizer biscuit.Authorizer, factName string) (uint64, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_hwc", IDs: []biscuit.Term{biscuit.Variable("c")}},
		Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("c")}}},
	})
	if err != nil {
		return 0, fmt.Errorf("query %s facts: %w", factName, err)
	}
	var mask uint64
	for _, f := range facts {
		if len(f.IDs) != 1 {
			continue
		}
		if s, ok := f.IDs[0].(biscuit.String); ok {
			if bit, bErr := api.HardwareCapBitFromName(string(s)); bErr == nil {
				mask |= bit
			}
		}
	}
	return mask, nil
}

func injectHardwareAuthorizerContext(authorizer biscuit.Authorizer, auditorTierFloorRank int64) error {
	if auditorTierFloorRank < 0 {
		auditorTierFloorRank = 0
	}
	if auditorTierFloorRank > 0 {
		if _, err := api.HardwareTierFromRank(auditorTierFloorRank); err != nil {
			auditorTierFloorRank = api.HardwareRankSoftwareOnly
		}
	}

	nodeFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_hn", IDs: []biscuit.Term{biscuit.Variable("n")}},
		Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.Variable("n")}}},
	})
	if err != nil {
		return fmt.Errorf("query node facts for hardware context: %w", err)
	}
	actorFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_ha", IDs: []biscuit.Term{biscuit.Variable("a")}},
		Body: []biscuit.Predicate{{Name: api.FactActorNode, IDs: []biscuit.Term{biscuit.Variable("a")}}},
	})
	if err != nil {
		return fmt.Errorf("query actor_node facts for hardware context: %w", err)
	}
	hasNode := len(nodeFacts) > 0
	hasActor := len(actorFacts) > 0 && !hasNode

	_, hasHWTier, hwErr := queryHardwareTierRank(authorizer, api.FactHWTier)
	if hwErr != nil {
		return hwErr
	}
	_, hasActorHWTier, actErr := queryHardwareTierRank(authorizer, api.FactActorHWTier)
	if actErr != nil {
		return actErr
	}
	hwCaps, capErr := queryHardwareCapMask(authorizer, api.FactHWCap)
	if capErr != nil {
		return capErr
	}
	actorCaps := hwCaps
	effCaps := hwCaps
	if hasActor {
		var aCapErr error
		actorCaps, aCapErr = queryHardwareCapMask(authorizer, api.FactActorHWCap)
		if aCapErr != nil {
			return aCapErr
		}
		effCaps = hwCaps & actorCaps
	}

	authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactAuditorTierFloor,
		IDs:  []biscuit.Term{biscuit.Integer(auditorTierFloorRank)},
	}})
	authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactEffectiveHWCapsMask,
		IDs:  []biscuit.Term{biscuit.Integer(int64(effCaps))},
	}})
	authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactEffectiveActorHWCapsMask,
		IDs:  []biscuit.Term{biscuit.Integer(int64(actorCaps))},
	}})

	switch {
	case hasNode:
		if !hasHWTier {
			authorizer.AddFact(api.MarkerFact(api.FactHWTierMissing))
			authorizer.AddFact(api.MarkerFact(api.FactActorHWTierMissing))
		}
	case hasActor:
		if !hasHWTier || !hasActorHWTier {
			authorizer.AddFact(api.MarkerFact(api.FactHWTierMissing))
		}
		if !hasActorHWTier {
			authorizer.AddFact(api.MarkerFact(api.FactActorHWTierMissing))
		}
	default:
		authorizer.AddFact(api.MarkerFact(api.FactHWTierMissing))
		authorizer.AddFact(api.MarkerFact(api.FactActorHWTierMissing))
	}

	familyFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_hf", IDs: []biscuit.Term{biscuit.Variable("f")}},
		Body: []biscuit.Predicate{{Name: api.FactHWFamily, IDs: []biscuit.Term{biscuit.Variable("f")}}},
	})
	if err != nil {
		return fmt.Errorf("query %s facts for hardware context: %w", api.FactHWFamily, err)
	}
	if len(familyFacts) == 0 {
		authorizer.AddFact(api.MarkerFact(api.FactHWFamilyMissing))
	}
	tupleFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q_td", IDs: []biscuit.Term{biscuit.Variable("d")}},
		Body: []biscuit.Predicate{{Name: api.FactTupleDigest, IDs: []biscuit.Term{biscuit.Variable("d")}}},
	})
	if err != nil {
		return fmt.Errorf("query %s facts for hardware context: %w", api.FactTupleDigest, err)
	}
	if len(tupleFacts) == 0 {
		authorizer.AddFact(api.MarkerFact(api.FactHWTupleDigestMissing))
	}
	return nil
}

// AuthorizeMeshRequest loads req and pol into authorizer in the one order
// every enforcement point uses and runs it. The authorizer must already be
// built on the credential under the key that verified it; the caller
// checks revocation, bans and the authority-block binding before, and
// evaluates TaskAuthorizationRules (req.TaskRequest) after. It also refuses a
// credential whose expiration() fact is missing or not after the current
// time, which the Datalog check alone does not guarantee.
func AuthorizeMeshRequest(authorizer biscuit.Authorizer, req MeshRequest, pol MeshPolicy) error {
	if err := injectHardwareAuthorizerContext(authorizer, req.AuditorTierFloorRank); err != nil {
		return err
	}

	authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactService,
		IDs:  []biscuit.Term{biscuit.String(req.ServiceType), biscuit.String(req.ServiceName)},
	}})
	if req.HasHTTP {
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactMethod,
			IDs:  []biscuit.Term{biscuit.String(req.Method)},
		}})
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactPath,
			IDs:  []biscuit.Term{biscuit.String(req.Path)},
		}})
	}
	if req.HasEgress {
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactHost,
			IDs:  []biscuit.Term{biscuit.String(req.EgressHost)},
		}})
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactPort,
			IDs:  []biscuit.Term{biscuit.Integer(req.EgressPort)},
		}})
	}
	if req.Unrestricted {
		authorizer.AddFact(api.MarkerFact(api.FactTargetUnrestricted))
	}
	if req.ConnectionPeer != "" {
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactConnectionPeerID,
			IDs:  []biscuit.Term{biscuit.String(req.ConnectionPeer.String())},
		}})
		authorizer.AddCheck(api.BaselineReplayCheck)
	}

	evalNow := req.Now
	if evalNow.IsZero() {
		evalNow = time.Now()
	}
	EnforceExpirationAt(authorizer, evalNow)
	authorizer.AddCheck(api.BaselineHWPolicyCheck)

	for _, f := range pol.TargetFacts {
		authorizer.AddFact(f)
	}
	authorizer.AddCheck(api.BaselineTargetCheck)

	for _, p := range pol.LocalPolicies {
		authorizer.AddPolicy(p)
	}
	for _, c := range pol.LocalChecks {
		authorizer.AddCheck(c)
	}
	for _, r := range pol.LocalRules {
		authorizer.AddRule(r)
	}

	for _, p := range api.BaselinePolicies {
		authorizer.AddPolicy(p)
	}
	for _, r := range api.BaselineRules {
		authorizer.AddRule(r)
	}
	for _, r := range api.BaselineHTTPRules {
		authorizer.AddRule(r)
	}
	for _, r := range api.BaselineHWRules {
		authorizer.AddRule(r)
	}
	for _, r := range pol.MeshRules {
		authorizer.AddRule(r)
	}

	if err := authorizer.Authorize(); err != nil {
		return err
	}
	// The Datalog check admits an expiration before 1970, so check it in Go.
	if err := requireUnexpired(authorizer, evalNow); err != nil {
		return err
	}

	// On HTTPS/bearer paths (no libp2p ConnectionPeer), automatically enforce
	// hardware-signed tp_hw_pop whenever explicitly required OR derived by
	// policy (require_hw_pop_on_https or min_hw_tier <= HARDWARE_TIER_3).
	if req.ConnectionPeer == "" {
		needHWPoP := req.RequireHWPoP
		if !needHWPoP {
			if facts, qErr := authorizer.Query(biscuit.Rule{
				Head: biscuit.Predicate{Name: "q_req_pop", IDs: []biscuit.Term{biscuit.Variable("v")}},
				Body: []biscuit.Predicate{{Name: api.FactRequireHWPoP, IDs: []biscuit.Term{biscuit.Variable("v")}}},
			}); qErr != nil {
				return fmt.Errorf("query %s: %w", api.FactRequireHWPoP, qErr)
			} else if len(facts) > 0 {
				needHWPoP = true
			}
		}
		if needHWPoP {
			target := req.HWPoPTarget
			if target == "" {
				target = req.Path
			}
			var popErr error
			if req.HWPoPPreCheckOnly {
				popErr = VerifyHWPoPInAuthorizerPreCheck(authorizer, req.ParsedInbound, req.Method, target, req.Now, req.HWPoPNonceCache)
			} else {
				popErr = VerifyHWPoPInAuthorizer(authorizer, req.ParsedInbound, req.Method, target, req.Now, req.HWPoPNonceCache)
			}
			if popErr != nil {
				return fmt.Errorf("hardware proof-of-possession required: %w", popErr)
			}
		}
	}

	return nil
}

// EnforceHTTPSHWPoPForTargetWithRequirement evaluates whether meshRules derive
// require_hw_pop(true) (or hw_policy_violation) for a verified Biscuit targeting
// optional service(svcType, svcName) over TCP/HTTPS, and enforces tp_hw_pop
// matching (method, target) whenever required by policy or forceRequirePoP
// (for example, local ServiceInfo.MinCallerHwTier <= HARDWARE_TIER_3).
// When preCheckOnly is true (e.g. Pass 1 of a two-pass Envoy ext_proc MCP POST
// awaiting body inspection), tp_hw_pop is verified against existing replays
// without consuming the single-use nonce slot.
func EnforceHTTPSHWPoPForTargetWithRequirement(claims *VerifiedBiscuitClaims, meshRules []biscuit.Rule, auditorTierFloorRank int64, svcType, svcName, method, target string, forceRequirePoP, preCheckOnly bool, now time.Time, replay *HWPoPNonceCache, timeout time.Duration) error {
	authorizer, err := claims.NewAuthorizer(timeout)
	if err != nil {
		return err
	}
	if err := injectHardwareAuthorizerContext(authorizer, auditorTierFloorRank); err != nil {
		return err
	}
	if svcType != "" && svcName != "" {
		authorizer.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactService,
			IDs:  []biscuit.Term{biscuit.String(svcType), biscuit.String(svcName)},
		}})
	}
	evalNow := now
	if evalNow.IsZero() {
		evalNow = time.Now()
	}
	EnforceExpirationAt(authorizer, evalNow)
	authorizer.AddCheck(api.BaselineHWPolicyCheck)
	for _, r := range api.BaselineHWRules {
		authorizer.AddRule(r)
	}
	for _, r := range meshRules {
		authorizer.AddRule(r)
	}
	authorizer.AddPolicy(api.AllowIfTruePolicy)
	if err := authorizer.Authorize(); err != nil {
		return err
	}
	if err := requireUnexpired(authorizer, evalNow); err != nil {
		return err
	}
	needHWPoP := forceRequirePoP
	if !needHWPoP {
		facts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_req_pop", IDs: []biscuit.Term{biscuit.Variable("v")}},
			Body: []biscuit.Predicate{{Name: api.FactRequireHWPoP, IDs: []biscuit.Term{biscuit.Variable("v")}}},
		})
		if err != nil {
			return fmt.Errorf("query %s: %w", api.FactRequireHWPoP, err)
		}
		needHWPoP = len(facts) > 0
	}
	if !needHWPoP {
		return nil
	}
	var popErr error
	if preCheckOnly {
		popErr = VerifyHWPoPInAuthorizerPreCheck(authorizer, claims.Parsed, method, target, evalNow, replay)
	} else {
		popErr = VerifyHWPoPInAuthorizer(authorizer, claims.Parsed, method, target, evalNow, replay)
	}
	if popErr != nil {
		return fmt.Errorf("hardware proof-of-possession required: %w", popErr)
	}
	return nil
}

// TaskRequest is req as TaskAuthorizationRule evaluation sees it, so the
// TAR intersection is computed from the same request on every path.
func (req MeshRequest) TaskRequest() api.TaskRequestContext {
	return api.TaskRequestContext{
		ServiceType:        req.ServiceType,
		ServiceName:        req.ServiceName,
		HasHTTP:            req.HasHTTP,
		Method:             req.Method,
		Path:               req.Path,
		MCPTool:            req.MCPTool,
		AllowMCPStreamInit: req.AllowMCPStreamInit,
	}
}
