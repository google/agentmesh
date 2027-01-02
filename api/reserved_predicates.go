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
	"fmt"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

const (
	// maxCustomDatalogBodyPredicates bounds the join fan-out of a single
	// custom Datalog rule so policy rules cannot trigger exponential fixpoint
	// blowups.
	maxCustomDatalogBodyPredicates = 8
	// maxCustomDatalogPredicateTerms bounds predicate arity in custom Datalog.
	maxCustomDatalogPredicateTerms = 8
)

// reservedAuthorityPredicates is the fail-closed deny-list of Datalog
// predicates that PolicyRole.custom_datalog may never emit as a Block-0 fact
// or derive as a rule head.
var reservedAuthorityPredicates = map[string]bool{
	// Core identity, binding, role, and expiry authority facts.
	FactExpiration:       true,
	FactNode:             true,
	FactActorNode:        true,
	FactClientPeerID:     true,
	FactConnectionPeerID: true,
	FactRole:             true,
	FactUser:             true,
	FactEmail:            true,
	FactGroup:            true,
	FactIdpRole:          true,
	FactClaim:            true,
	FactLabel:            true,
	FactTime:             true,
	FactTARBlock:         true,
	"agent":              true,

	// Request, target, and HTTP evaluation predicates.
	FactService:            true,
	FactPublish:            true,
	FactIngress:            true,
	FactMethod:             true,
	FactPath:               true,
	FactHost:               true,
	FactPort:               true,
	FactTargetFact:         true,
	FactAllowNetworkTarget: true,
	FactTargetUnrestricted: true,
	FactTargetRestricted:   true,
	FactHTTPMethodOK:       true,
	FactHTTPPathOK:         true,

	// Hardware attestation, stratification, declassification, manifest, and auditor predicates.
	"tuple_digest":                 true,
	"effective_hw_rank":            true,
	"effective_actor_hw_rank":      true,
	"effective_hw_cap":             true,
	"effective_hw_caps_mask":       true,
	"effective_actor_hw_caps_mask": true,
	"raw_eff_rank":                 true,
	"raw_actor_rank":               true,
	FactHWTierMissing:              true,
	FactActorHWTierMissing:         true,
	FactHWFamilyMissing:            true,
	FactHWTupleDigestMissing:       true,
	"require_hw_pop":               true,
	"declassifier_key":             true,
	"stratum":                      true,
	"issued_by":                    true,
}

var reservedAuthorityPrefixes = []string{
	"hw_",
	"actor_hw_",
	"subject_hw_",
	"server_hw_",
	"effective_",
	"raw_",
	"actor_",
	"tp_",
	"granted_",
	"http_granted_",
	"auditor_",
	"taint_",
	"flow_",
	"mcp_tool",
	"quorum_",
	"partition_",
	"quarantine",
	"mesh_",
}

func validatePredicateArity(pred biscuit.Predicate) error {
	if len(pred.IDs) == 0 {
		return fmt.Errorf("custom datalog predicate %q must carry at least 1 term (0-term predicates are rejected by Biscuit v3 SDKs)", pred.Name)
	}
	if len(pred.IDs) > maxCustomDatalogPredicateTerms {
		return fmt.Errorf("custom datalog predicate %q has %d terms (max %d)", pred.Name, len(pred.IDs), maxCustomDatalogPredicateTerms)
	}
	return nil
}

// ValidateCustomDatalogPredicate rejects any predicate that belongs to a
// reserved authority, identity, hardware-attestation, third-party, or
// infrastructure-grant namespace, or that violates cross-SDK term bounds.
func ValidateCustomDatalogPredicate(pred biscuit.Predicate) error {
	name := strings.TrimSpace(pred.Name)
	if name == "" {
		return fmt.Errorf("custom datalog predicate name must not be empty")
	}
	if err := validatePredicateArity(pred); err != nil {
		return err
	}
	lower := strings.ToLower(name)
	if reservedAuthorityPredicates[lower] {
		return fmt.Errorf("custom datalog predicate %q is reserved and cannot be declared in policy custom_datalog", name)
	}
	for _, pfx := range reservedAuthorityPrefixes {
		if strings.HasPrefix(lower, pfx) {
			return fmt.Errorf("custom datalog predicate %q uses reserved prefix %q", name, pfx)
		}
	}
	if lower == FactRight {
		if len(pred.IDs) != 1 {
			return fmt.Errorf("custom datalog %q must carry exactly 1 string term", FactRight)
		}
		str, ok := pred.IDs[0].(biscuit.String)
		if !ok {
			return fmt.Errorf("custom datalog %q must carry a concrete string term (variables are forbidden)", FactRight)
		}
		if strings.EqualFold(string(str), RightRelay) || strings.EqualFold(string(str), RightServiceInvoke) {
			return fmt.Errorf("custom datalog cannot grant reserved right %q", string(str))
		}
	}
	return nil
}

// ValidateCustomDatalogEntry validates a single PolicyRole.custom_datalog
// string (either a Datalog fact or a Datalog rule). Comments are stripped using
// stripDatalogComments (failing closed on unclosed block comments or strings);
// it rejects unparseable entries, rules carrying trusting scopes, self-recursive
// or excessive-fanout rules, 0-term predicates, and any fact or rule head
// targeting a reserved authority or hardware-attestation predicate.
func ValidateCustomDatalogEntry(raw string) error {
	cleaned, valid := stripDatalogComments(raw)
	if !valid {
		return fmt.Errorf("custom datalog entry %q has malformed comment or string literal", raw)
	}
	trimmed := strings.TrimRight(strings.TrimSpace(cleaned), ";")
	if trimmed == "" {
		return nil
	}
	if rule, err := parser.FromStringRule(trimmed); err == nil {
		if len(rule.Scopes) > 0 {
			return fmt.Errorf("custom datalog rule %q must not specify trusting scopes", raw)
		}
		// Permit conditional role-scoped granted_service_exact rules (which
		// BuildPolicyRules gates on role("<roleName>") and the rule body), while
		// blocking all other reserved authority, hardware, or wildcard predicates.
		if !strings.EqualFold(strings.TrimSpace(rule.Head.Name), FactGrantedServiceExact) || len(rule.Body) == 0 {
			if err := ValidateCustomDatalogPredicate(rule.Head); err != nil {
				return err
			}
		} else if err := validatePredicateArity(rule.Head); err != nil {
			return err
		}
		if len(rule.Body) > maxCustomDatalogBodyPredicates {
			return fmt.Errorf("custom datalog rule %q has %d body predicates (max %d)", raw, len(rule.Body), maxCustomDatalogBodyPredicates)
		}
		for _, bp := range rule.Body {
			if err := validatePredicateArity(bp); err != nil {
				return err
			}
			if strings.EqualFold(bp.Name, rule.Head.Name) {
				return fmt.Errorf("custom datalog rule %q must not be self-recursive on %q", raw, rule.Head.Name)
			}
		}
		if _, _, ok := splitDatalogRule(trimmed); !ok {
			return fmt.Errorf("custom datalog rule %q missing top-level '<-' arrow", raw)
		}
		return nil
	}
	fact, err := parser.FromStringFact(trimmed)
	if err != nil {
		return fmt.Errorf("invalid custom datalog %q: %w", raw, err)
	}
	return ValidateCustomDatalogPredicate(fact.Predicate)
}
