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
	"regexp"
	"slices"
	"strings"
)

// uriSchemeRegex enforces RFC 3986 §3.1 scheme syntax (bounded to 32 chars)
// so policy service URIs cannot inject quotes, control chars, or malformed
// schemes into rendered Datalog rules.
var uriSchemeRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]{0,31}$`)

// ValidateServiceFormat ensures the service string follows the explicit URI format.
func ValidateServiceFormat(svc string) error {
	if svc == "*" {
		return nil
	}
	if err := validateBindingMemberCharset(svc); err != nil {
		return fmt.Errorf("invalid service format %q: %w", svc, err)
	}

	matches := rfc3986URIRegex.FindStringSubmatch(svc)
	if len(matches) < 6 {
		return fmt.Errorf("invalid service format %q: must follow explicit URI format (e.g., mcp://name)", svc)
	}

	scheme := matches[2]
	hasAuthority := matches[3] != ""
	authority := matches[4]

	if scheme == "" || !hasAuthority {
		return fmt.Errorf("invalid service format %q: must follow explicit URI format (e.g., mcp://name)", svc)
	}
	if !uriSchemeRegex.MatchString(scheme) {
		return fmt.Errorf("invalid service format %q: invalid URI scheme %q", svc, scheme)
	}

	if matches[6] != "" {
		return fmt.Errorf("invalid service format %q: query parameters are not allowed in service URIs", svc)
	}
	if matches[8] != "" {
		return fmt.Errorf("invalid service format %q: fragments are not allowed in service URIs", svc)
	}

	if strings.Contains(authority, "@") {
		return fmt.Errorf("invalid service format %q: userinfo is not allowed in service URIs", svc)
	}

	typ, val := ParseServiceTarget(svc)
	if typ == "" {
		return fmt.Errorf("invalid service format %q: type cannot be empty", svc)
	}
	if val == "" {
		return fmt.Errorf("invalid service format %q: value cannot be empty", svc)
	}

	if val == "*" {
		return nil
	}

	// Split val into host and path (if any)
	parts := strings.SplitN(val, "/", 2)
	host := parts[0]

	if strings.Count(host, "*") > 1 {
		return fmt.Errorf("invalid service format %q: at most one wildcard is allowed", svc)
	}
	if !dnsNameRegex.MatchString(host) {
		return fmt.Errorf("invalid service format %q: %q is not a valid DNS name", svc, host)
	}
	if len(parts) == 2 {
		path := parts[1]
		if path == "" {
			return fmt.Errorf("invalid service format %q: path after '/' cannot be empty", svc)
		}
		if strings.Contains(host, "*") {
			return fmt.Errorf("invalid service format %q: wildcards cannot be combined with a path", svc)
		}
		if strings.ContainsAny(path, " \t*") || HasDotSegment("/"+path) {
			return fmt.Errorf("invalid service format %q: invalid service path %q", svc, path)
		}
	}

	return nil
}

// ValidateTargetFormat ensures the target string follows the explicit fact:value format.
func ValidateTargetFormat(target string) error {
	if target == "*" {
		return nil
	}
	parts := strings.SplitN(target, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid target format %q: must be fact:value (e.g., group:backend)", target)
	}
	fact, val := parts[0], parts[1]
	if fact == "" {
		return fmt.Errorf("invalid target format %q: fact cannot be empty", target)
	}
	if val == "" {
		return fmt.Errorf("invalid target format %q: value cannot be empty", target)
	}
	if err := validateBindingMemberCharset(val); err != nil {
		return fmt.Errorf("invalid target format %q: %w", target, err)
	}
	// "*" as the fact matches every target_fact (granted_target_all_facts),
	// and is valid only when paired with wildcard value "*".
	if fact == "*" {
		if val != "*" {
			return fmt.Errorf("invalid target %q: wildcard fact \"*\" may only be paired with wildcard value \"*\" (use \"*:*\" or \"*\")", target)
		}
		return nil
	}
	if !slices.Contains(TargetFactNames(), fact) {
		return fmt.Errorf("invalid target %q: %q is not a target fact, so nothing would ever match it (want %s or \"*:*\")", target, fact, strings.Join(TargetFactNames(), ", "))
	}
	return nil
}
