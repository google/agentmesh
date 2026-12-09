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
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Trust-zone constants partition inference, MCP, egress, and telemetry boundaries.
const (
	TrustZonePrivate  = "private"
	TrustZonePublic   = "public"
	TrustZoneOnDevice = "on-device"
)

// NormalizeTrustZone maps accepted trust-zone aliases to their canonical name.
func NormalizeTrustZone(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "private", "mesh", "enterprise":
		return TrustZonePrivate
	case "public":
		return TrustZonePublic
	case "on-device", "local", "offline":
		return TrustZoneOnDevice
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// Supported LLM gateway wire protocols.
const (
	GatewayProtocolOpenAIChat      = "openai-chat"
	GatewayProtocolOpenAIResponses = "openai-responses"
	GatewayProtocolAnthropic       = "anthropic"
	GatewayProtocolGemini          = "gemini"
)

// Supported LLM gateway upstream transport/auth backends.
const (
	GatewayBackendDirect  = "direct"
	GatewayBackendVertex  = "vertex"
	GatewayBackendBedrock = "bedrock"
	GatewayBackendAzure   = "azure"
	GatewayBackendMesh    = "mesh"
)

// Supported LLM gateway provider auth modes.
const (
	GatewayAuthAPIKey      = "api_key"
	GatewayAuthPassthrough = "passthrough"
	GatewayAuthADC         = "adc"
	GatewayAuthAWSDefault  = "aws_default"
	GatewayAuthBorderJWT   = "border_jwt"
	GatewayAuthNone        = "none"
)

// ParseGatewayMode parses a CLI/config mode string (including user-friendly aliases)
// into a GatewayMode enum value.
func ParseGatewayMode(raw string) (GatewayMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unspecified":
		return GatewayMode_GATEWAY_MODE_UNSPECIFIED, nil
	case "public", "personal", "cloud":
		return GatewayMode_GATEWAY_MODE_PUBLIC, nil
	case "mesh", "private", "enterprise", "work":
		return GatewayMode_GATEWAY_MODE_MESH, nil
	case "both", "hybrid":
		return GatewayMode_GATEWAY_MODE_BOTH, nil
	case "offline", "on-device", "airgap", "local":
		return GatewayMode_GATEWAY_MODE_OFFLINE, nil
	default:
		return GatewayMode_GATEWAY_MODE_UNSPECIFIED, fmt.Errorf("invalid gateway mode %q (want mesh, public, both, or offline)", raw)
	}
}

// GatewayModeString returns the canonical CLI/config name for a GatewayMode.
func GatewayModeString(m GatewayMode) string {
	switch m {
	case GatewayMode_GATEWAY_MODE_PUBLIC:
		return "public"
	case GatewayMode_GATEWAY_MODE_MESH:
		return "mesh"
	case GatewayMode_GATEWAY_MODE_BOTH:
		return "both"
	case GatewayMode_GATEWAY_MODE_OFFLINE:
		return "offline"
	default:
		return "unspecified"
	}
}

// ParseRoutePreference parses a routing preference for BOTH mode.
func ParseRoutePreference(raw string) (RoutePreference, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unspecified":
		return RoutePreference_ROUTE_PREFERENCE_UNSPECIFIED, nil
	case "mesh", "private", "enterprise", "mesh-first", "private-first", "enterprise-first":
		return RoutePreference_ROUTE_PREFERENCE_MESH_FIRST, nil
	case "public", "local", "public-first", "local-first":
		return RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST, nil
	default:
		return RoutePreference_ROUTE_PREFERENCE_UNSPECIFIED, fmt.Errorf("invalid route preference %q (want mesh, public, mesh-first, or public-first)", raw)
	}
}

// RoutePreferenceString returns the canonical name for a RoutePreference.
func RoutePreferenceString(p RoutePreference) string {
	switch p {
	case RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST:
		return "public-first"
	case RoutePreference_ROUTE_PREFERENCE_MESH_FIRST:
		return "mesh-first"
	default:
		return "mesh-first"
	}
}

// ModeAllowedByLock reports whether requested is permitted under a policy
// locked_mode ceiling. A lock can only restrict:
//   - OFFLINE permits OFFLINE only.
//   - MESH permits MESH and OFFLINE (forbids PUBLIC and BOTH).
//   - BOTH permits MESH, BOTH, and OFFLINE.
//   - PUBLIC/UNSPECIFIED impose no lock.
func ModeAllowedByLock(requested, locked GatewayMode) bool {
	if locked == GatewayMode_GATEWAY_MODE_UNSPECIFIED || locked == GatewayMode_GATEWAY_MODE_PUBLIC {
		return true
	}
	if requested == GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		return true
	}
	switch locked {
	case GatewayMode_GATEWAY_MODE_OFFLINE:
		return requested == GatewayMode_GATEWAY_MODE_OFFLINE
	case GatewayMode_GATEWAY_MODE_MESH:
		return requested == GatewayMode_GATEWAY_MODE_MESH || requested == GatewayMode_GATEWAY_MODE_OFFLINE
	case GatewayMode_GATEWAY_MODE_BOTH:
		return requested == GatewayMode_GATEWAY_MODE_BOTH ||
			requested == GatewayMode_GATEWAY_MODE_MESH ||
			requested == GatewayMode_GATEWAY_MODE_OFFLINE
	default:
		return false
	}
}

// ModeAllowsTrustZone reports whether a session running in mode may send
// inference or tool traffic to a target in trustZone.
func ModeAllowsTrustZone(mode GatewayMode, trustZone string) bool {
	tz := NormalizeTrustZone(trustZone)
	switch mode {
	case GatewayMode_GATEWAY_MODE_OFFLINE:
		return tz == TrustZoneOnDevice
	case GatewayMode_GATEWAY_MODE_MESH:
		return tz == TrustZonePrivate
	case GatewayMode_GATEWAY_MODE_PUBLIC:
		return tz == TrustZonePublic || tz == TrustZoneOnDevice
	case GatewayMode_GATEWAY_MODE_BOTH:
		return tz == TrustZonePrivate || tz == TrustZonePublic || tz == TrustZoneOnDevice
	default:
		return false
	}
}

// ValidateGatewayPolicy validates a control-plane GatewayPolicy before storage
// or enforcement.
func ValidateGatewayPolicy(p *GatewayPolicy) error {
	if p == nil {
		return nil
	}
	if p.GetLockedMode() != GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		switch p.GetLockedMode() {
		case GatewayMode_GATEWAY_MODE_PUBLIC,
			GatewayMode_GATEWAY_MODE_MESH,
			GatewayMode_GATEWAY_MODE_BOTH,
			GatewayMode_GATEWAY_MODE_OFFLINE:
		default:
			return fmt.Errorf("gateway_policy: invalid locked_mode %v", p.GetLockedMode())
		}
	}
	if len(p.GetMandatoryEgressFloor()) > 0 {
		if err := ValidateLabels(p.GetMandatoryEgressFloor()); err != nil {
			return fmt.Errorf("gateway_policy.mandatory_egress_floor: %w", err)
		}
	}
	if ttl := p.GetMaxSessionTtl(); ttl != nil {
		if err := ttl.CheckValid(); err != nil {
			return fmt.Errorf("gateway_policy.max_session_ttl is invalid: %w", err)
		}
		if ttl.AsDuration() <= 0 {
			return fmt.Errorf("gateway_policy.max_session_ttl must be positive")
		}
	}
	return nil
}

// ValidateGatewayProviderConfig validates one configured gateway provider,
// rejecting unknown dialects/backends and inline credentials.
func ValidateGatewayProviderConfig(p GatewayProviderConfig) error {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return fmt.Errorf("provider name is required")
	}
	if strings.ContainsAny(name, "/: \t\r\n") {
		return fmt.Errorf("provider name %q must not contain '/', ':', or whitespace", name)
	}
	lowerName := strings.ToLower(name)
	if lowerName == "mesh" || lowerName == "auto" {
		return fmt.Errorf("provider name %q is reserved", name)
	}

	switch p.Protocol {
	case GatewayProtocolOpenAIChat, GatewayProtocolOpenAIResponses, GatewayProtocolAnthropic, GatewayProtocolGemini:
	default:
		return fmt.Errorf("provider %q: unsupported protocol %q", name, p.Protocol)
	}

	backend := p.Backend
	if backend == "" {
		backend = GatewayBackendDirect
	}
	switch backend {
	case GatewayBackendDirect:
		if p.BaseURL == "" {
			return fmt.Errorf("provider %q: direct backend requires base_url", name)
		}
	case GatewayBackendVertex:
		if p.Protocol != GatewayProtocolGemini && p.Protocol != GatewayProtocolAnthropic {
			return fmt.Errorf("provider %q: vertex backend supports gemini or anthropic protocol only", name)
		}
	case GatewayBackendBedrock:
		if p.Protocol != GatewayProtocolAnthropic {
			return fmt.Errorf("provider %q: bedrock backend supports anthropic protocol only", name)
		}
	case GatewayBackendAzure:
		if p.Protocol != GatewayProtocolOpenAIChat && p.Protocol != GatewayProtocolOpenAIResponses {
			return fmt.Errorf("provider %q: azure backend supports openai-chat or openai-responses protocol only", name)
		}
		if p.BaseURL == "" {
			return fmt.Errorf("provider %q: azure backend requires base_url", name)
		}
	default:
		return fmt.Errorf("provider %q: unsupported backend %q", name, backend)
	}

	if p.BaseURL != "" {
		u, err := url.Parse(p.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("provider %q: invalid base_url", name)
		}
		if u.User != nil {
			return fmt.Errorf("provider %q: base_url must not carry inline credentials; use api_key_path or api_key_env", name)
		}
		switch backend {
		case GatewayBackendAzure:
			if u.Scheme != "https" || !isOfficialAzureHost(u.Hostname()) {
				return fmt.Errorf("provider %q: azure base_url must use https on an official Azure OpenAI/Foundry host (*.openai.azure.com, *.cognitiveservices.azure.com, *.services.ai.azure.com)", name)
			}
		case GatewayBackendVertex:
			if u.Scheme != "https" || !isOfficialVertexHost(u.Hostname()) {
				return fmt.Errorf("provider %q: vertex base_url must use https on an official Vertex AI host (aiplatform.googleapis.com or <region>-aiplatform.googleapis.com)", name)
			}
		case GatewayBackendBedrock:
			return fmt.Errorf("provider %q: bedrock backend does not support custom base_url; set aws_region", name)
		}
	}
	if backend == GatewayBackendVertex && !isValidGCPProject(p.Project) {
		return fmt.Errorf("provider %q: invalid vertex project %q", name, p.Project)
	}
	if backend == GatewayBackendVertex && p.Location != "" && !isValidCloudRegion(p.Location) {
		return fmt.Errorf("provider %q: invalid vertex location %q", name, p.Location)
	}
	if backend == GatewayBackendBedrock && p.AWSRegion != "" && !isValidCloudRegion(p.AWSRegion) {
		return fmt.Errorf("provider %q: invalid aws_region %q", name, p.AWSRegion)
	}

	if p.TrustZone != "" {
		tz := NormalizeTrustZone(p.TrustZone)
		switch tz {
		case TrustZonePrivate, TrustZonePublic, TrustZoneOnDevice:
		default:
			return fmt.Errorf("provider %q: invalid trust_zone %q (want private, public, or on-device)", name, p.TrustZone)
		}
		if tz == TrustZoneOnDevice && (backend != GatewayBackendDirect || !IsLoopbackURL(p.BaseURL)) {
			return fmt.Errorf("provider %q: trust_zone %q requires a direct backend targeting a loopback URL", name, TrustZoneOnDevice)
		}
	}

	if p.Auth != "" {
		switch p.Auth {
		case GatewayAuthAPIKey, GatewayAuthPassthrough, GatewayAuthADC, GatewayAuthAWSDefault, GatewayAuthBorderJWT, GatewayAuthNone:
		default:
			return fmt.Errorf("provider %q: invalid auth mode %q", name, p.Auth)
		}
		if p.Auth == GatewayAuthPassthrough && InferProviderTrustZone(p) == TrustZonePrivate {
			return fmt.Errorf("provider %q: passthrough auth is permitted in public mode only", name)
		}
		if p.Auth == GatewayAuthBorderJWT && backend != GatewayBackendVertex {
			return fmt.Errorf("provider %q: border_jwt auth is supported with vertex backend only", name)
		}
	}

	if len(p.Labels) > 0 {
		if err := ValidateLabels(p.Labels); err != nil {
			return fmt.Errorf("provider %q: invalid labels: %w", name, err)
		}
	}
	return nil
}

// InferProviderTrustZone returns the configured trust zone or derives a safe
// default from backend and base URL (loopback -> on-device, vertex/bedrock/azure/mesh
// -> private, otherwise public). As defense in depth, on-device is returned only
// for direct providers targeting a loopback URL.
func InferProviderTrustZone(p GatewayProviderConfig) string {
	backend := p.Backend
	if backend == "" {
		backend = GatewayBackendDirect
	}
	if p.TrustZone != "" {
		tz := NormalizeTrustZone(p.TrustZone)
		if tz == TrustZoneOnDevice && (backend != GatewayBackendDirect || !IsLoopbackURL(p.BaseURL)) {
			switch backend {
			case GatewayBackendVertex, GatewayBackendBedrock, GatewayBackendAzure, GatewayBackendMesh:
				return TrustZonePrivate
			default:
				return TrustZonePublic
			}
		}
		return tz
	}
	switch backend {
	case GatewayBackendVertex, GatewayBackendBedrock, GatewayBackendAzure, GatewayBackendMesh:
		return TrustZonePrivate
	}
	if IsLoopbackURL(p.BaseURL) {
		return TrustZoneOnDevice
	}
	return TrustZonePublic
}

// IsLoopbackURL reports whether rawURL targets localhost, 127.0.0.0/8, or ::1.
func IsLoopbackURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Unmap().IsLoopback()
}

func isOfficialAzureHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, suffix := range []string{
		".openai.azure.com",
		".cognitiveservices.azure.com",
		".services.ai.azure.com",
		".openai.azure.us",
		".cognitiveservices.azure.us",
	} {
		if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
			prefix := strings.TrimSuffix(h, suffix)
			return !strings.HasPrefix(prefix, ".") && !strings.HasSuffix(prefix, ".")
		}
	}
	return false
}

func isOfficialVertexHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "aiplatform.googleapis.com" {
		return true
	}
	if strings.HasSuffix(h, "-aiplatform.googleapis.com") && len(h) > len("-aiplatform.googleapis.com") {
		prefix := strings.TrimSuffix(h, "-aiplatform.googleapis.com")
		return isValidCloudRegion(prefix)
	}
	if strings.HasSuffix(h, ".aiplatform.googleapis.com") && len(h) > len(".aiplatform.googleapis.com") {
		prefix := strings.TrimSuffix(h, ".aiplatform.googleapis.com")
		return !strings.HasPrefix(prefix, ".") && !strings.HasSuffix(prefix, ".")
	}
	return false
}

func isValidCloudRegion(region string) bool {
	if region == "" || len(region) > 64 {
		return false
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return region[0] != '-' && region[len(region)-1] != '-'
}

// isValidGCPProject validates a GCP project ID, numeric project number, or
// domain-scoped project ID (e.g. "my-proj-1", "123456789", "example.com:my-proj"),
// rejecting path traversal, URL delimiters, and whitespace.
func isValidGCPProject(project string) bool {
	if project == "" || len(project) > 128 || strings.Contains(project, "..") {
		return false
	}
	for i := 0; i < len(project); i++ {
		c := project[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(project)-1 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && c != '-' && c != '.' && c != ':' && c != '_' {
			return false
		}
	}
	return true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// MatchWorkspaceRule evaluates workspace rules against cwd (normalized against
// homeDir for leading "~", resolved through symlinks, and case-folded on
// case-insensitive OSes) and returns the most specific matching rule.
func MatchWorkspaceRule(cwd, homeDir string, rules []WorkspaceRule) (WorkspaceRule, bool) {
	return matchWorkspaceRule(cwd, homeDir, rules, runtime.GOOS == "darwin" || runtime.GOOS == "windows")
}

func matchWorkspaceRule(cwd, homeDir string, rules []WorkspaceRule, caseInsensitive bool) (WorkspaceRule, bool) {
	return matchWorkspaceRuleWithSep(cwd, homeDir, rules, caseInsensitive, filepath.Separator)
}

func matchWorkspaceRuleWithSep(cwd, homeDir string, rules []WorkspaceRule, caseInsensitive bool, sep rune) (WorkspaceRule, bool) {
	if cwd == "" || len(rules) == 0 {
		return WorkspaceRule{}, false
	}
	cleanCWD := canonicalizeWorkspacePathWithSep(cwd, caseInsensitive, sep)
	bestScore := -1
	var best WorkspaceRule
	for _, r := range rules {
		pat := strings.TrimSpace(r.Path)
		if pat == "" {
			continue
		}
		pat = expandWorkspaceHome(pat, homeDir, sep)
		canonicalPat, isRecursive := canonicalizeWorkspacePatternWithSep(pat, caseInsensitive, sep)
		if matchCanonicalDirPatternWithSep(cleanCWD, canonicalPat, isRecursive, sep) {
			specificity := len(strings.TrimRight(canonicalPat, "/\\*")) * 2
			if !isRecursive && !strings.ContainsAny(canonicalPat, "*?[") {
				specificity++
			}
			if specificity > bestScore {
				bestScore = specificity
				best = r
			}
		}
	}
	if bestScore < 0 {
		return WorkspaceRule{}, false
	}
	return best, true
}

func expandWorkspaceHome(pat, homeDir string, sep rune) string {
	if homeDir == "" {
		return pat
	}
	if pat == "~" {
		return homeDir
	}
	var rest string
	switch {
	case strings.HasPrefix(pat, "~/"):
		rest = pat[2:]
	case sep == '\\' && strings.HasPrefix(pat, `~\`):
		rest = pat[2:]
	default:
		return pat
	}
	if sep == filepath.Separator {
		return filepath.Join(homeDir, rest)
	}
	return joinWorkspacePath(homeDir, rest, sep)
}

func joinWorkspacePath(base, rel string, sep rune) string {
	sepStr := string(sep)
	if sep == '\\' {
		base = strings.ReplaceAll(base, "/", `\`)
		rel = strings.ReplaceAll(rel, "/", `\`)
	}
	baseTrimmed := strings.TrimRight(base, sepStr)
	relTrimmed := strings.TrimLeft(rel, sepStr)
	if baseTrimmed == "" {
		return sepStr + relTrimmed
	}
	if relTrimmed == "" {
		if sep == '\\' && len(baseTrimmed) == 2 && baseTrimmed[1] == ':' && isASCIIAlpha(baseTrimmed[0]) {
			return baseTrimmed + `\`
		}
		return baseTrimmed
	}
	return baseTrimmed + sepStr + relTrimmed
}

// splitRecursiveWorkspacePattern detects a trailing recursive glob ("/**" on
// POSIX, or "/**" / "\**" on Windows) and returns the directory prefix with
// root paths (such as "/" or "C:\") preserved intact.
func splitRecursiveWorkspacePattern(pattern string, sep rune) (prefix string, isRecursive bool) {
	if sep == '\\' {
		norm := strings.ReplaceAll(pattern, "/", `\`)
		if !strings.HasSuffix(norm, `\**`) {
			return pattern, false
		}
		rawPrefix := strings.TrimRight(strings.TrimSuffix(norm, `\**`), `\`)
		if rawPrefix == "" {
			return `\`, true
		}
		if len(rawPrefix) == 2 && rawPrefix[1] == ':' && isASCIIAlpha(rawPrefix[0]) {
			return rawPrefix + `\`, true
		}
		return rawPrefix, true
	}
	if !strings.HasSuffix(pattern, "/**") {
		return pattern, false
	}
	rawPrefix := strings.TrimRight(strings.TrimSuffix(pattern, "/**"), "/")
	if rawPrefix == "" {
		return "/", true
	}
	return rawPrefix, true
}

func cleanWorkspacePath(p string, sep rune) string {
	if sep == filepath.Separator {
		return filepath.Clean(p)
	}
	if sep == '\\' {
		norm := strings.ReplaceAll(p, "/", `\`)
		var prefix string
		rest := norm
		if len(norm) >= 2 && norm[1] == ':' && isASCIIAlpha(norm[0]) {
			prefix = norm[:2]
			rest = norm[2:]
		} else if strings.HasPrefix(norm, `\\`) {
			trimmed := strings.TrimPrefix(norm, `\\`)
			parts := strings.SplitN(trimmed, `\`, 3)
			if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
				prefix = `\\` + parts[0] + `\` + parts[1]
				if len(parts) == 3 {
					rest = `\` + parts[2]
				} else {
					rest = ""
				}
			}
		}
		if rest == "" {
			if prefix != "" {
				return prefix
			}
			return "."
		}
		cleaned := path.Clean(strings.ReplaceAll(rest, `\`, "/"))
		cleaned = strings.ReplaceAll(cleaned, "/", `\`)
		if prefix != "" {
			if cleaned == "." {
				return prefix
			}
			return prefix + cleaned
		}
		return cleaned
	}
	return path.Clean(p)
}

func resolveSymlinksBestEffort(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
	}
}

func canonicalizeWorkspacePathWithSep(p string, caseInsensitive bool, sep rune) string {
	var resolved string
	if sep == filepath.Separator {
		resolved = resolveSymlinksBestEffort(p)
	} else {
		resolved = cleanWorkspacePath(p, sep)
	}
	if caseInsensitive {
		return strings.ToLower(resolved)
	}
	return resolved
}

func canonicalizeWorkspacePatternWithSep(pattern string, caseInsensitive bool, sep rune) (string, bool) {
	if rawPrefix, isRecursive := splitRecursiveWorkspacePattern(pattern, sep); isRecursive {
		return canonicalizeWorkspacePathWithSep(rawPrefix, caseInsensitive, sep), true
	}
	clean := cleanWorkspacePath(pattern, sep)
	if !strings.ContainsAny(clean, "*?[") {
		return canonicalizeWorkspacePathWithSep(clean, caseInsensitive, sep), false
	}
	if sep == filepath.Separator {
		var tail []string
		cur := clean
		for strings.ContainsAny(cur, "*?[") {
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			tail = append(tail, filepath.Base(cur))
			cur = parent
		}
		if !strings.ContainsAny(cur, "*?[") {
			cur = resolveSymlinksBestEffort(cur)
		}
		for i := len(tail) - 1; i >= 0; i-- {
			cur = filepath.Join(cur, tail[i])
		}
		clean = cur
	}
	if caseInsensitive {
		clean = strings.ToLower(clean)
	}
	return clean, false
}

func matchCanonicalDirPatternWithSep(cwd, pattern string, isRecursive bool, sep rune) bool {
	sepStr := string(sep)
	if isRecursive {
		if strings.HasSuffix(pattern, sepStr) {
			return strings.HasPrefix(cwd, pattern)
		}
		return cwd == pattern || strings.HasPrefix(cwd, pattern+sepStr)
	}
	if cwd == pattern {
		return true
	}
	if sep == filepath.Separator {
		matched, err := filepath.Match(pattern, cwd)
		return err == nil && matched
	}
	if sep == '\\' {
		matched, err := path.Match(strings.ReplaceAll(pattern, `\`, "/"), strings.ReplaceAll(cwd, `\`, "/"))
		return err == nil && matched
	}
	matched, err := path.Match(pattern, cwd)
	return err == nil && matched
}

// EffectiveGatewayPolicy merges a root-owned OS ManagedPolicy and a synced
// control-plane GatewayPolicy using strictest-wins (logical AND) semantics.
func EffectiveGatewayPolicy(managed *ManagedPolicy, cp *GatewayPolicy) *GatewayPolicy {
	if managed == nil && cp == nil {
		return nil
	}
	out := &GatewayPolicy{}
	var locked GatewayMode
	if cp != nil {
		locked = cp.GetLockedMode()
		out.ForbidMeshDetach = cp.GetForbidMeshDetach()
		out.ForbidStaticLocalApiKeys = cp.GetForbidStaticLocalApiKeys()
		out.RequireInspectedInference = cp.GetRequireInspectedInference()
		out.MaxSessionTtl = cp.GetMaxSessionTtl()
		if len(cp.GetMandatoryEgressFloor()) > 0 {
			out.MandatoryEgressFloor = make(map[string]string, len(cp.GetMandatoryEgressFloor()))
			for k, v := range cp.GetMandatoryEgressFloor() {
				out.MandatoryEgressFloor[k] = v
			}
		}
	}
	if managed != nil {
		if managed.LockedMode != "" {
			if m, err := ParseGatewayMode(managed.LockedMode); err == nil && m != GatewayMode_GATEWAY_MODE_UNSPECIFIED {
				locked = strictestLockedMode(locked, m)
			} else {
				// Fail closed on invalid managed locked_mode.
				locked = strictestLockedMode(locked, GatewayMode_GATEWAY_MODE_OFFLINE)
			}
		}
		if len(managed.AllowedModes) > 0 {
			hasPublic := slices.ContainsFunc(managed.AllowedModes, func(s string) bool {
				m, err := ParseGatewayMode(s)
				return err == nil && m == GatewayMode_GATEWAY_MODE_PUBLIC
			})
			hasBoth := slices.ContainsFunc(managed.AllowedModes, func(s string) bool {
				m, err := ParseGatewayMode(s)
				return err == nil && m == GatewayMode_GATEWAY_MODE_BOTH
			})
			hasMesh := slices.ContainsFunc(managed.AllowedModes, func(s string) bool {
				m, err := ParseGatewayMode(s)
				return err == nil && m == GatewayMode_GATEWAY_MODE_MESH
			})
			switch {
			case !hasPublic && hasBoth:
				locked = strictestLockedMode(locked, GatewayMode_GATEWAY_MODE_BOTH)
			case !hasPublic && !hasBoth && hasMesh:
				locked = strictestLockedMode(locked, GatewayMode_GATEWAY_MODE_MESH)
			case hasPublic && !hasBoth && !hasMesh:
				locked = strictestLockedMode(locked, GatewayMode_GATEWAY_MODE_PUBLIC)
			case !hasPublic && !hasBoth && !hasMesh:
				locked = strictestLockedMode(locked, GatewayMode_GATEWAY_MODE_OFFLINE)
			}
		}
		out.ForbidMeshDetach = out.ForbidMeshDetach || managed.ForbidMeshDetach
		out.ForbidStaticLocalApiKeys = out.ForbidStaticLocalApiKeys || managed.ForbidStaticLocalAPIKeys
		out.RequireInspectedInference = out.RequireInspectedInference || managed.RequireInspectedInference
		if len(managed.MandatoryEgressFloor) > 0 {
			if out.MandatoryEgressFloor == nil {
				out.MandatoryEgressFloor = make(map[string]string, len(managed.MandatoryEgressFloor))
			}
			for k, v := range managed.MandatoryEgressFloor {
				out.MandatoryEgressFloor[k] = v
			}
		}
	}
	out.LockedMode = locked
	return out
}

// ModeAllowedByManagedModes reports whether requested is allowed by an explicit
// ManagedPolicy.AllowedModes list. An empty list imposes no extra restriction.
func ModeAllowedByManagedModes(requested GatewayMode, allowed []string) bool {
	if len(allowed) == 0 || requested == GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		return true
	}
	return slices.ContainsFunc(allowed, func(s string) bool {
		m, err := ParseGatewayMode(s)
		return err == nil && m == requested
	})
}

// StrictestAllowedMode picks the strictest GatewayMode permitted by both locked
// and allowedModes. If no mode satisfies both (for example a contradictory
// policy), it fails closed to GATEWAY_MODE_OFFLINE.
func StrictestAllowedMode(allowedModes []string, locked GatewayMode) GatewayMode {
	order := []GatewayMode{
		GatewayMode_GATEWAY_MODE_OFFLINE,
		GatewayMode_GATEWAY_MODE_MESH,
		GatewayMode_GATEWAY_MODE_BOTH,
		GatewayMode_GATEWAY_MODE_PUBLIC,
	}
	for _, candidate := range order {
		if ModeAllowedByLock(candidate, locked) && ModeAllowedByManagedModes(candidate, allowedModes) {
			return candidate
		}
	}
	return GatewayMode_GATEWAY_MODE_OFFLINE
}

// ControlPlaneURLMatches reports whether actual refers to the same control plane
// endpoint as expected (normalizing scheme/host case, default ports, and
// trailing slashes). Returns false when either URL is empty or malformed.
func ControlPlaneURLMatches(actual, expected string) bool {
	na, okA := normalizeComparableURL(actual)
	ne, okE := normalizeComparableURL(expected)
	return okA && okE && na == ne
}

// MeshHostMatches reports whether an attached controlPlaneURL matches a
// WorkspaceRule.Mesh target (either a full URL with scheme or a hostname[:port]).
func MeshHostMatches(controlPlaneURL, expectedMesh string) bool {
	exp := strings.TrimSpace(expectedMesh)
	if exp == "" {
		return true
	}
	if strings.Contains(exp, "://") {
		return ControlPlaneURLMatches(controlPlaneURL, exp)
	}
	act := strings.TrimSpace(controlPlaneURL)
	if act == "" {
		return false
	}
	if !strings.Contains(act, "://") {
		act = "https://" + act
	}
	u, err := url.Parse(act)
	if err != nil || u.Host == "" {
		return false
	}
	expClean := strings.ToLower(strings.TrimSuffix(exp, "."))
	if _, _, splitErr := net.SplitHostPort(expClean); splitErr == nil {
		scheme := u.Scheme
		if scheme == "" {
			scheme = "https"
		}
		return ControlPlaneURLMatches(scheme+"://"+u.Host, scheme+"://"+expClean)
	}
	return strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), expClean)
}

func normalizeComparableURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	authority := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	p := strings.TrimRight(u.Path, "/")
	return scheme + "://" + authority + p, true
}

func strictestLockedMode(a, b GatewayMode) GatewayMode {
	rank := func(m GatewayMode) int {
		switch m {
		case GatewayMode_GATEWAY_MODE_OFFLINE:
			return 4
		case GatewayMode_GATEWAY_MODE_MESH:
			return 3
		case GatewayMode_GATEWAY_MODE_BOTH:
			return 2
		case GatewayMode_GATEWAY_MODE_PUBLIC:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
