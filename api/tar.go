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
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Structural bounds for holder-appended TaskAuthorizationRule (tar_block)
// attenuation blocks. Enforced identically by the Go, TypeScript, and Python
// verifiers before evaluating a request.
const (
	// MaxAttenuationBlocks is the maximum number of appended Biscuit blocks
	// (block index 1..MaxAttenuationBlocks) allowed on an inbound token.
	MaxAttenuationBlocks = 8

	// MaxTARBytes is the maximum serialized protobuf byte size of a single
	// TaskAuthorizationRule before base64url encoding.
	MaxTARBytes = 4096

	// MaxRulesPerTAR is the maximum number of TaskRule entries in one
	// TaskAuthorizationRule.
	MaxRulesPerTAR = 16

	// MaxEntriesPerTARList is the maximum number of strings in any repeated
	// field of TaskRule or TaskOperation.
	MaxEntriesPerTARList = 64

	// MaxTARNameLength is the maximum byte length of task_id, name, service
	// patterns, tool names, HTTP paths, and cloud permissions in a TAR.
	MaxTARNameLength = 128

	// MaxTARDescriptionLength is the maximum byte length of human-readable
	// description fields in TaskAuthorizationRule and TaskRule.
	MaxTARDescriptionLength = 256

	// MaxTARResourceLength is the maximum byte length of an allowed_resources
	// entry (e.g. a cloud resource manager path).
	MaxTARResourceLength = 256

	// TARBlockSourcePattern is the exact regular expression that every
	// appended block's Datalog source text must match across Go, TypeScript,
	// and Python verifiers. It permits only a single tar_block("<base64url>")
	// fact with zero rules and zero checks.
	TARBlockSourcePattern = `^tar_block\("([A-Za-z0-9_-]+)"\);?\s*$`
)

var (
	// TARBlockSourceRegex matches the Datalog source of a valid tar_block.
	TARBlockSourceRegex = regexp.MustCompile(TARBlockSourcePattern)

	// taintLabelSyntax restricts runtime taint labels to canonical lowercase
	// dot/slash/colon/hyphen/underscore tokens without whitespace or controls.
	taintLabelSyntax = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:/-]{0,127}$`)
)

// ValidateFlowRole checks that r is a known, non-unspecified FlowRole enum.
func ValidateFlowRole(r FlowRole) error {
	switch r {
	case FlowRole_FLOW_ROLE_INTERNAL_CONTROL,
		FlowRole_FLOW_ROLE_PRIVATE_DATA,
		FlowRole_FLOW_ROLE_UNTRUSTED_INPUT,
		FlowRole_FLOW_ROLE_EXTERNAL_EGRESS,
		FlowRole_FLOW_ROLE_PRIVILEGED_WRITE:
		return nil
	default:
		return fmt.Errorf("invalid flow_role %v", r)
	}
}

// FlowRoleName returns the canonical short string name for a known FlowRole.
func FlowRoleName(r FlowRole) (string, bool) {
	switch r {
	case FlowRole_FLOW_ROLE_INTERNAL_CONTROL:
		return "internal_control", true
	case FlowRole_FLOW_ROLE_PRIVATE_DATA:
		return "private_data", true
	case FlowRole_FLOW_ROLE_UNTRUSTED_INPUT:
		return "untrusted_input", true
	case FlowRole_FLOW_ROLE_EXTERNAL_EGRESS:
		return "external_egress", true
	case FlowRole_FLOW_ROLE_PRIVILEGED_WRITE:
		return "privileged_write", true
	default:
		return "", false
	}
}

// ParseFlowRole parses either a canonical short name ("external_egress") or
// proto enum name ("FLOW_ROLE_EXTERNAL_EGRESS") into a validated FlowRole.
func ParseFlowRole(s string) (FlowRole, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "internal_control", "flow_role_internal_control":
		return FlowRole_FLOW_ROLE_INTERNAL_CONTROL, nil
	case "private_data", "flow_role_private_data":
		return FlowRole_FLOW_ROLE_PRIVATE_DATA, nil
	case "untrusted_input", "flow_role_untrusted_input":
		return FlowRole_FLOW_ROLE_UNTRUSTED_INPUT, nil
	case "external_egress", "flow_role_external_egress":
		return FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, nil
	case "privileged_write", "flow_role_privileged_write":
		return FlowRole_FLOW_ROLE_PRIVILEGED_WRITE, nil
	default:
		return FlowRole_FLOW_ROLE_UNSPECIFIED, fmt.Errorf("unknown flow_role %q", s)
	}
}

// ValidateTaintLabel checks that a taint label is canonical and bounded.
func ValidateTaintLabel(label string) error {
	if !taintLabelSyntax.MatchString(label) {
		return fmt.Errorf("invalid taint_label %q: must match %s", label, taintLabelSyntax.String())
	}
	return nil
}

// CanonicalServiceKey returns the canonical lowercase "<type>://<name>" form
// of a service identifier (also normalizing egress hostnames via
// NormalizeMeshHost) so manifest-pinning and flow-role lookups are invariant to
// scheme/host casing (e.g. "MCP://docs" -> "mcp://docs").
func CanonicalServiceKey(service string) string {
	service = strings.TrimSpace(service)
	if service == "" {
		return ""
	}
	svcType, svcName := ParseServiceTarget(service)
	if svcType == "" {
		return service
	}
	svcType = strings.ToLower(svcType)
	if svcType == ServiceTypeStringEgress {
		svcName = NormalizeMeshHost(svcName)
	}
	if svcName == "" {
		return svcType + "://"
	}
	return svcType + "://" + svcName
}

// ValidatePinnedToolManifestKey checks that key names an exact canonical MCP
// service ("mcp://<service-name>", no wildcards or paths).
func ValidatePinnedToolManifestKey(key string) error {
	if key == "" || len(key) > MaxTARNameLength {
		return fmt.Errorf("pinned_tool_manifests key %q out of bounds", key)
	}
	if !strings.HasPrefix(key, MCPServicePrefix) {
		return fmt.Errorf("pinned_tool_manifests key %q must use %q prefix", key, MCPServicePrefix)
	}
	svcName := strings.TrimPrefix(key, MCPServicePrefix)
	if svcName == "" || strings.ContainsAny(svcName, "*?#/ \t\r\n") || !isPrintableASCIIString(svcName) {
		return fmt.Errorf("pinned_tool_manifests key %q must name an exact MCP service", key)
	}
	if err := ValidateServiceFormat(key); err != nil {
		return err
	}
	return nil
}

// HTTPMethodSyntaxPattern returns the regular expression string used to
// validate HTTP methods in PolicyRole.http and TaskOperation.allowed_methods.
func HTTPMethodSyntaxPattern() string {
	return httpMethodSyntax.String()
}

func isPrintableASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isValidTARServiceType(svcType string) bool {
	switch svcType {
	case ServiceTypeStringMCP,
		ServiceTypeStringA2A,
		ServiceTypeStringInference,
		ServiceTypeStringEgress,
		ServiceTypeStringACP,
		"http",
		"system":
		return true
	default:
		return false
	}
}

// ValidateTARServicePattern validates an entry in TaskRule.allowed_services
// using the same dot-anchored service grammar as PolicyRole.allowed_services
// ("*", "<type>://*", "<type>://*.<suffix>", "<type>://<prefix>.*",
// "<type>://<exact>").
func ValidateTARServicePattern(svc string) error {
	if svc == "" {
		return fmt.Errorf("allowed_services entry cannot be empty")
	}
	if len(svc) > MaxTARNameLength {
		return fmt.Errorf("allowed_services entry %q exceeds max length %d", svc, MaxTARNameLength)
	}
	if err := ValidateServiceFormat(svc); err != nil {
		return err
	}
	if err := ValidateEgressServicePattern(svc); err != nil {
		return err
	}
	if svc == "*" {
		return nil
	}
	svcType, svcName := ParseServiceTarget(svc)
	if !isValidTARServiceType(svcType) {
		return fmt.Errorf("invalid service type %q in %q", svcType, svc)
	}
	if strings.Contains(svcName, "/") {
		return fmt.Errorf("invalid service format %q: path segments are not allowed in allowed_services (use allowed_paths)", svc)
	}
	if svcName != "*" && strings.Count(svcName, "*") > 1 {
		return fmt.Errorf("invalid service format %q: at most one wildcard is allowed", svc)
	}
	return nil
}

// ValidateTaskAuthorizationRule validates the structural limits and field
// grammars of a TaskAuthorizationRule. An empty rules list is valid and
// represents a fail-closed rule set that denies all requests.
func ValidateTaskAuthorizationRule(rule *TaskAuthorizationRule) error {
	if rule == nil {
		return fmt.Errorf("task authorization rule is nil")
	}
	if len(rule.GetName()) > MaxTARNameLength {
		return fmt.Errorf("name exceeds max length %d", MaxTARNameLength)
	}
	if !isPrintableASCIIString(rule.GetName()) {
		return fmt.Errorf("name must contain only printable ASCII characters")
	}
	if len(rule.GetDisplayName()) > MaxTARDescriptionLength {
		return fmt.Errorf("display_name exceeds max length %d", MaxTARDescriptionLength)
	}
	if hasASCIIControl(rule.GetDisplayName()) {
		return fmt.Errorf("display_name must not contain control characters")
	}
	if exp := rule.GetExpireTime(); exp != nil {
		if !exp.IsValid() {
			return fmt.Errorf("expire_time is invalid")
		}
		if exp.AsTime().Unix() <= 0 {
			return fmt.Errorf("expire_time must be after the Unix epoch")
		}
	}
	if len(rule.GetRules()) > MaxRulesPerTAR {
		return fmt.Errorf("rules count %d exceeds max %d", len(rule.GetRules()), MaxRulesPerTAR)
	}
	for i, r := range rule.GetRules() {
		if err := validateTaskRule(i, r); err != nil {
			return err
		}
	}
	// Runtime information-flow tainting & MCP manifest-pinning fields (5..8).
	if len(rule.GetTaintLabels()) > MaxEntriesPerTARList {
		return fmt.Errorf("taint_labels count %d exceeds max %d", len(rule.GetTaintLabels()), MaxEntriesPerTARList)
	}
	for i, lbl := range rule.GetTaintLabels() {
		if err := ValidateTaintLabel(lbl); err != nil {
			return fmt.Errorf("taint_labels[%d]: %w", i, err)
		}
	}
	if len(rule.GetDeniedRoles()) > MaxEntriesPerTARList {
		return fmt.Errorf("denied_roles count %d exceeds max %d", len(rule.GetDeniedRoles()), MaxEntriesPerTARList)
	}
	for i, dr := range rule.GetDeniedRoles() {
		if err := ValidateFlowRole(dr); err != nil {
			return fmt.Errorf("denied_roles[%d]: %w", i, err)
		}
	}
	if len(rule.GetPinnedToolManifests()) > MaxEntriesPerTARList {
		return fmt.Errorf("pinned_tool_manifests count %d exceeds max %d", len(rule.GetPinnedToolManifests()), MaxEntriesPerTARList)
	}
	for svc, digest := range rule.GetPinnedToolManifests() {
		if err := ValidatePinnedToolManifestKey(svc); err != nil {
			return fmt.Errorf("pinned_tool_manifests[%q]: %w", svc, err)
		}
		if len(digest) != sha256.Size {
			return fmt.Errorf("pinned_tool_manifests[%q]: digest must be %d bytes (got %d)", svc, sha256.Size, len(digest))
		}
	}
	return nil
}

func validateTaskRule(idx int, r *TaskRule) error {
	if r == nil {
		return fmt.Errorf("rule[%d] is nil", idx)
	}
	if len(r.GetDescription()) > MaxTARDescriptionLength {
		return fmt.Errorf("rule[%d]: description exceeds max length %d", idx, MaxTARDescriptionLength)
	}
	if hasASCIIControl(r.GetDescription()) {
		return fmt.Errorf("rule[%d]: description must not contain control characters", idx)
	}
	services := r.GetAllowedServices()
	if len(services) == 0 {
		return fmt.Errorf("rule[%d]: allowed_services must not be empty", idx)
	}
	if len(services) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_services count %d exceeds max %d", idx, len(services), MaxEntriesPerTARList)
	}
	for _, svc := range services {
		if err := ValidateTARServicePattern(svc); err != nil {
			return fmt.Errorf("rule[%d]: %w", idx, err)
		}
	}
	if len(r.GetAllowedResources()) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_resources count %d exceeds max %d", idx, len(r.GetAllowedResources()), MaxEntriesPerTARList)
	}
	for _, res := range r.GetAllowedResources() {
		if res == "" || len(res) > MaxTARResourceLength || hasASCIIControl(res) {
			return fmt.Errorf("rule[%d]: invalid allowed_resources entry %q", idx, res)
		}
	}
	op := r.GetOperation()
	if op == nil {
		return nil
	}
	if len(op.GetAllowedTools()) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_tools count %d exceeds max %d", idx, len(op.GetAllowedTools()), MaxEntriesPerTARList)
	}
	for _, tool := range op.GetAllowedTools() {
		if tool == "" || len(tool) > MaxTARNameLength || strings.ContainsAny(tool, "/?# \t\r\n") || !isPrintableASCIIString(tool) {
			return fmt.Errorf("rule[%d]: invalid tool name %q in allowed_tools", idx, tool)
		}
	}
	if len(op.GetAllowedMethods()) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_methods count %d exceeds max %d", idx, len(op.GetAllowedMethods()), MaxEntriesPerTARList)
	}
	for _, m := range op.GetAllowedMethods() {
		if !httpMethodSyntax.MatchString(m) {
			return fmt.Errorf("rule[%d]: method %q must be an uppercase HTTP method such as \"GET\"", idx, m)
		}
	}
	if len(op.GetAllowedPaths()) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_paths count %d exceeds max %d", idx, len(op.GetAllowedPaths()), MaxEntriesPerTARList)
	}
	for _, p := range op.GetAllowedPaths() {
		if len(p) > MaxTARNameLength {
			return fmt.Errorf("rule[%d]: path %q exceeds max length %d", idx, p, MaxTARNameLength)
		}
		if err := validateHTTPGrantPath(p); err != nil {
			return fmt.Errorf("rule[%d]: %w", idx, err)
		}
	}
	if len(op.GetAllowedPermissions()) > MaxEntriesPerTARList {
		return fmt.Errorf("rule[%d]: allowed_permissions count %d exceeds max %d", idx, len(op.GetAllowedPermissions()), MaxEntriesPerTARList)
	}
	for _, perm := range op.GetAllowedPermissions() {
		if perm == "" || len(perm) > MaxTARNameLength || strings.ContainsAny(perm, " \t\r\n") || !isPrintableASCIIString(perm) {
			return fmt.Errorf("rule[%d]: invalid permission %q in allowed_permissions", idx, perm)
		}
	}
	return nil
}

// EncodeTARBlockPayload validates and serializes a TaskAuthorizationRule into
// its canonical unpadded base64url string representation.
func EncodeTARBlockPayload(rule *TaskAuthorizationRule) (string, error) {
	if err := ValidateTaskAuthorizationRule(rule); err != nil {
		return "", err
	}
	if len(rule.GetRules()) == 0 {
		return "", fmt.Errorf("task authorization rule must contain at least one rule when attenuating")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(rule)
	if err != nil {
		return "", fmt.Errorf("marshal task authorization rule: %w", err)
	}
	if len(raw) == 0 || len(raw) > MaxTARBytes {
		return "", fmt.Errorf("serialized task authorization rule size %d out of range [1, %d]", len(raw), MaxTARBytes)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// EncodeTARBlockFact validates a TaskAuthorizationRule and returns the single
// tar_block("<base64url>") Datalog fact to append in a Biscuit block.
func EncodeTARBlockFact(rule *TaskAuthorizationRule) (biscuit.Fact, error) {
	encoded, err := EncodeTARBlockPayload(rule)
	if err != nil {
		return biscuit.Fact{}, err
	}
	return biscuit.Fact{
		Predicate: biscuit.Predicate{
			Name: FactTARBlock,
			IDs:  []biscuit.Term{biscuit.String(encoded)},
		},
	}, nil
}

// DecodeTARBlockPayload decodes an unpadded base64url string into a validated
// TaskAuthorizationRule, rejecting oversized payloads and unknown wire fields.
func DecodeTARBlockPayload(b64 string) (*TaskAuthorizationRule, error) {
	if b64 == "" {
		return nil, fmt.Errorf("empty tar_block payload")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url in tar_block: %w", err)
	}
	if len(raw) == 0 || len(raw) > MaxTARBytes {
		return nil, fmt.Errorf("tar_block protobuf size %d out of range [1, %d]", len(raw), MaxTARBytes)
	}
	var rule TaskAuthorizationRule
	if err := proto.Unmarshal(raw, &rule); err != nil {
		return nil, fmt.Errorf("unmarshal tar_block protobuf: %w", err)
	}
	if hasUnknownTARFields(&rule) {
		return nil, fmt.Errorf("tar_block protobuf contains unknown fields")
	}
	if err := ValidateTaskAuthorizationRule(&rule); err != nil {
		return nil, fmt.Errorf("invalid tar_block: %w", err)
	}
	return &rule, nil
}

func hasUnknownTARFields(rule *TaskAuthorizationRule) bool {
	if len(rule.ProtoReflect().GetUnknown()) > 0 {
		return true
	}
	if exp := rule.GetExpireTime(); exp != nil && len(exp.ProtoReflect().GetUnknown()) > 0 {
		return true
	}
	for _, r := range rule.GetRules() {
		if r == nil {
			continue
		}
		if len(r.ProtoReflect().GetUnknown()) > 0 {
			return true
		}
		if op := r.GetOperation(); op != nil && len(op.ProtoReflect().GetUnknown()) > 0 {
			return true
		}
	}
	return false
}

// ParseTARBlockSource validates that a Biscuit block's Datalog source text
// contains solely a single tar_block("<base64url>") fact (with optional
// trailing semicolon and whitespace) and decodes its TaskAuthorizationRule.
func ParseTARBlockSource(blockSource string) (*TaskAuthorizationRule, error) {
	m := TARBlockSourceRegex.FindStringSubmatch(strings.TrimSpace(blockSource))
	if len(m) != 2 {
		return nil, fmt.Errorf("appended block must contain solely a single tar_block(\"<base64url>\") fact")
	}
	return DecodeTARBlockPayload(m[1])
}

// MatchServicePattern reports whether a service pattern from
// TaskRule.allowed_services matches the target (reqType, reqName) using the
// exact same dot-anchored semantics as BuildServiceDatalogFact and
// BaselineSources.Rules:
//   - "*" matches every non-empty (reqType, reqName)
//   - "<type>://*" matches every non-empty reqName of <type>
//   - "<type>://*.<suffix>" matches reqName ending with ".<suffix>"
//   - "<type>://<prefix>.*" matches reqName starting with "<prefix>."
//   - "<type>://<exact>" matches reqName == "<exact>"
func MatchServicePattern(pattern, reqType, reqName string) bool {
	if reqType == "" || reqName == "" || pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	pType, pName := ParseServiceTarget(pattern)
	if pType == "" || pType != reqType || pName == "" {
		return false
	}
	if pName == "*" {
		return true
	}
	if strings.HasPrefix(pName, "*.") && !strings.HasSuffix(pName, ".*") {
		return strings.HasSuffix(reqName, pName[1:])
	}
	if strings.HasSuffix(pName, ".*") && !strings.HasPrefix(pName, "*.") {
		return strings.HasPrefix(reqName, pName[:len(pName)-1])
	}
	return reqName == pName
}

// IsSafeRequestHTTPPath reports whether reqPath is a normalized, leading-slash
// HTTP path free of dot segments ("." or "..", including %2e/%2f variants),
// consecutive/encoded double slashes ("//", "/%2f", "%2f%2f"), malformed
// percent-escapes, backslash/quote/NUL/control characters (raw or encoded),
// and query/fragment delimiters. It allows encoded slashes (%2F) and dots (%2E)
// inside non-traversal path segments (such as npm scoped packages or GCS object
// names).
func IsSafeRequestHTTPPath(reqPath string) bool {
	if !strings.HasPrefix(reqPath, "/") || strings.ContainsAny(reqPath, "?#") {
		return false
	}
	var b strings.Builder
	b.Grow(len(reqPath))
	for i := 0; i < len(reqPath); i++ {
		c := reqPath[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == '"' {
			return false
		}
		if c == '%' {
			if i+2 >= len(reqPath) {
				return false
			}
			hi, ok1 := unhexByte(reqPath[i+1])
			lo, ok2 := unhexByte(reqPath[i+2])
			if !ok1 || !ok2 {
				return false
			}
			v := (hi << 4) | lo
			if v < 0x20 || v == 0x7f || v == '\\' || v == '"' {
				return false
			}
			if v == '/' {
				b.WriteByte('/')
				i += 2
				continue
			}
			if v == '.' {
				b.WriteByte('.')
				i += 2
				continue
			}
			b.WriteString(reqPath[i : i+3])
			i += 2
			continue
		}
		b.WriteByte(c)
	}
	normalized := b.String()
	if strings.Contains(normalized, "//") {
		return false
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func unhexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// MatchHTTPPath reports whether a path pattern from TaskOperation.allowed_paths
// ("/exact" or "/prefix/*") matches reqPath using the same semantics as
// BuildHTTPGrantFacts and BaselineSources.HTTPRules.
func MatchHTTPPath(pattern, reqPath string) bool {
	if pattern == "" || !IsSafeRequestHTTPPath(reqPath) {
		return false
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(reqPath, strings.TrimSuffix(pattern, "*"))
	}
	return reqPath == pattern
}

// TaskRequestContext carries the wire attributes of a request evaluated
// against a chain of TaskAuthorizationRules.
type TaskRequestContext struct {
	ServiceType string
	ServiceName string

	// HasHTTP is true when the verifier handles the request as HTTP with
	// Method and Path taken from the wire. A CONNECT tunnel carries
	// Method == "CONNECT" and Path == "".
	HasHTTP bool
	Method  string
	Path    string

	// MCPTool is the tool name from params.name on an MCP tools/call request.
	MCPTool string

	// AllowMCPStreamInit permits an MCP session handshake (before tools/call)
	// to satisfy a rule whose only operation restriction is allowed_tools.
	// Every subsequent tools/call on the stream is evaluated with
	// AllowMCPStreamInit false and MCPTool set to params.name.
	AllowMCPStreamInit bool
}

// MatchTaskRule reports whether a single TaskRule permits req.
//
// Fail-closed semantics:
//   - allowed_services must have at least one entry matching (ServiceType, ServiceName).
//   - If operation.allowed_tools is non-empty, ServiceType must be "mcp" and
//     MCPTool must be in allowed_tools (unless AllowMCPStreamInit is true and
//     MCPTool is empty during stream setup).
//   - If operation.allowed_methods or operation.allowed_paths is non-empty,
//     the request must carry HTTP facts (HasHTTP && Method != "" &&
//     Method != "CONNECT" && Path != ""), and every non-empty axis must match.
//   - operation.allowed_permissions and rule.allowed_resources are opaque to
//     the wire PEP and consumed by CloudTokenExchanger at egress.
func MatchTaskRule(rule *TaskRule, req TaskRequestContext) bool {
	if rule == nil {
		return false
	}
	svcMatched := false
	for _, pattern := range rule.GetAllowedServices() {
		if MatchServicePattern(pattern, req.ServiceType, req.ServiceName) {
			svcMatched = true
			break
		}
	}
	if !svcMatched {
		return false
	}

	op := rule.GetOperation()
	if op == nil {
		return true
	}

	if tools := op.GetAllowedTools(); len(tools) > 0 {
		if req.ServiceType != "mcp" {
			return false
		}
		if req.MCPTool == "" {
			if !req.AllowMCPStreamInit {
				return false
			}
		} else if !slices.Contains(tools, req.MCPTool) {
			return false
		}
	}

	methods := op.GetAllowedMethods()
	paths := op.GetAllowedPaths()
	if len(methods) > 0 || len(paths) > 0 {
		if !req.HasHTTP || req.Method == "" || req.Method == "CONNECT" || !IsSafeRequestHTTPPath(req.Path) {
			return false
		}
		if len(methods) > 0 && !slices.Contains(methods, req.Method) {
			return false
		}
		if len(paths) > 0 {
			pathMatched := false
			for _, p := range paths {
				if MatchHTTPPath(p, req.Path) {
					pathMatched = true
					break
				}
			}
			if !pathMatched {
				return false
			}
		}
	}

	return true
}

// EvaluateTaskRules enforces the intersection of all appended
// TaskAuthorizationRule blocks in a Biscuit token:
//   - For each block, if expire_time is set and now > expire_time, the token
//     is rejected.
//   - For each block, at least one TaskRule in block.rules must match req; if
//     block.rules is empty or no rule matches, the request is denied.
func EvaluateTaskRules(blocks []*TaskAuthorizationRule, req TaskRequestContext, now time.Time) error {
	for i, block := range blocks {
		if block == nil {
			return fmt.Errorf("tar_block[%d] is nil", i+1)
		}
		if exp := block.GetExpireTime(); exp != nil {
			if !exp.IsValid() || exp.AsTime().Unix() <= 0 {
				return fmt.Errorf("tar_block[%d] has invalid expire_time", i+1)
			}
			if now.After(exp.AsTime()) {
				return fmt.Errorf("tar_block[%d] (%q) expired at %s", i+1, block.GetName(), exp.AsTime().UTC().Format(time.RFC3339))
			}
		}
		matched := false
		for _, r := range block.GetRules() {
			if MatchTaskRule(r, req) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("tar_block[%d] (%q) denied request to %s://%s", i+1, block.GetName(), req.ServiceType, req.ServiceName)
		}
	}
	return nil
}

// EvaluateTaskRulesForDestination verifies that every appended
// TaskAuthorizationRule block in blocks is unexpired at now and contains at
// least one TaskRule whose allowed_services matches (serviceType, serviceName).
// Used by control-plane destination-level checks (e.g. POST /sts/token) where
// per-request HTTP method and path constraints have already been enforced by
// the egress node PEP.
func EvaluateTaskRulesForDestination(blocks []*TaskAuthorizationRule, serviceType, serviceName string, now time.Time) error {
	for i, block := range blocks {
		if block == nil {
			return fmt.Errorf("tar_block[%d] is nil", i+1)
		}
		if exp := block.GetExpireTime(); exp != nil {
			if !exp.IsValid() || exp.AsTime().Unix() <= 0 {
				return fmt.Errorf("tar_block[%d] has invalid expire_time", i+1)
			}
			if now.After(exp.AsTime()) {
				return fmt.Errorf("tar_block[%d] (%q) expired at %s", i+1, block.GetName(), exp.AsTime().UTC().Format(time.RFC3339))
			}
		}
		matched := false
		for _, r := range block.GetRules() {
			if r == nil {
				continue
			}
			if op := r.GetOperation(); op != nil && len(op.GetAllowedTools()) > 0 && serviceType != "mcp" {
				continue
			}
			for _, pattern := range r.GetAllowedServices() {
				if MatchServicePattern(pattern, serviceType, serviceName) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return fmt.Errorf("tar_block[%d] (%q) denied request to %s://%s", i+1, block.GetName(), serviceType, serviceName)
		}
	}
	return nil
}

// EffectiveTARExpiration returns the earliest expiration time across the
// authority block's expiration and every appended TaskAuthorizationRule's
// expire_time.
func EffectiveTARExpiration(authorityExp time.Time, blocks []*TaskAuthorizationRule) time.Time {
	effective := authorityExp
	for _, block := range blocks {
		exp := block.GetExpireTime()
		if block == nil || exp == nil || !exp.IsValid() || exp.AsTime().Unix() <= 0 {
			continue
		}
		t := exp.AsTime()
		if effective.IsZero() || t.Before(effective) {
			effective = t
		}
	}
	return effective
}

// BuildTARFromOAuthParams constructs and validates a TaskAuthorizationRule from
// OAuth 2.1 / RFC 8693 / RFC 8707 request parameters:
//   - optionsParam: optional base64url-serialized TaskAuthorizationRule protobuf
//     (or JSON object when starting with '{').
//   - resources: optional RFC 8707 resource indicators (e.g. "mcp://weather").
//   - scope: optional space-delimited scope tokens ("mcp://...", "tool:<name>",
//     "method:<HTTP_METHOD>", "path:<prefix>", "perm:<permission>").
//
// Returns (nil, nil) if none of optionsParam, resources, or scope narrow the token.
func BuildTARFromOAuthParams(defaultName, optionsParam string, resources []string, scope string, expireTime *timestamppb.Timestamp) (*TaskAuthorizationRule, error) {
	optionsParam = strings.TrimSpace(optionsParam)
	var tar *TaskAuthorizationRule
	if optionsParam != "" {
		if strings.HasPrefix(optionsParam, "{") {
			var parsed TaskAuthorizationRule
			if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal([]byte(optionsParam), &parsed); err != nil {
				return nil, fmt.Errorf("invalid options JSON: %w", err)
			}
			tar = &parsed
		} else {
			decoded, err := DecodeTARBlockPayload(optionsParam)
			if err != nil {
				return nil, fmt.Errorf("invalid options tar_block: %w", err)
			}
			tar = decoded
		}
	}

	var services []string
	for _, r := range resources {
		r = strings.TrimSpace(r)
		if r != "" {
			services = append(services, r)
		}
	}
	var tools, methods, paths, perms []string
	for _, tok := range strings.Fields(scope) {
		switch {
		case strings.HasPrefix(tok, "tool:"):
			tools = append(tools, strings.TrimPrefix(tok, "tool:"))
		case strings.HasPrefix(tok, "method:"):
			methods = append(methods, strings.TrimPrefix(tok, "method:"))
		case strings.HasPrefix(tok, "path:"):
			paths = append(paths, strings.TrimPrefix(tok, "path:"))
		case strings.HasPrefix(tok, "perm:"):
			perms = append(perms, strings.TrimPrefix(tok, "perm:"))
		case strings.HasPrefix(tok, "permission:"):
			perms = append(perms, strings.TrimPrefix(tok, "permission:"))
		case strings.Contains(tok, "://") || tok == "*":
			services = append(services, tok)
		default:
			return nil, fmt.Errorf("unrecognized scope token %q", tok)
		}
	}

	if tar == nil {
		if len(services) == 0 && len(tools) == 0 && len(methods) == 0 && len(paths) == 0 && len(perms) == 0 {
			return nil, nil
		}
		if len(services) == 0 {
			return nil, fmt.Errorf("resource or service scope is required when specifying operation scopes")
		}
		name := strings.TrimSpace(defaultName)
		if name == "" {
			name = "oauth-task"
		}
		rule := &TaskRule{
			AllowedServices: services,
		}
		if len(tools) > 0 || len(methods) > 0 || len(paths) > 0 || len(perms) > 0 {
			rule.Operation = &TaskOperation{
				AllowedTools:       tools,
				AllowedMethods:     methods,
				AllowedPaths:       paths,
				AllowedPermissions: perms,
			}
		}
		tar = &TaskAuthorizationRule{
			Name:       name,
			ExpireTime: expireTime,
			Rules:      []*TaskRule{rule},
		}
	} else {
		if len(services) > 0 || len(tools) > 0 || len(methods) > 0 || len(paths) > 0 || len(perms) > 0 {
			return nil, fmt.Errorf("cannot combine options parameter with resource or scope parameters")
		}
		if tar.Name == "" && defaultName != "" {
			tar.Name = defaultName
		}
		if expireTime != nil {
			if tar.ExpireTime == nil || (expireTime.IsValid() && tar.ExpireTime.IsValid() && expireTime.AsTime().Before(tar.ExpireTime.AsTime())) {
				tar.ExpireTime = expireTime
			}
		}
	}

	if err := ValidateTaskAuthorizationRule(tar); err != nil {
		return nil, err
	}
	if len(tar.GetRules()) == 0 {
		return nil, fmt.Errorf("task authorization rule must contain at least one rule")
	}
	return tar, nil
}
