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
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"google.golang.org/protobuf/proto"
)

// credentialNameSyntax bounds a credential name to one safe file name: the
// serving node resolves it under its secrets directory, so it must not be
// able to name a path.
var credentialNameSyntax = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

var (
	httpHeaderTokenSyntax    = regexp.MustCompile(`^[a-zA-Z0-9!#$%&'*+.^_` + "`" + `|~-]{1,64}$`)
	httpMethodTokenSyntax    = regexp.MustCompile(`^[A-Z]{2,16}$`)
	sigLabelSyntax           = regexp.MustCompile(`^[a-z*][a-z0-9_.*-]{0,31}$`)
	sigTagSyntax             = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,64}$`)
	modelArmorTemplateSyntax = regexp.MustCompile(`^projects/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}/locations/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/templates/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// ValidateModelArmorTemplate checks that tmpl is a canonical GCP Model Armor
// template resource name (projects/<project>/locations/<location>/templates/<template>)
// with safe identifier characters and no path traversal or URL injection characters.
func ValidateModelArmorTemplate(tmpl string) error {
	if strings.TrimSpace(tmpl) == "" {
		return fmt.Errorf("model_armor.template is required")
	}
	if strings.Contains(tmpl, "..") || !modelArmorTemplateSyntax.MatchString(tmpl) {
		return fmt.Errorf("model_armor.template %q must match projects/<project>/locations/<location>/templates/<template>", tmpl)
	}
	return nil
}

const (
	// DefaultEgressSigningMaxBodyBytes bounds request bodies buffered for
	// transforms and RFC 9530 Content-Digest when max_body_bytes is unset.
	DefaultEgressSigningMaxBodyBytes = 4 * 1024 * 1024
	// MaxEgressSigningMaxBodyBytes is the hard upper cap for max_body_bytes.
	MaxEgressSigningMaxBodyBytes = 16 * 1024 * 1024
	// MaxEgressTransformsPerDestination caps declarative transforms per destination.
	MaxEgressTransformsPerDestination = 16
	// MaxEgressJSONMutationsPerTransform caps JSON mutations per transform.
	MaxEgressJSONMutationsPerTransform = 16
	// MaxEgressJSONPathDepth caps nested JSON object path segments.
	MaxEgressJSONPathDepth = 16
)

// EgressPublishesDocuments reports whether d requires serving nodes to publish
// signed read-only ingress documents in the mesh directory.
func EgressPublishesDocuments(d *EgressDestination) bool {
	if d == nil {
		return false
	}
	return d.GetSigning().GetPublishPublicKey() || len(d.GetIngressDocuments()) > 0
}

// EgressStaticSecret returns the static secret file name configured on d,
// whether specified via broker.static_secret or the shorthand credential field.
func EgressStaticSecret(d *EgressDestination) string {
	if s := d.GetBroker().GetStaticSecret(); s != "" {
		return s
	}
	return d.GetCredential()
}

// ValidateEgressDestination checks one PolicyConfig.egress entry. roleNames
// are the roles the same document defines, so served_by can be checked
// against them; a label entry is checked for form only.
func ValidateEgressDestination(d *EgressDestination, roleNames map[string]bool) error {
	if d == nil {
		return fmt.Errorf("egress entry is nil")
	}
	if err := ValidateEgressName(d.GetName()); err != nil {
		return err
	}
	if d.GetTargetUrl() != "" {
		if err := validateEgressTargetURL(d.GetTargetUrl()); err != nil {
			return fmt.Errorf("egress %q: %w", d.GetName(), err)
		}
	}
	if d.GetCredential() != "" && !credentialNameSyntax.MatchString(d.GetCredential()) {
		return fmt.Errorf("egress %q: credential %q must be a name of 1-64 chars of [a-zA-Z0-9_.-], not a path or a value", d.GetName(), d.GetCredential())
	}
	if b := d.GetBroker(); b != nil {
		if d.GetCredential() != "" && (b.GetStaticSecret() == "" || b.GetStaticSecret() != d.GetCredential()) {
			return fmt.Errorf("egress %q: cannot set both credential and broker", d.GetName())
		}
		switch kind := b.GetKind().(type) {
		case *CredentialBroker_StaticSecret:
			if kind.StaticSecret != "" && !credentialNameSyntax.MatchString(kind.StaticSecret) {
				return fmt.Errorf("egress %q: broker.static_secret %q must be a name of 1-64 chars of [a-zA-Z0-9_.-], not a path or a value", d.GetName(), kind.StaticSecret)
			}
		case *CredentialBroker_OidcFederation:
			if kind.OidcFederation == nil || strings.TrimSpace(kind.OidcFederation.GetAudience()) == "" {
				return fmt.Errorf("egress %q: broker.oidc_federation.audience is required", d.GetName())
			}
			if ep := kind.OidcFederation.GetTokenEndpoint(); ep != "" {
				if err := validateEgressTargetURL(ep); err != nil {
					return fmt.Errorf("egress %q: broker.oidc_federation.token_endpoint: %w", d.GetName(), err)
				}
			}
		case *CredentialBroker_AwsAssumeRole:
			if kind.AwsAssumeRole == nil || strings.TrimSpace(kind.AwsAssumeRole.GetRoleArn()) == "" {
				return fmt.Errorf("egress %q: broker.aws_assume_role.role_arn is required", d.GetName())
			}
		case *CredentialBroker_PlatformIdentity:
			// PlatformIdentity uses node metadata server; scopes are optional.
		}
	}
	if d.GetMode() == EgressMode_EGRESS_MODE_TCP && len(d.GetPorts()) == 0 {
		return fmt.Errorf("egress %q: mode EGRESS_MODE_TCP requires at least one port in ports", d.GetName())
	}
	for _, p := range d.GetPorts() {
		if p == 0 || p > 65535 {
			return fmt.Errorf("egress %q: port %d must be in 1..65535", d.GetName(), p)
		}
	}
	for i, ins := range d.GetInspection().GetInspectors() {
		if ins == nil {
			return fmt.Errorf("egress %q: inspector[%d] is nil", d.GetName(), i)
		}
		switch kind := ins.GetKind().(type) {
		case *Inspector_ModelArmor:
			if kind.ModelArmor == nil {
				return fmt.Errorf("egress %q: inspector[%d].model_armor.template is required", d.GetName(), i)
			}
			if err := ValidateModelArmorTemplate(kind.ModelArmor.GetTemplate()); err != nil {
				return fmt.Errorf("egress %q: inspector[%d].%w", d.GetName(), i, err)
			}
		case *Inspector_ExtProc:
			if kind.ExtProc == nil || strings.TrimSpace(kind.ExtProc.GetTarget()) == "" {
				return fmt.Errorf("egress %q: inspector[%d].ext_proc.target is required", d.GetName(), i)
			}
			if ca := kind.ExtProc.GetCa(); ca != "" && !credentialNameSyntax.MatchString(ca) {
				return fmt.Errorf("egress %q: inspector[%d].ext_proc.ca %q must be a file name in the secrets directory", d.GetName(), i, ca)
			}
			if cc := kind.ExtProc.GetClientCertificate(); cc != "" && !credentialNameSyntax.MatchString(cc) {
				return fmt.Errorf("egress %q: inspector[%d].ext_proc.client_certificate %q must be a file name in the secrets directory", d.GetName(), i, cc)
			}
		default:
			return fmt.Errorf("egress %q: inspector[%d] must specify model_armor or ext_proc", d.GetName(), i)
		}
	}
	if err := validateHTTPMessageSignature(d.GetName(), d.GetMode(), d.GetSigning()); err != nil {
		return err
	}
	if err := validateEgressTransforms(d.GetName(), d.GetMode(), d.GetTransforms()); err != nil {
		return err
	}
	if err := validateEgressIngressDocuments(d.GetName(), d.GetMode(), d.GetIngressDocuments()); err != nil {
		return err
	}
	if len(d.GetServedBy()) == 0 {
		return fmt.Errorf("egress %q: served_by must select at least one role or label", d.GetName())
	}
	for _, sel := range d.GetServedBy() {
		if key, value, isLabel := strings.Cut(sel, "="); isLabel {
			if err := ValidateLabelKey(key); err != nil {
				return fmt.Errorf("egress %q: served_by %q: %w", d.GetName(), sel, err)
			}
			if err := ValidateLabelValue(value); err != nil {
				return fmt.Errorf("egress %q: served_by %q: %w", d.GetName(), sel, err)
			}
			continue
		}
		if !roleNames[sel] {
			return fmt.Errorf("egress %q: served_by %q is neither a role in this policy nor a key=value label", d.GetName(), sel)
		}
	}
	if err := ValidateHardwareTier(d.GetMinHwTier()); err != nil {
		return fmt.Errorf("egress %q: min_hw_tier: %w", d.GetName(), err)
	}
	if err := ValidateHardwareTier(d.GetMinServerHwTier()); err != nil {
		return fmt.Errorf("egress %q: min_server_hw_tier: %w", d.GetName(), err)
	}
	if err := ValidateHardwareCapMask(d.GetRequiredHwCaps()); err != nil {
		return fmt.Errorf("egress %q: required_hw_caps: %w", d.GetName(), err)
	}
	if err := ValidateHardwareCapMask(d.GetRequiredServerHwCaps()); err != nil {
		return fmt.Errorf("egress %q: required_server_hw_caps: %w", d.GetName(), err)
	}
	if len(d.GetFlowRoles()) > MaxEntriesPerTARList {
		return fmt.Errorf("egress %q: flow_roles count %d exceeds max %d", d.GetName(), len(d.GetFlowRoles()), MaxEntriesPerTARList)
	}
	for i, fr := range d.GetFlowRoles() {
		if err := ValidateFlowRole(fr); err != nil {
			return fmt.Errorf("egress %q: flow_roles[%d]: %w", d.GetName(), i, err)
		}
	}
	if len(d.GetTaintLabels()) > MaxEntriesPerTARList {
		return fmt.Errorf("egress %q: taint_labels count %d exceeds max %d", d.GetName(), len(d.GetTaintLabels()), MaxEntriesPerTARList)
	}
	for i, lbl := range d.GetTaintLabels() {
		if err := ValidateTaintLabel(lbl); err != nil {
			return fmt.Errorf("egress %q: taint_labels[%d]: %w", d.GetName(), i, err)
		}
	}
	return nil
}

// ValidateEgressName checks a destination name: a lowercase hostname with no
// wildcard, port or path. It is the service name of egress://<name>, so it
// must also be valid there.
func ValidateEgressName(name string) error {
	if name == "" {
		return fmt.Errorf("egress entry has no name")
	}
	if name != NormalizeMeshHost(name) {
		return fmt.Errorf("egress name %q must be lowercase with no trailing dot", name)
	}
	if strings.ContainsAny(name, "*:/") {
		return fmt.Errorf("egress name %q must be one hostname: no wildcard, port or path", name)
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return fmt.Errorf("egress name %q must be a hostname, not an IP address", name)
	}
	if err := ValidateServiceFormat(EgressServicePrefix + name); err != nil {
		return err
	}
	return nil
}

// ValidateEgressServicePattern checks an egress entry of allowed_services,
// allowed_publish or http.service. The generic service validator accepts a
// path and any case, which for the other types name a service that may
// exist; an egress name is a hostname, matched against a lowercase
// destination name, so a path, a port, uppercase or a trailing dot would
// compile to a grant that matches nothing. Entries of other types pass
// through unchanged.
func ValidateEgressServicePattern(svc string) error {
	svcType, name := ParseServiceTarget(svc)
	if svcType != ServiceTypeStringEgress {
		return nil
	}
	if err := ValidateServiceFormat(svc); err != nil {
		return err
	}
	if name == "*" {
		return nil
	}
	if strings.ContainsAny(name, ":/") {
		return fmt.Errorf("invalid egress pattern %q: a destination is a hostname, without a scheme, a port or a path (write the path in the role's http entry)", svc)
	}
	if name != NormalizeMeshHost(name) {
		return fmt.Errorf("invalid egress pattern %q: destination names are lowercase with no trailing dot", svc)
	}
	return nil
}

// validateEgressTargetURL accepts an http or https URL with a host and no
// credential; a credential is named by EgressDestination.credential and
// resolved on the serving node.
func validateEgressTargetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid target_url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("target_url %q must use http or https", raw)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("target_url %q has no host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("target_url must not carry a credential; name one in credential instead")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("target_url %q must not carry a query or a fragment", raw)
	}
	return nil
}

// EgressTargetURL is where the serving node forwards requests for d:
// target_url when set, otherwise https on the destination name.
func EgressTargetURL(d *EgressDestination) string {
	if d.GetTargetUrl() != "" {
		return d.GetTargetUrl()
	}
	return "https://" + d.GetName()
}

// EgressServedBy reports whether a node with these roles and labels is
// selected to serve d.
func EgressServedBy(d *EgressDestination, roles []string, labels map[string]string) bool {
	for _, sel := range d.GetServedBy() {
		if key, value, isLabel := strings.Cut(sel, "="); isLabel {
			if labels[key] == value {
				return true
			}
			continue
		}
		for _, r := range roles {
			if r == sel {
				return true
			}
		}
	}
	return false
}

// EgressServedByWithHardware reports whether a node with these roles, labels,
// and verified hardware posture is selected and eligible to serve d.
func EgressServedByWithHardware(d *EgressDestination, roles []string, labels map[string]string, serverTier HardwareTier, serverCaps uint64) bool {
	if !EgressServedBy(d, roles, labels) {
		return false
	}
	if d.GetMinServerHwTier() != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		if !HardwareTierMeetsMin(HardwareTierRank(serverTier), d.GetMinServerHwTier()) {
			return false
		}
	}
	if d.GetRequiredServerHwCaps() != 0 {
		if !HardwareCapMaskSatisfies(serverCaps, d.GetRequiredServerHwCaps()) {
			return false
		}
	}
	return true
}

// WithEgressPublish returns policyRoles with the egress destinations a node
// with these roles and labels serves added to what it may publish: served_by
// is who may serve a destination, and the record the node announces for it
// needs the grant like any other. The role entries are copied, never
// changed in place; a role the policy does not define gets an entry that
// grants publishing alone.
func WithEgressPublish(policyRoles []*PolicyRole, egress []*EgressDestination, roles []string, labels map[string]string) []*PolicyRole {
	return WithEgressPublishWithHardware(policyRoles, egress, roles, labels, HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, 0)
}

// WithEgressPublishWithHardware is WithEgressPublish gated on the serving
// node's verified hardware tier and capability mask.
func WithEgressPublishWithHardware(policyRoles []*PolicyRole, egress []*EgressDestination, roles []string, labels map[string]string, serverTier HardwareTier, serverCaps uint64) []*PolicyRole {
	var served []string
	publishDocs := false
	for _, d := range egress {
		if d == nil || ValidateEgressName(d.GetName()) != nil {
			continue
		}
		if EgressServedByWithHardware(d, roles, labels, serverTier, serverCaps) {
			served = append(served, ServiceTypeStringEgress+"://"+d.GetName())
			if EgressPublishesDocuments(d) {
				publishDocs = true
			}
		}
	}
	if len(served) == 0 || len(roles) == 0 {
		return policyRoles
	}
	out := make([]*PolicyRole, 0, len(policyRoles)+1)
	found := false
	for _, pr := range policyRoles {
		if pr != nil && pr.GetName() == roles[0] {
			cp := proto.Clone(pr).(*PolicyRole)
			cp.AllowedPublish = append(cp.AllowedPublish, served...)
			if publishDocs {
				cp.AllowIngressDocuments = true
			}
			out = append(out, cp)
			found = true
			continue
		}
		out = append(out, pr)
	}
	if !found {
		out = append(out, &PolicyRole{Name: roles[0], AllowedPublish: served, AllowIngressDocuments: publishDocs})
	}
	return out
}

// BuildEgressServingRules grants each destination to the nodes that serve it:
// granted_service_exact("egress", name) and granted_publish_exact("egress", name)
// <- role(r) or <- label(k, v) for every served_by entry (gated on
// min_server_hw_tier and required_server_hw_caps when configured), and emits
// caller hw_policy_violation rules for min_hw_tier and required_hw_caps.
// Destinations with signing.publish_public_key or ingress_documents also derive
// granted_ingress_documents(true) so serving nodes may publish signed
// read-only documents in the mesh directory.
func BuildEgressServingRules(egress []*EgressDestination) []PolicyRule {
	var rules []PolicyRule
	addTextRule := func(text string) {
		if r, err := parser.FromStringRule(text); err == nil {
			rules = append(rules, PolicyRule{Rule: r, Text: text})
		}
	}
	for _, d := range egress {
		if d == nil || ValidateEgressName(d.GetName()) != nil {
			continue
		}
		if ValidateHardwareTier(d.GetMinHwTier()) != nil || ValidateHardwareTier(d.GetMinServerHwTier()) != nil ||
			ValidateHardwareCapMask(d.GetRequiredHwCaps()) != nil || ValidateHardwareCapMask(d.GetRequiredServerHwCaps()) != nil {
			continue
		}
		destination := []biscuit.Term{biscuit.String(ServiceTypeStringEgress), biscuit.String(d.GetName())}
		heads := []biscuit.Predicate{
			{Name: FactGrantedServiceExact, IDs: destination},
			{Name: FactGrantedPublishExact, IDs: destination},
		}
		if EgressPublishesDocuments(d) {
			heads = append(heads, MarkerFact(FactGrantedIngressDocuments).Predicate)
		}
		var serverHWSuffix strings.Builder
		if d.GetMinServerHwTier() != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			fmt.Fprintf(&serverHWSuffix, ", %s($sr), $sr <= %d", FactEffectiveHWRank, HardwareTierRank(d.GetMinServerHwTier()))
		}
		if d.GetRequiredServerHwCaps() != 0 {
			fmt.Fprintf(&serverHWSuffix, ", %s($sc), ($sc & %d) == %d", FactEffectiveHWCapsMask, d.GetRequiredServerHwCaps(), d.GetRequiredServerHwCaps())
		}
		hasServerHW := serverHWSuffix.Len() > 0
		for _, sel := range d.GetServedBy() {
			var body biscuit.Predicate
			if key, value, isLabel := strings.Cut(sel, "="); isLabel {
				if ValidateLabelKey(key) != nil || ValidateLabelValue(value) != nil {
					continue
				}
				body = biscuit.Predicate{Name: FactLabel, IDs: []biscuit.Term{biscuit.String(key), biscuit.String(value)}}
			} else {
				if ValidateRoleName(sel) != nil {
					continue
				}
				body = biscuit.Predicate{Name: FactRole, IDs: []biscuit.Term{biscuit.String(sel)}}
			}
			for _, head := range heads {
				if !hasServerHW {
					r := biscuit.Rule{Head: head, Body: []biscuit.Predicate{body}}
					rules = append(rules, PolicyRule{Rule: r, Text: renderRule(r)})
					continue
				}
				addTextRule(fmt.Sprintf("%s <- %s%s", head.String(), body.String(), serverHWSuffix.String()))
			}
		}

		// Server hardware floor and capability rejection rules on publish("egress", name)
		// so pre-minted Block-0 granted_publish_* facts are overridden when policy
		// tightens or a serving node is dynamically downgraded via auditor_tier_floor.
		pubPred := fmt.Sprintf(`%s(%s, %s)`, FactPublish, strconv.Quote(ServiceTypeStringEgress), strconv.Quote(d.GetName()))
		if d.GetMinServerHwTier() != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			addTextRule(fmt.Sprintf(`%s(%s) <- %s, %s($r), $r > %d`,
				FactHWPolicyViolation, strconv.Quote("egress:"+d.GetName()+":min_server_hw_tier"), pubPred, FactEffectiveHWRank, HardwareTierRank(d.GetMinServerHwTier())))
		}
		if d.GetRequiredServerHwCaps() != 0 {
			addTextRule(fmt.Sprintf(`%s(%s) <- %s, %s($m), ($m & %d) != %d`,
				FactHWPolicyViolation, strconv.Quote("egress:"+d.GetName()+":required_server_hw_caps"), pubPred, FactEffectiveHWCapsMask, d.GetRequiredServerHwCaps(), d.GetRequiredServerHwCaps()))
		}

		// Caller hardware floor and capability rules for egress://<name>.
		svcPred := fmt.Sprintf(`%s(%s, %s)`, FactService, strconv.Quote(ServiceTypeStringEgress), strconv.Quote(d.GetName()))
		if d.GetMinHwTier() != HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			addTextRule(fmt.Sprintf(`%s(%s) <- %s, %s($r), $r > %d`,
				FactHWPolicyViolation, strconv.Quote("egress:"+d.GetName()+":min_hw_tier"), svcPred, FactEffectiveHWRank, HardwareTierRank(d.GetMinHwTier())))
		}
		if d.GetRequiredHwCaps() != 0 {
			addTextRule(fmt.Sprintf(`%s(%s) <- %s, %s($m), ($m & %d) != %d`,
				FactHWPolicyViolation, strconv.Quote("egress:"+d.GetName()+":required_hw_caps"), svcPred, FactEffectiveHWCapsMask, d.GetRequiredHwCaps(), d.GetRequiredHwCaps()))
		}
		if HardwareTierRequiresHWPoP(d.GetMinHwTier()) {
			addTextRule(fmt.Sprintf(`%s(true) <- %s`, FactRequireHWPoP, svcPred))
		}
	}
	return rules
}

func validateHTTPMessageSignature(destName string, mode EgressMode, sig *HTTPMessageSignature) error {
	if sig == nil {
		return nil
	}
	if mode == EgressMode_EGRESS_MODE_TCP {
		return fmt.Errorf("egress %q: signing is not supported in EGRESS_MODE_TCP", destName)
	}
	if sig.GetKey() == "" || !credentialNameSyntax.MatchString(sig.GetKey()) {
		return fmt.Errorf("egress %q: signing.key %q must be a file name of 1-64 chars of [a-zA-Z0-9_.-], not a path or a value", destName, sig.GetKey())
	}
	if label := sig.GetLabel(); label != "" && !sigLabelSyntax.MatchString(label) {
		return fmt.Errorf("egress %q: signing.label %q is not a valid RFC 8941 signature label", destName, label)
	}
	if tag := sig.GetTag(); tag != "" && !sigTagSyntax.MatchString(tag) {
		return fmt.Errorf("egress %q: signing.tag %q has invalid characters", destName, tag)
	}
	for _, h := range sig.GetExtraHeaders() {
		if h == "" || strings.HasPrefix(h, "@") || strings.HasPrefix(h, ":") || h != strings.ToLower(h) || !httpHeaderTokenSyntax.MatchString(h) {
			return fmt.Errorf("egress %q: signing.extra_headers entry %q must be a lowercase HTTP header name", destName, h)
		}
	}
	if u := sig.GetKeyDirectoryUrl(); u != "" {
		if strings.ContainsAny(u, "\"\\;,\r\n\x00") {
			return fmt.Errorf("egress %q: signing.key_directory_url contains forbidden structured-field characters", destName)
		}
		checkURL := u
		if strings.HasPrefix(u, "{{ingress_url}}") {
			rest := strings.TrimPrefix(u, "{{ingress_url}}")
			if rest != "" && !strings.HasPrefix(rest, "/") {
				return fmt.Errorf("egress %q: signing.key_directory_url {{ingress_url}} prefix must be followed by '/' or end of string", destName)
			}
			checkURL = "https://ingress.invalid" + rest
		}
		if strings.Contains(checkURL, "{{") || strings.Contains(checkURL, "}}") {
			return fmt.Errorf("egress %q: signing.key_directory_url only supports the {{ingress_url}} template prefix", destName)
		}
		if err := validateEgressTargetURL(checkURL); err != nil {
			return fmt.Errorf("egress %q: signing.key_directory_url: %w", destName, err)
		}
	}
	if sig.GetMaxBodyBytes() > MaxEgressSigningMaxBodyBytes {
		return fmt.Errorf("egress %q: signing.max_body_bytes %d exceeds maximum %d", destName, sig.GetMaxBodyBytes(), MaxEgressSigningMaxBodyBytes)
	}
	return nil
}

func isProtectedEgressTransformHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "cookie", "host", "content-digest", "repr-digest",
		"content-length", "content-encoding", "transfer-encoding", "connection",
		"keep-alive", "proxy-connection", "te", "trailer", "upgrade",
		"proxy-authorization", "forwarded":
		return true
	}
	if strings.HasPrefix(lower, "signature") {
		return true
	}
	if strings.HasPrefix(lower, "x-mesh-") || strings.HasPrefix(lower, "x-forwarded-") || strings.EqualFold(lower, HeaderPeerID) {
		return true
	}
	return false
}

func validateEgressTransformHeaderMap(destName string, idx int, field string, headers map[string]string) error {
	for k, v := range headers {
		if !httpHeaderTokenSyntax.MatchString(k) {
			return fmt.Errorf("egress %q: transforms[%d].%s has invalid header name %q", destName, idx, field, k)
		}
		if isProtectedEgressTransformHeader(k) {
			return fmt.Errorf("egress %q: transforms[%d].%s cannot modify protected header %q", destName, idx, field, k)
		}
		if strings.ContainsAny(v, "\r\n\x00") || len(v) > MaxIngressDocumentHeaderValueLen {
			return fmt.Errorf("egress %q: transforms[%d].%s[%q] contains forbidden control characters or exceeds max length", destName, idx, field, k)
		}
	}
	return nil
}

func validateEgressTransforms(destName string, mode EgressMode, transforms []*EgressTransform) error {
	if len(transforms) == 0 {
		return nil
	}
	if mode == EgressMode_EGRESS_MODE_TCP {
		return fmt.Errorf("egress %q: transforms are not supported in EGRESS_MODE_TCP", destName)
	}
	if len(transforms) > MaxEgressTransformsPerDestination {
		return fmt.Errorf("egress %q: %d transforms exceeds max %d", destName, len(transforms), MaxEgressTransformsPerDestination)
	}
	for i, tr := range transforms {
		if tr == nil {
			return fmt.Errorf("egress %q: transforms[%d] is nil", destName, i)
		}
		if m := tr.GetMatch(); m != nil {
			for _, method := range m.GetMethods() {
				if !httpMethodTokenSyntax.MatchString(method) {
					return fmt.Errorf("egress %q: transforms[%d].match.methods has invalid method %q", destName, i, method)
				}
			}
			if pp := m.GetPathPrefix(); pp != "" {
				if !strings.HasPrefix(pp, "/") || HasDotSegment(pp) || strings.ContainsAny(pp, "\r\n\x00") {
					return fmt.Errorf("egress %q: transforms[%d].match.path_prefix %q must start with '/' and contain no dot segments", destName, i, pp)
				}
			}
			if len(m.GetJsonEquals()) > 8 {
				return fmt.Errorf("egress %q: transforms[%d].match.json_equals has too many entries (max 8)", destName, i)
			}
			for k := range m.GetJsonEquals() {
				if strings.TrimSpace(k) == "" {
					return fmt.Errorf("egress %q: transforms[%d].match.json_equals has empty field path", destName, i)
				}
			}
		}
		if err := validateEgressTransformHeaderMap(destName, i, "set_headers", tr.GetSetHeaders()); err != nil {
			return err
		}
		if err := validateEgressTransformHeaderMap(destName, i, "default_headers", tr.GetDefaultHeaders()); err != nil {
			return err
		}
		if len(tr.GetSetJson()) > MaxEgressJSONMutationsPerTransform {
			return fmt.Errorf("egress %q: transforms[%d].set_json has %d entries, max %d", destName, i, len(tr.GetSetJson()), MaxEgressJSONMutationsPerTransform)
		}
		for j, mut := range tr.GetSetJson() {
			if mut == nil || len(mut.GetPath()) == 0 || len(mut.GetPath()) > MaxEgressJSONPathDepth {
				return fmt.Errorf("egress %q: transforms[%d].set_json[%d].path must have 1..%d segments", destName, i, j, MaxEgressJSONPathDepth)
			}
			for _, seg := range mut.GetPath() {
				if seg == "" {
					return fmt.Errorf("egress %q: transforms[%d].set_json[%d].path contains empty segment", destName, i, j)
				}
			}
		}
		if len(tr.GetSetHeaders()) == 0 && len(tr.GetDefaultHeaders()) == 0 && len(tr.GetSetJson()) == 0 {
			return fmt.Errorf("egress %q: transforms[%d] must specify set_headers, default_headers, or set_json", destName, i)
		}
	}
	return nil
}

func validateEgressIngressDocuments(destName string, mode EgressMode, docs []*EgressIngressDocument) error {
	if len(docs) == 0 {
		return nil
	}
	if mode == EgressMode_EGRESS_MODE_TCP {
		return fmt.Errorf("egress %q: ingress_documents are not supported in EGRESS_MODE_TCP", destName)
	}
	if len(docs) > MaxIngressDocumentsPerPeer {
		return fmt.Errorf("egress %q: %d ingress_documents exceeds max %d", destName, len(docs), MaxIngressDocumentsPerPeer)
	}
	seen := make(map[string]bool, len(docs))
	for i, doc := range docs {
		if doc == nil {
			return fmt.Errorf("egress %q: ingress_documents[%d] is nil", destName, i)
		}
		if err := ValidateIngressDocumentPath(doc.GetPath()); err != nil {
			return fmt.Errorf("egress %q: ingress_documents[%d]: %w", destName, i, err)
		}
		if seen[doc.GetPath()] {
			return fmt.Errorf("egress %q: duplicate ingress_documents path %q", destName, doc.GetPath())
		}
		seen[doc.GetPath()] = true
		ct := doc.GetContentType()
		if ct == "" {
			ct = "application/json"
		}
		if err := ValidateIngressDocumentContentType(ct); err != nil {
			return fmt.Errorf("egress %q: ingress_documents[%d]: %w", destName, i, err)
		}
		if len(doc.GetBodyTemplate()) == 0 || len(doc.GetBodyTemplate()) > MaxIngressDocumentBytes {
			return fmt.Errorf("egress %q: ingress_documents[%d].body_template must be 1..%d bytes", destName, i, MaxIngressDocumentBytes)
		}
		if err := ValidateIngressDocumentHeaders(doc.GetHeaders()); err != nil {
			return fmt.Errorf("egress %q: ingress_documents[%d]: %w", destName, i, err)
		}
	}
	return nil
}
