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
	"maps"
	"slices"
)

const (
	// SystemAuthenticated is a special member string representing any authenticated user.
	SystemAuthenticated = "mesh:system:authenticated"
)

type IngressConfig struct {
	// AuthMode is "edge" (default when empty) or "passthrough".
	AuthMode string `yaml:"auth_mode,omitempty"`
	// Allow optionally narrows which verified callers may invoke this service
	// over edge ingress, using PolicyBinding.members syntax (e.g.
	// "email:alice@example.com", "email:*@example.com", "group:eng").
	Allow []string `yaml:"allow,omitempty"`
}

type ServiceConfig struct {
	Type        string `yaml:"type"` // e.g., "mcp", "inference", "a2a"
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	TargetURL   string `yaml:"target_url,omitempty"`
	// TargetAuthPath names a file holding the credential the backend at
	// TargetURL requires: "TOKEN" is sent as "Authorization: Bearer TOKEN",
	// "user:pass" as HTTP Basic. A file, not a value, for the same reason
	// the CLI takes --api-token-path: config files are copied, committed and
	// rendered into ConfigMaps; a credential in one is a credential in all.
	TargetAuthPath string            `yaml:"target_auth_path,omitempty"`
	Command        []string          `yaml:"command,omitempty"`
	Env            map[string]string `yaml:"env,omitempty"`
	Ingress        *IngressConfig    `yaml:"ingress,omitempty"`
	ForwardContext bool              `yaml:"forward_context,omitempty"`
}

// NodeConfig defines the optional attenuation rules, static services, gateway
// proxy configuration, and workspace routing rules for an Agent Mesh Node.
type NodeConfig struct {
	Version     string          `yaml:"version"`
	Attenuation Attenuation     `yaml:"attenuation"`
	Services    []ServiceConfig `yaml:"services"`
	// Labels is what this node is, attested at enrollment; Egress is what it
	// demands of the peers it talks to. Adjacent because they are read
	// together and mean opposite directions.
	Labels     map[string]string `yaml:"labels,omitempty"`
	Egress     Egress            `yaml:"egress"`
	Gateway    GatewayConfig     `yaml:"gateway,omitempty"`
	Workspaces []WorkspaceRule   `yaml:"workspaces,omitempty"`
	ACP        ACPConfig         `yaml:"acp,omitempty"`
}

// ACPConfig configures the local Agent Client Protocol (ACP) coding-agent
// supervisor hosted inside agentmesh-node. Deny by default: AllowedRoots must
// be explicitly configured before remote sessions can spawn.
type ACPConfig struct {
	Enabled             bool                   `yaml:"enabled,omitempty"`
	ServiceName         string                 `yaml:"service_name,omitempty"`
	AllowedRoots        []string               `yaml:"allowed_roots,omitempty"`
	AllowedPrincipals   []string               `yaml:"allowed_principals,omitempty"`
	RequirePairCode     bool                   `yaml:"require_pair_code,omitempty"`
	DefaultGatewayMode  string                 `yaml:"default_gateway_mode,omitempty"`
	AllowRemoteMCPTools bool                   `yaml:"allow_remote_mcp_tools,omitempty"`
	WebAppURL           string                 `yaml:"webapp_url,omitempty"`
	AutoDetectAgents    *bool                  `yaml:"auto_detect_agents,omitempty"`
	Agents              []ACPAgentConfig       `yaml:"agents,omitempty"`
	MaxSessions         int                    `yaml:"max_sessions,omitempty"`
	MaxEventsPerSession int                    `yaml:"max_events_per_session,omitempty"`
	Notifications       ACPNotificationsConfig `yaml:"notifications,omitempty"`
}

// ACPAgentConfig declares a custom or overridden ACP coding-agent command.
type ACPAgentConfig struct {
	ID      string            `yaml:"id"`
	Name    string            `yaml:"name,omitempty"`
	Command []string          `yaml:"command"`
	Env     map[string]string `yaml:"env,omitempty"`
}

// ACPNotificationsConfig configures strictly content-free wake-up push
// notifications when an ACP agent pauses on session/request_permission.
// Auth tokens are referenced by file path only, never stored inline in YAML.
type ACPNotificationsConfig struct {
	NtfyURL          string `yaml:"ntfy_url,omitempty"`
	NtfyTokenPath    string `yaml:"ntfy_token_path,omitempty"`
	WebhookURL       string `yaml:"webhook_url,omitempty"`
	WebhookTokenPath string `yaml:"webhook_token_path,omitempty"`
	MinInterval      string `yaml:"min_interval,omitempty"`
}

// WorkspaceRule binds a directory path glob (for example "~/work/**") to a
// default trust-zone mode and optional routing preference. Workspace rules live
// in the operator's config or OS managed policy, never inside untrusted repos.
type WorkspaceRule struct {
	Path       string `yaml:"path"`
	Mode       string `yaml:"mode"`                 // mesh | public | both | offline
	Preference string `yaml:"preference,omitempty"` // mesh-first | public-first
	Mesh       string `yaml:"mesh,omitempty"`       // optional expected control plane host
}

// GatewayConfig configures the local-first multi-protocol LLM and egress proxy.
type GatewayConfig struct {
	Enabled         bool                     `yaml:"enabled,omitempty"`
	Mode            string                   `yaml:"mode,omitempty"`       // public | mesh | both | offline
	Preference      string                   `yaml:"preference,omitempty"` // mesh-first | public-first
	DefaultProvider string                   `yaml:"default_provider,omitempty"`
	MaxBodyMiB      int                      `yaml:"max_body_mib,omitempty"`
	Providers       []GatewayProviderConfig  `yaml:"providers,omitempty"`
	Usage           GatewayUsageConfig       `yaml:"usage,omitempty"`
	EgressProxy     GatewayEgressProxyConfig `yaml:"egress_proxy,omitempty"`
}

// GatewayProviderConfig configures one outbound LLM provider for the local
// gateway. Credentials are referenced by file path or env var name only, never
// stored inline in YAML.
type GatewayProviderConfig struct {
	Name                string            `yaml:"name"`
	Protocol            string            `yaml:"protocol"`             // openai-chat | openai-responses | anthropic | gemini
	Backend             string            `yaml:"backend,omitempty"`    // direct (default) | vertex | bedrock | azure
	TrustZone           string            `yaml:"trust_zone,omitempty"` // private | public | on-device
	BaseURL             string            `yaml:"base_url,omitempty"`
	Auth                string            `yaml:"auth,omitempty"` // api_key | passthrough | adc | aws_default | border_jwt | none
	APIKeyPath          string            `yaml:"api_key_path,omitempty"`
	APIKeyEnv           string            `yaml:"api_key_env,omitempty"`
	Project             string            `yaml:"project,omitempty"`           // GCP Vertex project
	Location            string            `yaml:"location,omitempty"`          // GCP Vertex region (e.g. us-central1)
	AWSRegion           string            `yaml:"aws_region,omitempty"`        // AWS Bedrock region
	AWSProfile          string            `yaml:"aws_profile,omitempty"`       // AWS shared config profile
	AzureAPIVersion     string            `yaml:"azure_api_version,omitempty"` // Azure OpenAI api-version
	Models              []string          `yaml:"models,omitempty"`
	ModelAliases        map[string]string `yaml:"model_aliases,omitempty"`
	DefaultModel        string            `yaml:"default_model,omitempty"`
	DiscoverModels      bool              `yaml:"discover_models,omitempty"`
	AllowPublicFallback bool              `yaml:"allow_public_fallback,omitempty"`
	Labels              map[string]string `yaml:"labels,omitempty"`
}

// GatewayUsageConfig controls local SQLite metering, pricing, and private OTLP export.
type GatewayUsageConfig struct {
	Disabled      bool                           `yaml:"disabled,omitempty"`
	RetentionDays int                            `yaml:"retention_days,omitempty"`
	Pricing       map[string]GatewayModelPricing `yaml:"pricing,omitempty"`
	OTLP          GatewayOTLPConfig              `yaml:"otlp,omitempty"`
}

// GatewayModelPricing holds per-1M-token USD rates for one model ID or prefix.
type GatewayModelPricing struct {
	InputPerMillion      float64 `yaml:"input_per_million"`
	OutputPerMillion     float64 `yaml:"output_per_million"`
	CacheReadPerMillion  float64 `yaml:"cache_read_per_million,omitempty"`
	CacheWritePerMillion float64 `yaml:"cache_write_per_million,omitempty"`
}

// GatewayOTLPConfig configures push-based OpenTelemetry export for private usage.
// The exporter strictly filters trust_zone == "private" so public and on-device
// usage never leaves the workstation.
type GatewayOTLPConfig struct {
	Endpoint    string            `yaml:"endpoint,omitempty"`
	CACertPath  string            `yaml:"ca_cert_path,omitempty"`
	HeadersPath string            `yaml:"headers_path,omitempty"`
	Headers     map[string]string `yaml:"headers,omitempty"`
}

// GatewayEgressProxyConfig controls cooperative HTTP(S)_PROXY forwarding for
// non-LLM traffic in public and both modes. In mesh mode, control-plane
// egress:// policy governs exclusively.
type GatewayEgressProxyConfig struct {
	Enabled    bool     `yaml:"enabled,omitempty"`
	AllowHosts []string `yaml:"allow_hosts,omitempty"`
	AuditOnly  bool     `yaml:"audit_only,omitempty"`
}

// ManagedPolicy is an optional root-owned OS policy file
// (/etc/agentmesh/managed-policy.yaml) that enterprises can deploy via MDM to
// set hard ceilings above user-writable node configuration.
type ManagedPolicy struct {
	Version                   string            `yaml:"version,omitempty"`
	ControlPlaneURL           string            `yaml:"control_plane_url,omitempty"`
	LockedMode                string            `yaml:"locked_mode,omitempty"`
	AllowedModes              []string          `yaml:"allowed_modes,omitempty"`
	ForbidStaticLocalAPIKeys  bool              `yaml:"forbid_static_local_api_keys,omitempty"`
	ForbidMeshDetach          bool              `yaml:"forbid_mesh_detach,omitempty"`
	RequireInspectedInference bool              `yaml:"require_inspected_inference,omitempty"`
	MandatoryEgressFloor      map[string]string `yaml:"mandatory_egress_floor,omitempty"`
	Workspaces                []WorkspaceRule   `yaml:"workspaces,omitempty"`
}

// Clone returns a deep copy of m, or nil if m is nil.
func (m *ManagedPolicy) Clone() *ManagedPolicy {
	if m == nil {
		return nil
	}
	cp := *m
	cp.AllowedModes = slices.Clone(m.AllowedModes)
	cp.MandatoryEgressFloor = maps.Clone(m.MandatoryEgressFloor)
	cp.Workspaces = slices.Clone(m.Workspaces)
	return &cp
}

// NodeConfigVersionV1Alpha1 is the only node config schema this build understands.
// A file omitting the version is read as this one, since it predates the check.
const NodeConfigVersionV1Alpha1 = "v1alpha1"

// SupportedNodeConfigVersions gates LoadNodeConfig. A node must refuse a schema
// it does not know rather than parse it as this one: silently reinterpreting a
// future config would silently reinterpret its attenuation rules. Adding a
// version means adding it here and decoding it into the same internal type, so
// the rest of the node stays version-agnostic.
var SupportedNodeConfigVersions = map[string]bool{
	"":                        true,
	NodeConfigVersionV1Alpha1: true,
}

type Attenuation struct {
	Policies []string `yaml:"policies"`
	Checks   []string `yaml:"checks"`
	Rules    []string `yaml:"rules"`
	// RequireTaskScope refuses unattenuated standing credentials on inbound
	// requests (libp2p, external ingress, and Envoy ext_authz / ext_proc),
	// requiring at least one valid tar_block TaskAuthorizationRule.
	RequireTaskScope bool `yaml:"require_task_scope,omitempty"`
	// MaxTaskTTL caps the remaining effective lifetime of inbound credentials
	// (e.g. "15m"). Implies RequireTaskScope: every inbound credential must
	// carry a tar_block whose effective expiry is within MaxTaskTTL from now.
	MaxTaskTTL string `yaml:"max_task_ttl,omitempty"`
}

// Egress is the operator's outbound policy: what this node demands of the peers
// it talks to. Attenuation is the mirror of it — what this node demands of the
// peers that talk to *it* — and the two are deliberately separate blocks
// because they answer opposite questions.
type Egress struct {
	// RequireLabels is a floor every remote provider must attest before this
	// node will send it anything, whatever the caller asked for. Absent means
	// no floor, which is the historical behaviour: the requirement is then
	// whatever the caller supplied, and a caller that supplies nothing is
	// unconstrained.
	//
	// Every pair must hold, as for a caller's requirement (see LabelCheck). A
	// map gives one value per key, so a floor cannot express alternatives —
	// that is the point: a floor with alternatives would let the weakest of
	// them stand in for the rest.
	//
	// A floor naming a label no peer attests reaches nothing, which is a
	// usable egress kill switch.
	RequireLabels map[string]string `yaml:"require_labels,omitempty"`
}
