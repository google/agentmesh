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
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/google/agentmesh/api"
	"gopkg.in/yaml.v2"
)

type NodeConfigComplete struct {
	Policies []biscuit.Policy
	Checks   []biscuit.Check
	Rules    []biscuit.Rule
	Services []api.ServiceConfig
	Labels   map[string]string

	// RequireTaskScope refuses unattenuated standing credentials on inbound
	// requests (libp2p, external ingress, and Envoy ext_authz / ext_proc).
	RequireTaskScope bool
	// MaxTaskTTL caps the remaining effective lifetime of inbound credentials
	// (implies RequireTaskScope when > 0).
	MaxTaskTTL time.Duration

	// EgressRequireLabels is the operator's egress floor (api.Egress). Nil
	// means no floor, so a caller's requirement — or the absence of one —
	// stands on its own, as it always has.
	EgressRequireLabels map[string]string

	// Gateway configures the local-first multi-protocol proxy and usage ledger.
	Gateway api.GatewayConfig
	// Workspaces holds operator-defined directory-to-mode routing rules.
	Workspaces []api.WorkspaceRule
}

// LoadNodeConfig loads the node configuration from the specified path.
// If the file is missing, it returns an empty initialized config.
func LoadNodeConfig(path string) (*NodeConfigComplete, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return &NodeConfigComplete{}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config api.NodeConfig
	// Strict: a key this build does not recognise is either a typo or a newer
	// schema, and under attenuation either one silently weakens the node.
	if err := yaml.UnmarshalStrict(data, &config); err != nil {
		return nil, fmt.Errorf("invalid node config %s: %w", path, err)
	}

	if !api.SupportedNodeConfigVersions[config.Version] {
		return nil, fmt.Errorf("node config %s declares version %q, which this build does not support (supported: %s); upgrade agentmesh-node",
			path, config.Version, api.NodeConfigVersionV1Alpha1)
	}

	// A credential written into a file on disk is refused here, not in
	// CompleteNodeConfig: the mobile FFI builds its config in memory with a
	// per-launch token that is never written anywhere.
	for _, svc := range config.Services {
		if svc.TargetURL != "" {
			if err := rejectInlineBackendCredential(svc.TargetURL); err != nil {
				return nil, fmt.Errorf("node config %s, service %q: %w", path, svc.Name, err)
			}
		}
	}

	return CompleteNodeConfig(config)
}

// CompleteNodeConfig validates the services and labels and parses the Datalog
// of a decoded node config. Shared with the mobile FFI so both report the same
// errors.
func CompleteNodeConfig(config api.NodeConfig) (*NodeConfigComplete, error) {
	// The control plane attests this set at enrollment, so a malformed label
	// must stop the node here rather than surface as a refused enrollment.
	if err := api.ValidateLabels(config.Labels); err != nil {
		return nil, fmt.Errorf("invalid labels: %w", err)
	}

	complete := &NodeConfigComplete{
		Services:         config.Services,
		Labels:           config.Labels,
		RequireTaskScope: config.Attenuation.RequireTaskScope,
		Gateway:          config.Gateway,
		Workspaces:       config.Workspaces,
	}

	if rawTTL := strings.TrimSpace(config.Attenuation.MaxTaskTTL); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("invalid attenuation.max_task_ttl %q: must be a positive duration", config.Attenuation.MaxTaskTTL)
		}
		complete.MaxTaskTTL = d
		complete.RequireTaskScope = true
	}

	if err := validateGatewayConfig(config.Gateway); err != nil {
		return nil, err
	}
	for i, ws := range config.Workspaces {
		if strings.TrimSpace(ws.Path) == "" {
			return nil, fmt.Errorf("workspaces[%d]: path is required", i)
		}
		m, err := api.ParseGatewayMode(ws.Mode)
		if err != nil || m == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			return nil, fmt.Errorf("workspaces[%d] (%q): %w", i, ws.Path, err)
		}
		if ws.Preference != "" {
			if _, err := api.ParseRoutePreference(ws.Preference); err != nil {
				return nil, fmt.Errorf("workspaces[%d] (%q): %w", i, ws.Path, err)
			}
		}
	}

	// Rejected at load, not at first use: a floor that cannot compile would
	// otherwise fail open on the request that needed it, and an operator who
	// wrote one is entitled to find out at startup instead.
	if len(config.Egress.RequireLabels) > 0 {
		if err := api.ValidateLabels(config.Egress.RequireLabels); err != nil {
			return nil, fmt.Errorf("invalid egress.require_labels: %w", err)
		}
		if _, err := api.LabelCheck(config.Egress.RequireLabels); err != nil {
			return nil, fmt.Errorf("invalid egress.require_labels: %w", err)
		}
		complete.EgressRequireLabels = config.Egress.RequireLabels
	}

	for i, svc := range config.Services {
		if err := api.ValidateServiceFormat(svc.Type + "://" + svc.Name); err != nil {
			return nil, fmt.Errorf("invalid service config at index %d: %w", i, err)
		}
		// Nodes serve what the control plane assigns them; a destination
		// declared here would give one node a policy of its own.
		sType, typeErr := api.ParseServiceType(svc.Type)
		if typeErr == nil && sType == api.ServiceType_SERVICE_TYPE_EGRESS {
			return nil, fmt.Errorf("service %q: egress destinations are assigned by the control plane (PolicyConfig.egress), not declared in the node config", svc.Name)
		}
		if svc.Ingress != nil {
			if typeErr != nil {
				return nil, fmt.Errorf("service %q: %w", svc.Name, typeErr)
			}
			ing, err := api.ServiceIngressFromConfig(sType, svc.Ingress)
			if err != nil {
				return nil, fmt.Errorf("service %q: %w", svc.Name, err)
			}
			if api.EffectiveIngressAuthMode(ing) == api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH {
				if svc.TargetAuthPath != "" {
					return nil, fmt.Errorf("service %q: ingress auth_mode %q cannot be combined with target_auth_path (would expose backend credential without caller authentication)", svc.Name, api.IngressAuthModeStringPassthrough)
				}
				if svc.TargetURL != "" {
					if bt, pErr := parseBackendTarget(svc.TargetURL); pErr == nil && bt.auth != "" {
						return nil, fmt.Errorf("service %q: ingress auth_mode %q cannot be combined with an inline target_url credential (would expose backend credential without caller authentication)", svc.Name, api.IngressAuthModeStringPassthrough)
					}
				}
			}
		}
		if svc.TargetAuthPath != "" && svc.TargetURL == "" {
			return nil, fmt.Errorf("service %q: target_auth_path needs a target_url", svc.Name)
		}
	}

	for _, pStr := range config.Attenuation.Policies {
		trimmed := strings.TrimRight(strings.TrimSpace(pStr), ";")
		p, err := parser.FromStringPolicy(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid local policy syntax %q: %w", pStr, err)
		}
		complete.Policies = append(complete.Policies, p)
	}

	for _, cStr := range config.Attenuation.Checks {
		trimmed := strings.TrimRight(strings.TrimSpace(cStr), ";")
		c, err := parser.FromStringCheck(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid local check syntax %q: %w", cStr, err)
		}
		complete.Checks = append(complete.Checks, c)
	}

	for _, rStr := range config.Attenuation.Rules {
		trimmed := strings.TrimRight(strings.TrimSpace(rStr), ";")
		r, err := parser.FromStringRule(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid local rule syntax %q: %w", rStr, err)
		}
		complete.Rules = append(complete.Rules, r)
	}

	return complete, nil
}

func validateGatewayConfig(cfg api.GatewayConfig) error {
	if cfg.Mode != "" {
		if _, err := api.ParseGatewayMode(cfg.Mode); err != nil {
			return fmt.Errorf("invalid gateway.mode: %w", err)
		}
	}
	if cfg.Preference != "" {
		if _, err := api.ParseRoutePreference(cfg.Preference); err != nil {
			return fmt.Errorf("invalid gateway.preference: %w", err)
		}
	}
	if cfg.MaxBodyMiB < 0 {
		return fmt.Errorf("invalid gateway.max_body_mib: must be non-negative")
	}
	seen := make(map[string]bool, len(cfg.Providers))
	for _, p := range cfg.Providers {
		if err := api.ValidateGatewayProviderConfig(p); err != nil {
			return fmt.Errorf("invalid gateway.providers: %w", err)
		}
		if seen[p.Name] {
			return fmt.Errorf("invalid gateway.providers: duplicate provider name %q", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// DefaultManagedPolicyPath is the root-owned OS managed policy path checked
// automatically at startup when present.
const DefaultManagedPolicyPath = "/etc/agentmesh/managed-policy.yaml"

// LoadManagedPolicy loads an optional OS managed policy file. A missing file
// returns (nil, nil). Unknown YAML keys are rejected strictly.
func LoadManagedPolicy(path string) (*api.ManagedPolicy, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- managed policy path supplied by OS/operator
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading managed policy %s: %w", path, err)
	}
	var mp api.ManagedPolicy
	if err := yaml.UnmarshalStrict(data, &mp); err != nil {
		return nil, fmt.Errorf("invalid managed policy %s: %w", path, err)
	}
	if mp.LockedMode != "" {
		if _, err := api.ParseGatewayMode(mp.LockedMode); err != nil {
			return nil, fmt.Errorf("managed policy %s locked_mode: %w", path, err)
		}
	}
	for _, m := range mp.AllowedModes {
		if _, err := api.ParseGatewayMode(m); err != nil {
			return nil, fmt.Errorf("managed policy %s allowed_modes: %w", path, err)
		}
	}
	if len(mp.MandatoryEgressFloor) > 0 {
		if err := api.ValidateLabels(mp.MandatoryEgressFloor); err != nil {
			return nil, fmt.Errorf("managed policy %s mandatory_egress_floor: %w", path, err)
		}
	}
	for i, ws := range mp.Workspaces {
		if strings.TrimSpace(ws.Path) == "" {
			return nil, fmt.Errorf("managed policy %s workspaces[%d]: path is required", path, i)
		}
		if m, err := api.ParseGatewayMode(ws.Mode); err != nil || m == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			return nil, fmt.Errorf("managed policy %s workspaces[%d]: invalid mode %q", path, i, ws.Mode)
		}
	}
	return &mp, nil
}
