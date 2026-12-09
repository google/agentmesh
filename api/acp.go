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
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	DefaultACPServiceNameFallback = "devbox"
	DefaultACPMaxSessions         = 8
	DefaultACPMaxEventsPerSession = 5000
	DefaultACPNotifyMinInterval   = 30 * time.Second
)

var acpAgentIDRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// ValidateACPServiceName checks that name is a concrete ACP service name
// (a valid DNS label/hostname with no wildcards, paths, or surrounding whitespace).
func ValidateACPServiceName(name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return fmt.Errorf("service name must be non-empty without surrounding whitespace")
	}
	if strings.ContainsAny(name, "*/") {
		return fmt.Errorf("service name %q must be a concrete name without wildcards or paths", name)
	}
	if err := ValidateServiceFormat(ACPServicePrefix + name); err != nil {
		return err
	}
	return nil
}

// SanitizeACPServiceName converts a hostname or directory basename into a valid
// DNS-label ACP service name (for example "devbox-01.example.com" -> "devbox-01").
func SanitizeACPServiceName(raw string) string {
	s := strings.TrimSpace(raw)
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		s = s[:dot]
	}
	s = strings.ToLower(s)
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		return DefaultACPServiceNameFallback
	}
	if err := ValidateACPServiceName(out); err != nil {
		return DefaultACPServiceNameFallback
	}
	return out
}

// ValidateACPConfig checks operator-configured ACP supervisor settings.
func ValidateACPConfig(cfg ACPConfig) error {
	if cfg.ServiceName != "" {
		if err := ValidateACPServiceName(cfg.ServiceName); err != nil {
			return fmt.Errorf("invalid acp.service_name %q: %w", cfg.ServiceName, err)
		}
	}
	if cfg.Enabled && len(cfg.AllowedRoots) == 0 {
		return fmt.Errorf("acp.allowed_roots must list at least one workspace directory when acp.enabled is true")
	}
	for i, root := range cfg.AllowedRoots {
		if strings.TrimSpace(root) == "" {
			return fmt.Errorf("acp.allowed_roots[%d] must not be empty", i)
		}
	}
	for i, p := range cfg.AllowedPrincipals {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return fmt.Errorf("acp.allowed_principals[%d] must not be empty", i)
		}
		if err := ValidateBindingMember(trimmed, "acp.allowed_principals"); err != nil {
			return fmt.Errorf("acp.allowed_principals[%d]: %w", i, err)
		}
		if prefix, val, ok := strings.Cut(trimmed, ":"); ok && prefix == FactNode {
			pID, err := peer.Decode(val)
			if err != nil {
				return fmt.Errorf("acp.allowed_principals[%d] %q has invalid peer ID: %w", i, p, err)
			}
			cfg.AllowedPrincipals[i] = prefix + ":" + pID.String()
		}
	}
	if mode := strings.TrimSpace(cfg.DefaultGatewayMode); mode != "" {
		if _, err := ParseGatewayMode(mode); err != nil {
			return fmt.Errorf("invalid acp.default_gateway_mode: %w", err)
		}
	}
	if webURL := strings.TrimSpace(cfg.WebAppURL); webURL != "" {
		if err := ValidateACPNotificationURL(webURL, "acp.webapp_url"); err != nil {
			return err
		}
	}
	if cfg.MaxSessions < 0 {
		return fmt.Errorf("acp.max_sessions must be non-negative")
	}
	if cfg.MaxEventsPerSession < 0 {
		return fmt.Errorf("acp.max_events_per_session must be non-negative")
	}
	seenAgents := make(map[string]bool, len(cfg.Agents))
	for i, a := range cfg.Agents {
		id := strings.ToLower(strings.TrimSpace(a.ID))
		if !acpAgentIDRegexp.MatchString(id) {
			return fmt.Errorf("acp.agents[%d].id %q must match %s", i, a.ID, acpAgentIDRegexp.String())
		}
		if seenAgents[id] {
			return fmt.Errorf("duplicate acp.agents id %q", id)
		}
		seenAgents[id] = true
		if len(a.Command) == 0 || strings.TrimSpace(a.Command[0]) == "" {
			return fmt.Errorf("acp.agents[%d] (%q): command is required", i, id)
		}
	}
	if cfg.Notifications.NtfyURL != "" {
		if err := ValidateACPNotificationURL(cfg.Notifications.NtfyURL, "acp.notifications.ntfy_url"); err != nil {
			return err
		}
	}
	if cfg.Notifications.WebhookURL != "" {
		if err := ValidateACPNotificationURL(cfg.Notifications.WebhookURL, "acp.notifications.webhook_url"); err != nil {
			return err
		}
	}
	if raw := strings.TrimSpace(cfg.Notifications.MinInterval); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid acp.notifications.min_interval %q: must be a positive duration", raw)
		}
	}
	return nil
}

// ValidateACPNotificationURL checks that an ACP notification or web app URL
// uses HTTPS (or loopback HTTP for local testing) and contains no embedded userinfo.
func ValidateACPNotificationURL(raw, field string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid %s: must be a valid URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s: must not embed credentials in URL (use *_token_path)", field)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !IsLoopbackURL(raw)) {
		return fmt.Errorf("invalid %s: requires https (plain http allowed on loopback only)", field)
	}
	return nil
}
