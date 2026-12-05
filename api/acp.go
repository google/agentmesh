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
	// DefaultACPServiceNameFallback is used when hostname cannot be sanitized into a valid service name.
	DefaultACPServiceNameFallback = "devbox"
	// DefaultACPMaxSessions caps concurrent live ACP child processes per supervisor.
	DefaultACPMaxSessions = 16
	// DefaultACPMaxEventsPerSession bounds durable SQLite event retention per session.
	DefaultACPMaxEventsPerSession = 50000
	// DefaultACPNotificationMinInterval throttles repeated wake-up pushes per session.
	DefaultACPNotificationMinInterval = 10 * time.Second
)

var acpAgentIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// SanitizeACPServiceName turns a hostname or label into a valid acp://<name> service name.
func SanitizeACPServiceName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" || ValidateServiceFormat(ACPServicePrefix+out) != nil {
		return DefaultACPServiceNameFallback
	}
	return out
}

// ValidateACPConfig validates an operator-supplied acp: configuration block.
func ValidateACPConfig(cfg ACPConfig) error {
	if svc := strings.TrimSpace(cfg.ServiceName); svc != "" {
		if err := ValidateServiceFormat(ACPServicePrefix + svc); err != nil {
			return fmt.Errorf("invalid acp.service_name %q: %w", svc, err)
		}
		if strings.ContainsAny(svc, "*/") {
			return fmt.Errorf("invalid acp.service_name %q: wildcards and path separators are not allowed", svc)
		}
	}
	if cfg.MaxSessions < 0 {
		return fmt.Errorf("invalid acp.max_sessions: must be non-negative")
	}
	if cfg.MaxEventsPerSession < 0 {
		return fmt.Errorf("invalid acp.max_events_per_session: must be non-negative")
	}
	for i, root := range cfg.AllowedRoots {
		if strings.TrimSpace(root) == "" {
			return fmt.Errorf("invalid acp.allowed_roots[%d]: path must not be empty", i)
		}
	}
	for i, member := range cfg.AllowedPrincipals {
		if err := ValidateBindingMember(member, fmt.Sprintf("acp.allowed_principals[%d]", i)); err != nil {
			return err
		}
		if prefix, val, ok := strings.Cut(member, ":"); ok && prefix == FactNode {
			if _, err := peer.Decode(val); err != nil {
				return fmt.Errorf("invalid acp.allowed_principals[%d] (%q): invalid peer ID: %w", i, member, err)
			}
		}
	}
	seenAgents := make(map[string]bool, len(cfg.Agents))
	for i, a := range cfg.Agents {
		id := strings.ToLower(strings.TrimSpace(a.ID))
		if !acpAgentIDRegex.MatchString(id) {
			return fmt.Errorf("invalid acp.agents[%d].id %q: must match %s", i, a.ID, acpAgentIDRegex.String())
		}
		if seenAgents[id] {
			return fmt.Errorf("invalid acp.agents[%d]: duplicate agent id %q", i, id)
		}
		seenAgents[id] = true
		if len(a.Command) == 0 || strings.TrimSpace(a.Command[0]) == "" {
			return fmt.Errorf("invalid acp.agents[%d] (%q): command must not be empty", i, id)
		}
	}
	if raw := strings.TrimSpace(cfg.DefaultGatewayMode); raw != "" {
		if _, err := ParseGatewayMode(raw); err != nil {
			return fmt.Errorf("invalid acp.default_gateway_mode %q: %w", raw, err)
		}
	}
	if err := ValidateACPNotificationURL(cfg.WebAppURL, "acp.webapp_url"); err != nil {
		return err
	}
	if err := ValidateACPNotificationURL(cfg.Notifications.NtfyURL, "acp.notifications.ntfy_url"); err != nil {
		return err
	}
	if err := ValidateACPNotificationURL(cfg.Notifications.WebhookURL, "acp.notifications.webhook_url"); err != nil {
		return err
	}
	if raw := strings.TrimSpace(cfg.Notifications.MinInterval); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid acp.notifications.min_interval %q: must be a positive duration", cfg.Notifications.MinInterval)
		}
	}
	return nil
}

// ValidateACPNotificationURL enforces HTTPS (or http on loopback only) and
// forbids inline credentials in notification target URLs.
func ValidateACPNotificationURL(raw, field string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid %s: must be a valid URL", field)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !IsLoopbackURL(trimmed)) {
		return fmt.Errorf("invalid %s: must use https:// (or http:// on loopback only)", field)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s: must not contain inline credentials; use *_token_path", field)
	}
	return nil
}
