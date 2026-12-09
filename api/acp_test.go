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

import "testing"

func TestServiceTypeACP(t *testing.T) {
	st, err := ParseServiceType("acp")
	if err != nil {
		t.Fatalf("ParseServiceType(acp) error = %v", err)
	}
	if st != ServiceType_SERVICE_TYPE_ACP {
		t.Fatalf("ParseServiceType(acp) = %v, want SERVICE_TYPE_ACP", st)
	}
	got, err := ServiceTypeToString(ServiceType_SERVICE_TYPE_ACP)
	if err != nil || got != ServiceTypeStringACP {
		t.Fatalf("ServiceTypeToString(ACP) = (%q, %v), want (%q, nil)", got, err, ServiceTypeStringACP)
	}
	for _, valid := range []string{"acp://devbox", "acp://*", "acp://team.*"} {
		if err := ValidateServiceFormat(valid); err != nil {
			t.Fatalf("ValidateServiceFormat(%q) error = %v", valid, err)
		}
		if err := ValidateTARServicePattern(valid); err != nil {
			t.Fatalf("ValidateTARServicePattern(%q) error = %v", valid, err)
		}
	}
	if err := ValidateTARServicePattern("acp://"); err == nil {
		t.Fatal("ValidateTARServicePattern(acp://) = nil, want error")
	}
	// ACP controls coding agents on remote boxes and must NEVER be exposed over
	// external router HTTP ingress.
	if IsInboundServiceType(ServiceType_SERVICE_TYPE_ACP) {
		t.Fatal("IsInboundServiceType(ACP) = true, want false (mesh-internal only)")
	}
	if err := ValidateServiceIngress(ServiceType_SERVICE_TYPE_ACP, &ServiceIngress{}); err == nil {
		t.Fatal("ValidateServiceIngress(ACP) = nil, want error refusing external ingress")
	}
}

func TestValidateAndSanitizeACPConfig(t *testing.T) {
	if got := SanitizeACPServiceName("devbox-01.example.com"); got != "devbox-01" {
		t.Fatalf("SanitizeACPServiceName = %q, want devbox-01", got)
	}
	if got := SanitizeACPServiceName("   "); got != DefaultACPServiceNameFallback {
		t.Fatalf("SanitizeACPServiceName blank = %q, want %q", got, DefaultACPServiceNameFallback)
	}
	if err := ValidateACPConfig(ACPConfig{Enabled: true}); err == nil {
		t.Fatal("expected error when enabled without allowed_roots")
	}
	if err := ValidateACPConfig(ACPConfig{Enabled: true, AllowedRoots: []string{"/src"}, DefaultGatewayMode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid default_gateway_mode")
	}
	if err := ValidateACPConfig(ACPConfig{Enabled: true, AllowedRoots: []string{"/src"}, Notifications: ACPNotificationsConfig{NtfyURL: "http://ntfy.sh/topic"}}); err == nil {
		t.Fatal("expected error for non-HTTPS ntfy_url")
	}
	if err := ValidateACPConfig(ACPConfig{
		Enabled:            true,
		ServiceName:        "devbox-01",
		AllowedRoots:       []string{"/src"},
		AllowedPrincipals:  []string{"email:alice@example.com", "email:*@example.com", "group:eng", "node:12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB", SystemAuthenticated},
		DefaultGatewayMode: "mesh",
		WebAppURL:          "https://connect.sam-mesh.dev",
		Notifications:      ACPNotificationsConfig{NtfyURL: "https://ntfy.sh/topic", MinInterval: "10s"},
	}); err != nil {
		t.Fatalf("valid ACPConfig rejected: %v", err)
	}

	// Concrete acp.service_name must reject wildcards, paths, quotes, trailing dots/hyphens, and whitespace.
	for _, badSvc := range []string{"*", "team.*", "*.local", "devbox/sub", `devbox/x"y`, "devbox-", "devbox.", " devbox "} {
		if err := ValidateACPConfig(ACPConfig{ServiceName: badSvc}); err == nil {
			t.Errorf("ValidateACPConfig(service_name=%q) = nil, want error", badSvc)
		}
	}

	// Malformed acp.allowed_principals must fail fast at config load.
	for _, badPrincipal := range []string{"email:", "bogus:alice", "email:*", "node:not-a-peer-id", "node:12D3KooW*", "email:a*b*c", `email:a"b`} {
		if err := ValidateACPConfig(ACPConfig{AllowedPrincipals: []string{badPrincipal}}); err == nil {
			t.Errorf("ValidateACPConfig(allowed_principals=%q) = nil, want error", badPrincipal)
		}
	}

	// Empty-host notification/webapp URLs must be rejected.
	for _, badURL := range []string{"https://:443", "http://:8080", "https://user:pass@ntfy.sh/t"} {
		if err := ValidateACPNotificationURL(badURL, "acp.webapp_url"); err == nil {
			t.Errorf("ValidateACPNotificationURL(%q) = nil, want error", badURL)
		}
	}
	for _, okURL := range []string{"https://connect.sam-mesh.dev", "http://127.0.0.1:8080/hook", "http://[::1]:8080/hook"} {
		if err := ValidateACPNotificationURL(okURL, "acp.webapp_url"); err != nil {
			t.Errorf("ValidateACPNotificationURL(%q) unexpected error: %v", okURL, err)
		}
	}
}
