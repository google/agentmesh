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
	if err := ValidateServiceFormat("acp://devbox"); err != nil {
		t.Fatalf("ValidateServiceFormat(acp://devbox) error = %v", err)
	}
	if err := ValidateServiceFormat("acp://*"); err != nil {
		t.Fatalf("ValidateServiceFormat(acp://*) error = %v", err)
	}
	// ACP controls shell/filesystem on the remote box and must NEVER be exposed
	// over unauthenticated/external router HTTP ingress.
	if IsInboundServiceType(ServiceType_SERVICE_TYPE_ACP) {
		t.Fatalf("IsInboundServiceType(ACP) = true, want false (mesh-internal only)")
	}
	if err := ValidateServiceIngress(ServiceType_SERVICE_TYPE_ACP, &ServiceIngress{}); err == nil {
		t.Fatalf("ValidateServiceIngress(ACP) = nil, want error refusing external ingress")
	}
}

func TestSanitizeACPServiceName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"cloudtop-01.c.googlers.com", "cloudtop-01"},
		{"My_Dev_Box!", "my-dev-box"},
		{"   ", DefaultACPServiceNameFallback},
		{"...", DefaultACPServiceNameFallback},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbb", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}
	for _, tt := range tests {
		if got := SanitizeACPServiceName(tt.in); got != tt.want {
			t.Errorf("SanitizeACPServiceName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestValidateACPConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     ACPConfig
		wantErr bool
	}{
		{
			name: "empty disabled config is valid",
			cfg:  ACPConfig{},
		},
		{
			name: "valid daemon config",
			cfg: ACPConfig{
				Enabled:           true,
				ServiceName:       "devbox",
				AllowedRoots:      []string{"~/src"},
				AllowedPrincipals: []string{"email:alice@example.com"},
				Agents: []ACPAgentConfig{
					{ID: "custom", Command: []string{"my-acp-agent"}},
				},
				Notifications: ACPNotificationsConfig{
					NtfyURL:       "https://ntfy.sh/agentmesh-wake-abc",
					NtfyTokenPath: "/run/secrets/ntfy.tok",
					MinInterval:   "15s",
				},
			},
		},
		{
			name: "loopback http ntfy allowed for tests",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					NtfyURL: "http://127.0.0.1:8090/wake",
				},
			},
		},
		{
			name: "plain http remote ntfy rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					NtfyURL: "http://ntfy.example.com/wake",
				},
			},
			wantErr: true,
		},
		{
			name: "inline credentials in ntfy url rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					NtfyURL: "https://user:secret@ntfy.example.com/wake",
				},
			},
			wantErr: true,
		},
		{
			name: "wildcard service name rejected",
			cfg: ACPConfig{
				ServiceName: "*",
			},
			wantErr: true,
		},
		{
			name: "empty root rejected",
			cfg: ACPConfig{
				AllowedRoots: []string{"   "},
			},
			wantErr: true,
		},
		{
			name: "duplicate agent id rejected",
			cfg: ACPConfig{
				Agents: []ACPAgentConfig{
					{ID: "claude", Command: []string{"claude-agent-acp"}},
					{ID: "claude", Command: []string{"claude-agent-acp"}},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid agent command rejected",
			cfg: ACPConfig{
				Agents: []ACPAgentConfig{
					{ID: "empty"},
				},
			},
			wantErr: true,
		},
		{
			name: "whitespace command rejected",
			cfg: ACPConfig{
				Agents: []ACPAgentConfig{
					{ID: "ws", Command: []string{"   "}},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid agent id regex rejected",
			cfg: ACPConfig{
				Agents: []ACPAgentConfig{
					{ID: "Bad ID!", Command: []string{"bin"}},
				},
			},
			wantErr: true,
		},
		{
			name: "service name with slash rejected",
			cfg: ACPConfig{
				ServiceName: "foo/bar",
			},
			wantErr: true,
		},
		{
			name: "negative max_sessions rejected",
			cfg: ACPConfig{
				MaxSessions: -1,
			},
			wantErr: true,
		},
		{
			name: "negative max_events_per_session rejected",
			cfg: ACPConfig{
				MaxEventsPerSession: -10,
			},
			wantErr: true,
		},
		{
			name: "invalid allowed_principals syntax rejected",
			cfg: ACPConfig{
				AllowedPrincipals: []string{"not-a-member"},
			},
			wantErr: true,
		},
		{
			name: "invalid node peer id in allowed_principals rejected",
			cfg: ACPConfig{
				AllowedPrincipals: []string{"node:not-a-valid-peer"},
			},
			wantErr: true,
		},
		{
			name: "valid default_gateway_mode and webapp_url",
			cfg: ACPConfig{
				DefaultGatewayMode: "mesh",
				WebAppURL:          "https://hub.sam-mesh.dev/node/",
				Notifications: ACPNotificationsConfig{
					WebhookURL: "https://hooks.example.com/wake",
				},
			},
		},
		{
			name: "invalid default_gateway_mode rejected",
			cfg: ACPConfig{
				DefaultGatewayMode: "warp-speed",
			},
			wantErr: true,
		},
		{
			name: "plain http remote webapp_url rejected",
			cfg: ACPConfig{
				WebAppURL: "http://example.com/node/",
			},
			wantErr: true,
		},
		{
			name: "plain http remote webhook rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					WebhookURL: "http://hooks.example.com/wake",
				},
			},
			wantErr: true,
		},
		{
			name: "inline credentials in webhook url rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					WebhookURL: "https://u:p@hooks.example.com/wake",
				},
			},
			wantErr: true,
		},
		{
			name: "malformed min_interval rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					MinInterval: "not-a-duration",
				},
			},
			wantErr: true,
		},
		{
			name: "zero min_interval rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					MinInterval: "0s",
				},
			},
			wantErr: true,
		},
		{
			name: "negative min_interval rejected",
			cfg: ACPConfig{
				Notifications: ACPNotificationsConfig{
					MinInterval: "-5s",
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateACPConfig(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateACPConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
