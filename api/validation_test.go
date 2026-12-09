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
	"strings"
	"testing"
)

func TestValidateServiceFormat(t *testing.T) {
	tests := []struct {
		name    string
		svc     string
		wantErr bool
	}{
		{"valid exact", "mcp://my-service.local", false},
		{"valid prefix wildcard", "mcp://*.service.local", false},
		{"valid suffix wildcard", "mcp://service.*", false},
		{"valid just wildcard", "mcp://*", false},
		{"valid subdomains", "mcp://a.b.c.d", false},
		{"valid system catalog", "system://mesh.catalog", false},
		{"valid 63-char label", "mcp://" + strings.Repeat("a", 63), false},
		{"invalid no type", "://my-service", true},
		{"invalid fallback", "mcp-service", true},
		{"invalid consecutive dots", "mcp://my..service", true},
		{"invalid wildcard middle", "mcp://my.*.service", true},
		{"valid with underscore", "mcp://service_name", false},
		{"invalid suffix wildcard without dot", "mcp://service.inc*", true},
		{"valid exact with path", "mcp://my-service/local", false},
		{"invalid legacy mcp: format", "mcp:my-service.local", true},
		{"invalid with query", "mcp://my-service?query=1", true},
		{"invalid with fragment", "mcp://my-service#fragment", true},
		{"invalid with query and fragment", "mcp://my-service?query=1#fragment", true},
		{"invalid quote in path", `mcp://calc/a"b`, true},
		{"invalid backslash in path", `mcp://calc/a\b`, true},
		{"invalid control char in path", "mcp://calc/a\nb", true},
		{"invalid nul in path", "mcp://calc/a\x00b", true},
		{"invalid quote in scheme", `foo"bar://calc`, true},
		{"invalid quote in scheme wildcard", `foo"bar://*`, true},
		{"invalid digit-leading scheme", "123://calc", true},
		{"invalid double wildcard", "mcp://*.example.*", true},
		{"invalid egress double wildcard", "egress://*.example.*", true},
		{"invalid trailing hyphen", "mcp://foo-", true},
		{"invalid interior label trailing hyphen", "mcp://a-.b", true},
		{"invalid trailing dot", "mcp://foo.", true},
		{"invalid malformed wildcard trailing dot", "mcp://foo.*.", true},
		{"invalid malformed wildcard trailing underscore", "mcp://foo.*_", true},
		{"invalid 64-char label", "mcp://" + strings.Repeat("a", 63) + "_", true},
		{"invalid empty trailing slash path", "mcp://calc/", true},
		{"invalid dot segment in path", "mcp://calc/../other", true},
		{"invalid space in path", "mcp://calc/a b", true},
		{"invalid wildcard host with path", "mcp://calc.*/tool", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateServiceFormat(tt.svc)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateServiceFormat(%q) error = %v, wantErr %v", tt.svc, err, tt.wantErr)
			}
		})
	}
}

func TestValidateTargetFormat(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"valid target", "group:backend", false},
		{"valid email", "email:foo@bar.com", false},
		{"valid wildcard", "*", false},
		{"wildcard fact and value", "*:*", false},
		{"wildcard value for one fact", "group:*", false},
		{"invalid wildcard fact with concrete value", "*:backend", true},
		{"invalid wildcard fact with prefix value", "*:back*", true},
		{"invalid no colon", "group-backend", true},
		{"invalid empty fact", ":backend", true},
		{"invalid empty value", "group:", true},
		// A fact nothing derives would mint a grant that never matches, so it
		// is refused at config time rather than denying silently at runtime.
		{"unknown fact", "banana:yellow", true},
		{"agent is not a target", "agent:reviewer-7.prod.acme.example", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTargetFormat(tt.target)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateTargetFormat(%q) error = %v, wantErr %v", tt.target, err, tt.wantErr)
			}
		})
	}
}
