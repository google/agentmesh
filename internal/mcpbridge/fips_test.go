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

package mcpbridge

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/google/agentmesh/internal/fipsmode"
)

func TestNewHardensCustomTransportInFIPSMode(t *testing.T) {
	tests := []struct {
		name   string
		client *http.Client
	}{
		{
			name:   "nil client",
			client: nil,
		},
		{
			name:   "client with nil transport",
			client: &http.Client{},
		},
		{
			name: "client with custom unhardened transport",
			client: &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(Options{
				Endpoint: "http://127.0.0.1:8080/mcp",
				Client:   tc.client,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tr, ok := b.client.Transport.(*http.Transport)
			if !ok || tr == nil {
				t.Fatalf("Transport = %T, want *http.Transport", b.client.Transport)
			}
			if fipsmode.Active() {
				if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
					t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3 in FIPS mode", tr.TLSClientConfig)
				}
			}
		})
	}
}
