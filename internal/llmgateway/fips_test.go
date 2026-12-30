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

package llmgateway

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/fipsmode"
)

func TestCloudCredentialHTTPClient(t *testing.T) {
	tests := []struct {
		name              string
		wantTimeout       time.Duration
		wantTLS13WhenFIPS bool
	}{
		{
			name:              "default cloud credential client",
			wantTimeout:       30 * time.Second,
			wantTLS13WhenFIPS: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := cloudCredentialHTTPClient()
			if client == nil {
				t.Fatal("cloudCredentialHTTPClient() returned nil")
			}
			if client.Timeout != tc.wantTimeout {
				t.Fatalf("Timeout = %v, want %v", client.Timeout, tc.wantTimeout)
			}
			tr, ok := client.Transport.(*http.Transport)
			if !ok || tr == nil {
				t.Fatalf("Transport = %T, want non-nil *http.Transport", client.Transport)
			}
			if fipsmode.Active() && tc.wantTLS13WhenFIPS {
				if tr.TLSClientConfig == nil {
					t.Fatal("Transport.TLSClientConfig is nil in FIPS mode, want TLS 1.3 config")
				}
				if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
					t.Fatalf("TLSClientConfig.MinVersion = %#x, want TLS 1.3 (%#x)", tr.TLSClientConfig.MinVersion, tls.VersionTLS13)
				}
				if tr.TLSClientConfig.InsecureSkipVerify {
					t.Fatal("TLSClientConfig.InsecureSkipVerify = true in FIPS mode, want false")
				}
			}
		})
	}
}
