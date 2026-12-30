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

package meshnet

import (
	"context"
	"strings"
	"testing"

	"github.com/google/agentmesh/internal/fipsmode"
)

func TestServerFIPSStartupGuard(t *testing.T) {
	enforcedAndValid := fipsmode.Enforced() && fipsmode.IsValidatedModuleVersion(fipsmode.ModuleVersion())

	tests := []struct {
		name        string
		serverFIPS  bool
		envValue    string
		setEnv      bool
		wantFIPSErr bool
		wantSubstr  string
	}{
		{
			name:        "explicit Server.FIPS=true",
			serverFIPS:  true,
			wantFIPSErr: !enforcedAndValid,
			wantSubstr:  "FIPS 140-3",
		},
		{
			name:        "AGENTMESH_FIPS=true enforces fail-closed guard",
			serverFIPS:  false,
			envValue:    "true",
			setEnv:      true,
			wantFIPSErr: !enforcedAndValid,
			wantSubstr:  "FIPS 140-3",
		},
		{
			name:        "malformed AGENTMESH_FIPS fails closed",
			serverFIPS:  false,
			envValue:    "maybe",
			setEnv:      true,
			wantFIPSErr: true,
			wantSubstr:  fipsmode.EnvVar,
		},
		{
			name:        "AGENTMESH_FIPS=false fails closed on -tags fips build",
			serverFIPS:  false,
			envValue:    "false",
			setEnv:      true,
			wantFIPSErr: fipsmode.BuildStrict(),
			wantSubstr:  "cannot disable FIPS",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setEnv {
				t.Setenv(fipsmode.EnvVar, tc.envValue)
			} else {
				t.Setenv(fipsmode.EnvVar, "")
			}
			s := &Server{FIPS: tc.serverFIPS}
			_, err := s.Up(context.Background())
			if err == nil {
				t.Fatal("Server.Up() = nil, want error (no control plane configured)")
			}
			if tc.wantFIPSErr {
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("Server.Up() err = %q, want substring %q", err.Error(), tc.wantSubstr)
				}
				return
			}
			if strings.Contains(err.Error(), "FIPS 140-3") || strings.Contains(err.Error(), "cannot disable FIPS") {
				t.Fatalf("Server.Up() unexpectedly failed FIPS guard: %v", err)
			}
		})
	}
}
