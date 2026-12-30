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
	s := &Server{FIPS: true}
	_, err := s.Up(context.Background())
	if err == nil {
		t.Fatal("Server{FIPS: true}.Up() = nil, want error")
	}
	if !fipsmode.Enforced() || !fipsmode.IsValidatedModuleVersion(fipsmode.ModuleVersion()) {
		if !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("Server{FIPS: true}.Up() err = %q, want fail-closed FIPS 140-3 error", err)
		}
		return
	}
	if strings.Contains(err.Error(), "FIPS 140-3") {
		t.Fatalf("Server{FIPS: true}.Up() failed FIPS validation under enforced runtime: %v", err)
	}
}
