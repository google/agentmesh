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

//go:build windows

package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsDefaultManagedPolicyPathAndRejection(t *testing.T) {
	if !strings.HasSuffix(strings.ToLower(DefaultManagedPolicyPath), strings.ToLower(filepath.Join("agentmesh", "managed-policy.yaml"))) {
		t.Fatalf("DefaultManagedPolicyPath = %q, want ...\\agentmesh\\managed-policy.yaml", DefaultManagedPolicyPath)
	}
	if strings.HasPrefix(DefaultManagedPolicyPath, "/") {
		t.Fatalf("DefaultManagedPolicyPath %q must not be drive-relative Unix path on Windows", DefaultManagedPolicyPath)
	}

	// Overriding the ProgramData env var must not redirect defaultManagedPolicyPath.
	spoofDir := t.TempDir()
	t.Setenv("ProgramData", spoofDir)
	got := defaultManagedPolicyPath()
	if strings.HasPrefix(strings.ToLower(got), strings.ToLower(spoofDir)) {
		t.Fatalf("defaultManagedPolicyPath() = %q followed spoofed ProgramData env %q", got, spoofDir)
	}
	if !strings.EqualFold(got, DefaultManagedPolicyPath) {
		t.Fatalf("defaultManagedPolicyPath() = %q after ProgramData override, want %q", got, DefaultManagedPolicyPath)
	}

	// Missing file returns (nil, nil).
	missing := filepath.Join(t.TempDir(), "managed-policy.yaml")
	if mp, err := LoadManagedPolicy(missing); err != nil || mp != nil {
		t.Fatalf("LoadManagedPolicy(missing) = (%v, %v), want (nil, nil)", mp, err)
	}

	// User-writable temp file MUST be rejected on Windows because non-admin users have write ACLs.
	userFile := filepath.Join(t.TempDir(), "managed-policy.yaml")
	if err := os.WriteFile(userFile, []byte("locked_mode: mesh\n"), 0600); err != nil {
		t.Fatalf("write temp policy: %v", err)
	}
	if _, err := LoadManagedPolicy(userFile); err == nil {
		t.Fatalf("expected user-writable Windows managed policy %s to be rejected", userFile)
	}
}
