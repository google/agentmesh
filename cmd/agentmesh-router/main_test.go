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

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestResolveSecretFlag covers how the router resolves an enrollment secret
// given as a value, as a file, or as both. Both set is an error rather than a
// silent preference for one of them: the router used to overwrite the flag
// value with the file's contents and log nothing, so enrollment could use a
// credential the operator did not choose.
func TestResolveSecretFlag(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("  mesh_tok_abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyFile, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		value   string
		path    string
		want    string
		wantErr bool
	}{
		{"neither", "", "", "", false},
		{"value on the command line", "mesh_tok_abc", "", "mesh_tok_abc", false},
		{"file, trimmed", "", tokenFile, "mesh_tok_abc", false},
		{"both set is an error", "mesh_tok_abc", tokenFile, "", true},
		{"missing file", "", filepath.Join(dir, "absent"), "", true},
		{"empty file", "", emptyFile, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveSecretFlag("bootstrap-token", tt.value, tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("resolveSecretFlag(%q, %q) error = nil, want an error", tt.value, tt.path)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveSecretFlag(%q, %q) error = %v, want nil", tt.value, tt.path, err)
			}
			if got != tt.want {
				t.Errorf("resolveSecretFlag(%q, %q) = %q, want %q", tt.value, tt.path, got, tt.want)
			}
		})
	}
}
