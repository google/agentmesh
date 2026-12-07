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

package acp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteFileDSN(t *testing.T) {
	const query = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	tests := []struct {
		name      string
		slashPath string
		want      string
	}{
		{
			name:      "posix absolute path",
			slashPath: "/var/lib/agentmesh/acp.db",
			want:      "file:///var/lib/agentmesh/acp.db?" + query,
		},
		{
			name:      "posix special characters",
			slashPath: "/tmp/my #dir?v=1/acp.db",
			want:      "file:///tmp/my%20%23dir%3Fv=1/acp.db?" + query,
		},
		{
			name:      "windows drive path",
			slashPath: "C:/Users/RUNNER~1/AppData/Local/Temp/acp.db",
			want:      "file:///C:/Users/RUNNER~1/AppData/Local/Temp/acp.db?" + query,
		},
		{
			name:      "windows lowercase drive with spaces and hash",
			slashPath: "d:/Agent Mesh/#data/acp.db",
			want:      "file:///d:/Agent%20Mesh/%23data/acp.db?" + query,
		},
		{
			name:      "windows UNC path",
			slashPath: "//fileserver/share/agentmesh/acp.db",
			want:      "file:////fileserver/share/agentmesh/acp.db?" + query,
		},
		{
			name:      "relative path omits authority",
			slashPath: "data dir/acp.db",
			want:      "file:data%20dir/acp.db?" + query,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatSQLiteFileURI(tc.slashPath, query); got != tc.want {
				t.Fatalf("formatSQLiteFileURI(%q) = %q, want %q", tc.slashPath, got, tc.want)
			}
		})
	}

	t.Run("live open absolute with spaces", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "my data #1")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		st, err := OpenStore(dir, 50)
		if err != nil {
			t.Fatalf("OpenStore(%q): %v", dir, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})

	t.Run("live open relative path", func(t *testing.T) {
		base := t.TempDir()
		t.Chdir(base)
		relDir := filepath.Join("rel", "data dir")
		if err := os.MkdirAll(relDir, 0700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		st, err := OpenStore(relDir, 50)
		if err != nil {
			t.Fatalf("OpenStore(%q): %v", relDir, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}
