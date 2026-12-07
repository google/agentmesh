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

package usage

import (
	"context"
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
			slashPath: "/var/lib/agentmesh/usage.db",
			want:      "file:///var/lib/agentmesh/usage.db?" + query,
		},
		{
			name:      "posix special characters",
			slashPath: "/tmp/my #dir?v=1/usage.db",
			want:      "file:///tmp/my%20%23dir%3Fv=1/usage.db?" + query,
		},
		{
			name:      "windows drive path",
			slashPath: "C:/Users/RUNNER~1/AppData/Local/Temp/usage.db",
			want:      "file:///C:/Users/RUNNER~1/AppData/Local/Temp/usage.db?" + query,
		},
		{
			name:      "windows lowercase drive with spaces and hash",
			slashPath: "d:/Agent Mesh/#data/usage.db",
			want:      "file:///d:/Agent%20Mesh/%23data/usage.db?" + query,
		},
		{
			name:      "windows UNC path",
			slashPath: "//fileserver/share/agentmesh/usage.db",
			want:      "file:////fileserver/share/agentmesh/usage.db?" + query,
		},
		{
			name:      "relative path omits authority",
			slashPath: "data dir/usage.db",
			want:      "file:data%20dir/usage.db?" + query,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatSQLiteFileURI(tc.slashPath, query); got != tc.want {
				t.Fatalf("formatSQLiteFileURI(%q) = %q, want %q", tc.slashPath, got, tc.want)
			}
		})
	}

	// Live round-trip against SQLite using a directory with spaces and a relative directory.
	t.Run("live open absolute with spaces", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "my data #1")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		l, err := OpenLedger(dir, nil, 7)
		if err != nil {
			t.Fatalf("OpenLedger(%q): %v", dir, err)
		}
		if err := l.Close(context.Background()); err != nil {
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
		l, err := OpenLedger(relDir, nil, 7)
		if err != nil {
			t.Fatalf("OpenLedger(%q): %v", relDir, err)
		}
		if err := l.Close(context.Background()); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}
