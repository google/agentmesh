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

package sqliteutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFormatFileURI(t *testing.T) {
	const query = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	cases := []struct {
		name      string
		slashPath string
		want      string
	}{
		{
			name:      "posix absolute path",
			slashPath: "/var/lib/agentmesh/store.db",
			want:      "file:///var/lib/agentmesh/store.db?" + query,
		},
		{
			name:      "posix special characters",
			slashPath: "/tmp/my #dir?v=1/store.db",
			want:      "file:///tmp/my%20%23dir%3Fv=1/store.db?" + query,
		},
		{
			name:      "windows drive path",
			slashPath: "C:/Users/RUNNER~1/AppData/Local/Temp/store.db",
			want:      "file:///C:/Users/RUNNER~1/AppData/Local/Temp/store.db?" + query,
		},
		{
			name:      "windows lowercase drive with spaces and hash",
			slashPath: "d:/Agent Mesh/#data/store.db",
			want:      "file:///d:/Agent%20Mesh/%23data/store.db?" + query,
		},
		{
			name:      "windows UNC path",
			slashPath: "//fileserver/share/agentmesh/store.db",
			want:      "file:////fileserver/share/agentmesh/store.db?" + query,
		},
		{
			name:      "relative path omits authority",
			slashPath: "data dir/store.db",
			want:      "file:data%20dir/store.db?" + query,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatFileURI(tc.slashPath, query); got != tc.want {
				t.Fatalf("FormatFileURI(%q) = %q, want %q", tc.slashPath, got, tc.want)
			}
		})
	}
}

func TestFilePathFromDSN(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
		want string
	}{
		{"empty", "", ""},
		{"plain memory", ":memory:", ""},
		{"memory with params", "file::memory:?cache=shared", ""},
		{"named memory uri", "file:memdb1?mode=memory&cache=shared", ""},
		{"plain file path", "/var/lib/agentmesh/cp.db?_pragma=busy_timeout(5000)", "/var/lib/agentmesh/cp.db"},
		{"rfc8089 posix uri", "file:///tmp/my%20%23dir/cp.db?_pragma=journal_mode(WAL)", filepath.FromSlash("/tmp/my #dir/cp.db")},
		{"rfc8089 localhost authority", "file://localhost/var/lib/cp.db?_pragma=journal_mode(WAL)", filepath.FromSlash("/var/lib/cp.db")},
		{"rfc8089 UNC authority", "file://fileserver/share/cp.db?_pragma=journal_mode(WAL)", filepath.FromSlash("//fileserver/share/cp.db")},
		{"rfc8089 windows uri", "file:///C:/Users/test/cp.db?_pragma=journal_mode(WAL)", filepath.FromSlash("C:/Users/test/cp.db")},
		{"relative uri", "file:data%20dir/cp.db?_pragma=busy_timeout(5000)", filepath.FromSlash("data dir/cp.db")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FilePathFromDSN(tc.dsn); got != tc.want {
				t.Fatalf("FilePathFromDSN(%q) = %q, want %q", tc.dsn, got, tc.want)
			}
		})
	}
}

func TestEnsureRestrictedFileAndTightenSidecars(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	if err := EnsureRestrictedFile(dbPath); err != nil {
		t.Fatalf("EnsureRestrictedFile: %v", err)
	}
	walPath := dbPath + "-wal"
	if err := os.WriteFile(walPath, []byte("wal"), 0o644); err != nil {
		t.Fatalf("WriteFile(wal): %v", err)
	}
	if err := TightenSidecarPerms(dbPath); err != nil {
		t.Fatalf("TightenSidecarPerms: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{dbPath, walPath} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("Stat(%s): %v", p, err)
			}
			if mode := info.Mode().Perm(); mode != 0o600 {
				t.Errorf("%s mode = %04o, want 0600", p, mode)
			}
		}
	}
}
