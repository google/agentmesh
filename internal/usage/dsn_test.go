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
