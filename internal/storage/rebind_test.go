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

package storage

import "testing"

func TestSQLStoreRebind(t *testing.T) {
	pg := &SQLStore{driverName: "postgres"}
	sq := &SQLStore{driverName: "sqlite"}

	cases := []struct {
		name     string
		query    string
		wantPG   string
		wantSQLt string
	}{
		{
			name:     "simple placeholders",
			query:    "SELECT * FROM nodes WHERE peer_id = ? AND role = ?",
			wantPG:   "SELECT * FROM nodes WHERE peer_id = $1 AND role = $2",
			wantSQLt: "SELECT * FROM nodes WHERE peer_id = ? AND role = ?",
		},
		{
			name:     "question mark inside single-quoted string literal preserved",
			query:    "SELECT '?' FROM nodes WHERE note = 'what''s up?' AND id = ?",
			wantPG:   "SELECT '?' FROM nodes WHERE note = 'what''s up?' AND id = $1",
			wantSQLt: "SELECT '?' FROM nodes WHERE note = 'what''s up?' AND id = ?",
		},
		{
			name:     "question mark inside double-quoted identifier preserved",
			query:    `SELECT "col?" FROM nodes WHERE id = ?`,
			wantPG:   `SELECT "col?" FROM nodes WHERE id = $1`,
			wantSQLt: `SELECT "col?" FROM nodes WHERE id = ?`,
		},
		{
			name:     "question mark inside line comment preserved",
			query:    "SELECT * -- why?\nFROM nodes WHERE id = ?",
			wantPG:   "SELECT * -- why?\nFROM nodes WHERE id = $1",
			wantSQLt: "SELECT * -- why?\nFROM nodes WHERE id = ?",
		},
		{
			name:     "question mark inside nested block comment preserved",
			query:    "SELECT /* outer ? /* inner ? */ still? */ 1 FROM nodes WHERE id = ?",
			wantPG:   "SELECT /* outer ? /* inner ? */ still? */ 1 FROM nodes WHERE id = $1",
			wantSQLt: "SELECT /* outer ? /* inner ? */ still? */ 1 FROM nodes WHERE id = ?",
		},
		{
			name:     "question mark inside dollar-quoted strings preserved",
			query:    "SELECT $$what?$$, $tag$who?$tag$ FROM nodes WHERE id = ? AND role = ?",
			wantPG:   "SELECT $$what?$$, $tag$who?$tag$ FROM nodes WHERE id = $1 AND role = $2",
			wantSQLt: "SELECT $$what?$$, $tag$who?$tag$ FROM nodes WHERE id = ? AND role = ?",
		},
		{
			name:     "question mark inside PostgreSQL E-escape string preserved",
			query:    `SELECT E'it\'s a ? test' FROM nodes WHERE id = ?`,
			wantPG:   `SELECT E'it\'s a ? test' FROM nodes WHERE id = $1`,
			wantSQLt: `SELECT E'it\'s a ? test' FROM nodes WHERE id = ?`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pg.rebind(tc.query); got != tc.wantPG {
				t.Errorf("pg.rebind() = %q, want %q", got, tc.wantPG)
			}
			if got := sq.rebind(tc.query); got != tc.wantSQLt {
				t.Errorf("sq.rebind() = %q, want %q", got, tc.wantSQLt)
			}
		})
	}
}
