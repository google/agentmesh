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

package node

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeStrictJSONObjectWithErr(t *testing.T) {
	sentinel := errors.New("dup-key-sentinel")
	deep := strings.Repeat(`{"a":`, maxStrictJSONDepth+2) + `1` + strings.Repeat(`}`, maxStrictJSONDepth+2)

	tests := []struct {
		name         string
		body         string
		dupKeyErr    error
		wantErr      bool
		wantSentinel bool
	}{
		{
			name:      "valid nested object and array",
			body:      `{"messages":[{"role":"user","content":"hello"}],"count":1234567890123456789}`,
			dupKeyErr: sentinel,
		},
		{
			name:         "exact duplicate top-level key wraps sentinel",
			body:         `{"a":1,"a":2}`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: true,
		},
		{
			name:         "case-folded ASCII duplicate key wraps sentinel",
			body:         `{"Messages":[],"messages":[]}`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: true,
		},
		{
			name:         "unicode SimpleFold duplicate key wraps sentinel",
			body:         `{"\u017fystem":"a","system":"b"}`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: true,
		},
		{
			name:         "nested duplicate key inside array wraps sentinel",
			body:         `{"items":[{"k":1,"K":2}]}`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: true,
		},
		{
			name:         "duplicate key with nil sentinel still fails cleanly",
			body:         `{"a":1,"A":2}`,
			dupKeyErr:    nil,
			wantErr:      true,
			wantSentinel: false,
		},
		{
			name:         "top-level array does not wrap duplicate-key sentinel",
			body:         `[{"a":1}]`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: false,
		},
		{
			name:         "trailing tokens do not wrap duplicate-key sentinel",
			body:         `{"a":1} {"b":2}`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: false,
		},
		{
			name:         "malformed JSON does not wrap duplicate-key sentinel",
			body:         `{"a":`,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: false,
		},
		{
			name:         "excessive nesting depth rejected without wrapping sentinel",
			body:         deep,
			dupKeyErr:    sentinel,
			wantErr:      true,
			wantSentinel: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := decodeStrictJSONObjectWithErr([]byte(tc.body), tc.dupKeyErr)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if obj == nil {
					t.Fatal("expected non-nil map")
				}
				return
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if got := errors.Is(err, sentinel); got != tc.wantSentinel {
				t.Fatalf("errors.Is(err, sentinel) = %v, want %v (err=%v)", got, tc.wantSentinel, err)
			}
		})
	}
}
