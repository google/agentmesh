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

package controlplane

import (
	"testing"

	"github.com/google/uuid"
)

func TestNewUUIDv4(t *testing.T) {
	seen := make(map[string]struct{}, 16)
	for i := range 16 {
		got, err := newUUIDv4()
		if err != nil {
			t.Fatalf("iter %d: newUUIDv4() error = %v", i, err)
		}
		parsed, err := uuid.Parse(got)
		if err != nil {
			t.Fatalf("iter %d: uuid.Parse(%q) error = %v", i, got, err)
		}
		if parsed.Version() != 4 {
			t.Fatalf("iter %d: version = %d, want 4", i, parsed.Version())
		}
		if parsed.Variant() != uuid.RFC4122 {
			t.Fatalf("iter %d: variant = %v, want RFC4122", i, parsed.Variant())
		}
		if _, dup := seen[got]; dup {
			t.Fatalf("iter %d: duplicate UUID %q", i, got)
		}
		seen[got] = struct{}{}
	}
}
