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
	"encoding/json"
	"fmt"
	"testing"
)

func TestAuthFailureTrackerDoesNotFailOpenAtCapacity(t *testing.T) {
	s := &Supervisor{
		serviceName: "test-acp",
		authFails:   mustNewAuthFailCache(),
	}

	// Fill past maxTrackedAuthPeers with distinct failing callers.
	for i := range maxTrackedAuthPeers + 50 {
		s.recordAuthFailure(fmt.Sprintf("peer-flood-%d", i))
	}

	// A new attacker arriving after capacity saturation MUST still be tracked
	// and rate-limited after maxAuthFailsPerMin failures (never fail open).
	const attacker = "peer-attacker-post-capacity"
	for i := range maxAuthFailsPerMin {
		if s.isAuthRateLimited(attacker) {
			t.Fatalf("attacker rate-limited early after %d failures", i)
		}
		s.recordAuthFailure(attacker)
	}
	if !s.isAuthRateLimited(attacker) {
		t.Fatalf("attacker was NOT rate-limited after %d failures once tracker reached capacity", maxAuthFailsPerMin)
	}

	// An actively hammering blocked attacker must stay MRU and resist eviction
	// while idle single-failure peers churn through the cache.
	for i := range maxTrackedAuthPeers * 2 {
		if !s.isAuthRateLimited(attacker) {
			t.Fatalf("active blocked attacker was evicted during churn at iter %d", i)
		}
		s.recordAuthFailure(fmt.Sprintf("idle-churn-%d", i))
	}
}

func TestParseJSONRPCID(t *testing.T) {
	cases := []struct {
		name   string
		raw    json.RawMessage
		wantOK bool
	}{
		{"string id", json.RawMessage(`"req-1"`), true},
		{"empty string id", json.RawMessage(`""`), true},
		{"zero numeric id", json.RawMessage(`0`), true},
		{"numeric id", json.RawMessage(`42`), true},
		{"fractional numeric id falls back", json.RawMessage(`1.5`), false},
		{"uint64 overflow numeric id falls back", json.RawMessage(`18446744073709551615`), false},
		{"trailing token falls back", json.RawMessage(`1 2`), false},
		{"null id", json.RawMessage(`null`), false},
		{"empty id", nil, false},
		{"object id", json.RawMessage(`{}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := parseJSONRPCID(tc.raw)
			if ok != tc.wantOK {
				t.Fatalf("parseJSONRPCID(%s) ok = %v, want %v", string(tc.raw), ok, tc.wantOK)
			}
			if ok && !id.IsValid() {
				t.Fatalf("parseJSONRPCID(%s) returned invalid jsonrpc.ID", string(tc.raw))
			}
		})
	}
}
