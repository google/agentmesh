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

package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestMintBiscuitRejectsReservedCustomDatalog(t *testing.T) {
	_, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate cp key: %v", err)
	}
	_, nodePub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	pid, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		t.Fatalf("peer id: %v", err)
	}

	reservedPayloads := []string{
		`hw_tier(0, "tier_0_silicon_interlock")`,
		`declassifier_key(hex:00)`,
		`stratum(0)`,
		`role("mesh:role:router")`,
		`right("relay")`,
		`tp_declassify("a", "b", hex:00, hex:01, 2026-12-21T00:00:00Z)`,
	}
	for _, payload := range reservedPayloads {
		roles := []*api.PolicyRole{{
			Name:          "attacker-role",
			CustomDatalog: []string{payload},
		}}
		if _, _, err := MintBiscuitToken(cpPriv, jwt.MapClaims{"sub": "alice"}, nil, pid, time.Now().Add(time.Hour), []string{"attacker-role"}, roles, nil); err == nil {
			t.Errorf("MintBiscuitToken accepted reserved custom_datalog %q, want error", payload)
		}
	}

	// Legitimate custom right remains allowed.
	validRoles := []*api.PolicyRole{{
		Name:          "reader-role",
		CustomDatalog: []string{`right("data:read");`},
	}}
	if _, _, err := MintBiscuitToken(cpPriv, jwt.MapClaims{"sub": "alice"}, nil, pid, time.Now().Add(time.Hour), []string{"reader-role"}, validRoles, nil); err != nil {
		t.Fatalf("MintBiscuitToken rejected valid custom_datalog: %v", err)
	}
}
