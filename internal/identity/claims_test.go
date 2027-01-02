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
	"crypto/sha256"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// TestEveryMappedClaimBecomesAFact walks api.OIDCClaimToFact rather than a
// hardcoded list, so a claim added to the map is covered here without anyone
// remembering to extend this test. Minting used to special-case which facts
// were multi-valued, which meant a new entry in the map was accepted by the
// map's own consumers and then silently dropped at mint time.
func TestEveryMappedClaimBecomesAFact(t *testing.T) {
	for claimKey, factName := range api.OIDCClaimToFact() {
		t.Run(claimKey, func(t *testing.T) {
			got := map[string][]string{}
			collect := func(f biscuit.Fact) error {
				for _, id := range f.IDs {
					if s, ok := id.(biscuit.String); ok {
						got[f.Name] = append(got[f.Name], string(s))
					}
				}
				return nil
			}

			// A scalar claim, which is how sub and email arrive.
			if err := translateClaimsToFacts(collect, map[string]any{claimKey: "scalar-value"}); err != nil {
				t.Fatalf("translateClaimsToFacts: %v", err)
			}
			if vals := got[factName]; len(vals) != 1 || vals[0] != "scalar-value" {
				t.Errorf("claim %q produced %s = %v, want [scalar-value]", claimKey, factName, vals)
			}

			// A list claim, which is how groups and roles arrive.
			got = map[string][]string{}
			if err := translateClaimsToFacts(collect, map[string]any{claimKey: []any{"a", "b", "a"}}); err != nil {
				t.Fatalf("translateClaimsToFacts: %v", err)
			}
			if vals := got[factName]; len(vals) != 2 {
				t.Errorf("claim %q produced %s = %v, want two deduplicated values", claimKey, factName, vals)
			}
		})
	}
}

func TestIssuerClaimValidationAndMultiFactHWKeyInspection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(pPriv)
	if err != nil {
		t.Fatal(err)
	}

	// malformed issuer claim values containing comma, newline, or quotes must be rejected.
	for _, badIss := range []string{
		"https://idp.example,evil=1",
		"https://idp.example\ninjected",
		`https://idp.example"quoted`,
	} {
		if _, err := MintDelegatedBiscuitToken(priv, jwt.MapClaims{"iss": badIss, "sub": "alice"}, pid, time.Now().Add(time.Hour), []string{"dev"}, nil, nil, false); err == nil {
			t.Fatalf("MintDelegatedBiscuitToken accepted invalid issuer %q", badIss)
		}
	}

	// InspectVerifiedBiscuit collects ALL hw_key_hash and actor_hw_key_hash facts, not just facts[0].
	h1 := sha256.Sum256([]byte("hw-1"))
	h2 := sha256.Sum256([]byte("hw-2"))
	h3 := sha256.Sum256([]byte("actor-hw-1"))
	builder := biscuit.NewBuilder(priv)
	for _, f := range []biscuit.Fact{
		{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}},
		{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(pid.String())}}},
		{Predicate: biscuit.Predicate{Name: "hw_key_hash", IDs: []biscuit.Term{biscuit.Bytes(h1[:])}}},
		{Predicate: biscuit.Predicate{Name: "hw_key_hash", IDs: []biscuit.Term{biscuit.Bytes(h2[:])}}},
		{Predicate: biscuit.Predicate{Name: "actor_hw_key_hash", IDs: []biscuit.Term{biscuit.Bytes(h3[:])}}},
	} {
		if err := builder.AddAuthorityFact(f); err != nil {
			t.Fatal(err)
		}
	}
	b, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := InspectVerifiedBiscuit(raw, []ed25519.PublicKey{pub}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit: %v", err)
	}
	if got := len(claims.HWKeyHashes()); got != 3 {
		t.Fatalf("HWKeyHashes() returned %d hashes, want 3 (all facts collected)", got)
	}
}
