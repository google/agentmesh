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

package auth0org_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/encoding/protojson"
)

// TestOrganizationSwitch starts after OIDC verification. Each login gives
// the same shared node a fresh set of claims for the same subject.
func TestOrganizationSwitch(t *testing.T) {
	data, err := os.ReadFile("policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg api.PolicyConfig
	if err := protojson.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	paths, err := api.CollectPolicyClaimPaths(cfg.Bindings, cfg.AttestedClaims)
	if err != nil {
		t.Fatal(err)
	}
	compiled, warnings := api.BuildPolicyRules(cfg.Roles, cfg.Bindings)
	if len(warnings) != 0 {
		t.Fatalf("BuildPolicyRules: %v", warnings)
	}
	rules, err := api.ParseDatalogRules(api.PolicyRuleTexts(compiled))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, gatewayKey, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := peer.IDFromPublicKey(gatewayKey)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, org string
		roles     []any
		wantCalc  bool
	}{
		{"North", "org_North", []any{"reader", "analyst"}, true},
		{"same role in South", "org_South", []any{"reader", "analyst"}, false},
		{"no organization", "", []any{"reader", "analyst"}, false},
		{"new North login after role removal", "org_North", []any{"reader"}, false},
		{"missing role claim", "org_North", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.MapClaims{"iss": "https://login.example.com/", "sub": "auth0|sam"}
			if tc.org != "" {
				claims["org_id"] = tc.org
			}
			if tc.roles != nil {
				claims["https://tools.example.com/roles"] = tc.roles
			}
			facts, warnings := api.ExtractVerifiedClaims(claims, paths)
			if len(warnings) != 0 {
				t.Fatalf("ExtractVerifiedClaims: %v", warnings)
			}

			// Leave the roles empty so the compiled bindings have to grant access.
			raw, err := identity.MintDelegatedBiscuitTokenWithClaims(priv, claims, gateway,
				time.Now().Add(time.Minute), nil, nil, facts, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := identity.UnmarshalInbound(raw)
			if err != nil {
				t.Fatal(err)
			}

			// A working status call keeps a broken session from passing as isolation.
			for _, service := range []string{"status", "calc"} {
				auth, err := token.Authorizer(pub, identity.AuthorizerOptions(time.Second)...)
				if err != nil {
					t.Fatal(err)
				}
				req := identity.MeshRequest{ServiceType: "mcp", ServiceName: service, ConnectionPeer: gateway}
				err = identity.AuthorizeMeshRequest(auth, req, identity.MeshPolicy{MeshRules: rules})
				var want error
				if service == "calc" && !tc.wantCalc {
					want = biscuit.ErrNoMatchingPolicy
				}
				if !errors.Is(err, want) {
					t.Errorf("mcp://%s: got %v, want %v", service, err, want)
				} else if err != nil {
					t.Logf("mcp://%s denied (%v)", service, err)
				} else {
					t.Logf("mcp://%s allowed", service)
				}
			}
		})
	}
}
