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
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
)

// TestMintNarrowedGrant pins what a role with PolicyRole.http mints: the
// narrowed entry appears as role-scoped Block 0 authority rules
// (role_http_method_ok, role_http_path_ok, granted_service_exact), and not as
// an unconditional plain grant; the other entries are unchanged.
func TestMintNarrowedGrant(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerID := newTestPeer(t)

	role := &api.PolicyRole{
		Name:            "contractor",
		AllowedServices: []string{"mcp://tools", "egress://mam.internal.example.com"},
		Http: []*api.HTTPGrant{{
			Service: "egress://mam.internal.example.com",
			Methods: []string{"GET"},
			Paths:   []string{"/v2/public/*"},
		}},
	}
	token, err := MintBootstrapBiscuitToken(priv, peerID, "contractor", time.Now().Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	b, err := biscuit.Unmarshal(token)
	if err != nil {
		t.Fatal(err)
	}
	code := b.String()

	for _, want := range []string{
		`granted_service_set("mcp", {"tools"})`,
		`role_http_method_ok("contractor", "egress", "mam.internal.example.com")`,
		`role_http_path_ok("contractor", "egress", "mam.internal.example.com")`,
		`granted_service_exact("egress", "mam.internal.example.com") <-`,
	} {
		if !strings.Contains(code, want) {
			t.Errorf("token lacks %s; authority block:\n%s", want, code)
		}
	}
	// Verify the minted token authorizes GET /v2/public/ok and denies POST /v2/public/ok
	// and GET /v2/private/secret using only its Block 0 authority rules (no MeshRules).
	check := func(method, path string) error {
		auth, aErr := b.Authorizer(pub, biscuit.WithWorldOptions(datalog.WithMaxDuration(5*time.Second)))
		if aErr != nil {
			t.Fatalf("Authorizer: %v", aErr)
		}
		return AuthorizeMeshRequest(auth, MeshRequest{
			ConnectionPeer: peerID,
			ServiceType:    "egress",
			ServiceName:    "mam.internal.example.com",
			HasHTTP:        true,
			Method:         method,
			Path:           path,
		}, MeshPolicy{
			TargetFacts: []biscuit.Fact{api.MarkerFact(api.FactTargetUnrestricted)},
		})
	}
	if err := check("GET", "/v2/public/ok"); err != nil {
		t.Errorf("GET /v2/public/ok denied: %v", err)
	}
	if err := check("POST", "/v2/public/ok"); err == nil {
		t.Error("POST /v2/public/ok allowed, want deny")
	}
	if err := check("GET", "/v2/private/secret"); err == nil {
		t.Error("GET /v2/private/secret allowed, want deny")
	}
}

// TestMintedCrossRoleHTTPGrantsNoCartesianProduct verifies that a token minted
// with two roles narrowing the same HTTP service (contractor: GET /public/*,
// developer: POST /issues/*) never combines their methods and paths into a
// cross product when authorized via AuthorizeMeshRequest.
func TestMintedCrossRoleHTTPGrantsNoCartesianProduct(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerID := newTestPeer(t)

	roles := []*api.PolicyRole{
		{
			Name:            "contractor",
			AllowedServices: []string{"egress://api.github.com"},
			Http: []*api.HTTPGrant{{
				Service: "egress://api.github.com",
				Methods: []string{"GET"},
				Paths:   []string{"/public/*"},
			}},
		},
		{
			Name:            "developer",
			AllowedServices: []string{"egress://api.github.com"},
			Http: []*api.HTTPGrant{{
				Service: "egress://api.github.com",
				Methods: []string{"POST"},
				Paths:   []string{"/issues/*"},
			}},
		},
	}
	token, _, err := MintBiscuitToken(
		priv,
		jwt.MapClaims{"sub": "alice", "email": "alice@example.com"},
		nil,
		peerID,
		time.Now().Add(time.Hour),
		[]string{"contractor", "developer"},
		roles,
		nil,
	)
	if err != nil {
		t.Fatalf("MintBiscuitToken: %v", err)
	}
	b, err := biscuit.Unmarshal(token)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	check := func(method, path string) error {
		auth, aErr := b.Authorizer(pub, biscuit.WithWorldOptions(datalog.WithMaxDuration(5*time.Second)))
		if aErr != nil {
			t.Fatalf("Authorizer: %v", aErr)
		}
		return AuthorizeMeshRequest(auth, MeshRequest{
			ConnectionPeer: peerID,
			ServiceType:    "egress",
			ServiceName:    "api.github.com",
			HasHTTP:        true,
			Method:         method,
			Path:           path,
		}, MeshPolicy{
			TargetFacts: []biscuit.Fact{api.MarkerFact(api.FactTargetUnrestricted)},
		})
	}

	if err := check("GET", "/public/readme"); err != nil {
		t.Errorf("GET /public/readme denied for contractor+developer token: %v", err)
	}
	if err := check("POST", "/issues/42"); err != nil {
		t.Errorf("POST /issues/42 denied for contractor+developer token: %v", err)
	}
	if err := check("POST", "/public/readme"); err == nil {
		t.Error("POST /public/readme allowed for contractor+developer token: cross-role Cartesian product!")
	}
	if err := check("GET", "/issues/42"); err == nil {
		t.Error("GET /issues/42 allowed for contractor+developer token: cross-role Cartesian product!")
	}
}
