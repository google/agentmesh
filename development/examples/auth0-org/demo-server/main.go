// Copyright 2027 Google LLC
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

// demo-server runs the loopback services behind run.sh:
//  1. An OpenID Connect issuer (--addr) that stands in for an Auth0 tenant. Its
//     ID tokens carry the org_id that Auth0 supplies and the roles claim that
//     the guide's Post Login Action adds. The script can remove an
//     organization role between two logins.
//  2. A second issuer (--other-addr) with the same members, which the mesh
//     does not trust.
//  3. The two MCP servers of policy.json, on --addr.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18980", "Loopback address of the trusted issuer and the MCP servers")
	otherAddr := flag.String("other-addr", "127.0.0.1:18981", "Loopback address of the issuer the mesh does not trust")
	lifetime := flag.Duration("id-token-lifetime", time.Minute, "Lifetime of the ID tokens of both issuers")
	flag.Parse()

	mux := newIssuer("http://"+*addr+"/", *lifetime)
	mux.Handle("/mcp/status", mcpServer("status"))
	mux.Handle("/mcp/calc", mcpServer("calc"))

	errs := make(chan error)
	go func() { errs <- serve(*otherAddr, newIssuer("http://"+*otherAddr+"/", *lifetime)) }()
	go func() { errs <- serve(*addr, mux) }()
	log.Fatal(<-errs)
}

func serve(addr string, handler http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

func mcpServer(name string) http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: name, Version: "example"}, nil)
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
}

type membership struct{ user, org string }

// newIssuer serves discovery, the signing key, POST /login and DELETE /role.
// The issuer ends in a slash, as Auth0's do.
func newIssuer(issuer string, lifetime time.Duration) *http.ServeMux {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("generate signing key: %v", err)
	}
	var mu sync.Mutex
	roles := map[membership][]string{
		{"sam", "org_North"}:  {"reader", "analyst"},
		{"sam", "org_South"}:  {"reader", "analyst"},
		{"alex", "org_North"}: {"reader", "analyst"},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"issuer": issuer, "jwks_uri": issuer + ".well-known/jwks.json"})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "example",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		member := membership{r.FormValue("user"), r.FormValue("org")}
		mu.Lock()
		granted, ok := roles[member]
		mu.Unlock()
		if !ok {
			http.Error(w, "not a member of the organization", http.StatusForbidden)
			return
		}
		now := time.Now()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":                             issuer,
			"sub":                             "auth0|" + member.user,
			"aud":                             r.FormValue("client_id"),
			"iat":                             now.Unix(),
			"exp":                             now.Add(lifetime).Unix(),
			"org_id":                          member.org,
			"https://tools.example.com/roles": granted,
		})
		token.Header["kid"] = "example"
		signed, err := token.SignedString(key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(signed))
	})
	mux.HandleFunc("DELETE /role", func(w http.ResponseWriter, r *http.Request) {
		member := membership{r.FormValue("user"), r.FormValue("org")}
		mu.Lock()
		defer mu.Unlock()
		i := slices.Index(roles[member], r.FormValue("role"))
		if i < 0 {
			http.Error(w, "the member does not have this role", http.StatusNotFound)
			return
		}
		// Clone first: a login may still be encoding the old list.
		roles[member] = slices.Delete(slices.Clone(roles[member]), i, i+1)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
