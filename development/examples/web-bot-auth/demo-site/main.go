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

// Command demo-site stands in for the two things outside the mesh in the
// Web Bot Auth example:
//
//   - POST /sts/token is an RFC 8693 token endpoint, the provider STS the
//     destination's oidc_federation broker exchanges the border JWT at.
//   - Every other path is the shop. It lets a request in only when it carries
//     a valid Web Bot Auth signature from a key in -directory, the way a CDN
//     bot wall would, and reports whether the broker's token arrived too.
//
// It verifies just the component set the example signer uses; a real site
// uses a full RFC 9421 verifier.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	federatedToken = "demo-federated-access-token"
	grantType      = "urn:ietf:params:oauth:grant-type:token-exchange"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18893", "listen address")
	dirPath := flag.String("directory", "", "key directory (JWKS) printed by signer -directory")
	audience := flag.String("audience", "", "audience the token endpoint expects")
	flag.Parse()

	keys, err := loadDirectory(*dirPath)
	if err != nil {
		log.Fatalf("demo-site: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sts/token", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("grant_type") != grantType || r.PostFormValue("audience") != *audience ||
			strings.Count(r.PostFormValue("subject_token"), ".") != 2 {
			log.Printf("sts: refused exchange for audience %q", r.PostFormValue("audience"))
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		log.Printf("sts: exchanged a border JWT for audience %q", *audience)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      federatedToken,
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"token_type":        "Bearer",
			"expires_in":        300,
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		keyID, err := verify(r, keys, time.Now())
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			log.Printf("shop: %s %s%s refused: %v", r.Method, r.Host, r.URL.Path, err)
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unverified bot: " + err.Error()})
			return
		}
		log.Printf("shop: %s %s%s signed by %s", r.Method, r.Host, r.URL.Path, keyID)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":                  r.URL.Path,
			"signed_by":             keyID,
			"signature_agent":       r.Header.Get("Signature-Agent"),
			"broker_token_received": r.Header.Get("Authorization") == "Bearer "+federatedToken,
		})
	})
	log.Printf("demo-site: listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func loadDirectory(path string) (map[string]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var dir struct {
		Keys []struct {
			Kty, Crv, X, Kid string
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &dir); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range dir.Keys {
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if k.Kty != "OKP" || k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = x
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s has no Ed25519 key", path)
	}
	return keys, nil
}

var (
	memberRE = regexp.MustCompile(`^([a-z*][a-z0-9_.*-]*)=(.*)$`)
	paramRE  = regexp.MustCompile(`;([a-z]+)=("[^"]*"|[0-9]+)`)
)

// verify accepts one signature over ("@authority" "signature-agent";key=L).
func verify(r *http.Request, keys map[string]ed25519.PublicKey, now time.Time) (string, error) {
	agent := memberRE.FindStringSubmatch(r.Header.Get("Signature-Agent"))
	input := memberRE.FindStringSubmatch(r.Header.Get("Signature-Input"))
	sig := memberRE.FindStringSubmatch(r.Header.Get("Signature"))
	if agent == nil || input == nil || sig == nil {
		return "", errors.New("no Web Bot Auth signature")
	}
	label := input[1]
	if agent[1] != label || sig[1] != label {
		return "", errors.New("labels do not match")
	}
	params := input[2]
	if !strings.HasPrefix(params, `("@authority" "signature-agent";key="`+label+`");`) {
		return "", errors.New("unexpected covered components")
	}
	p := map[string]string{}
	for _, m := range paramRE.FindAllStringSubmatch(params, -1) {
		p[m[1]] = strings.Trim(m[2], `"`)
	}
	if p["tag"] != "web-bot-auth" {
		return "", errors.New(`tag is not "web-bot-auth"`)
	}
	created, err1 := strconv.ParseInt(p["created"], 10, 64)
	expires, err2 := strconv.ParseInt(p["expires"], 10, 64)
	if err1 != nil || err2 != nil || now.Unix() < created || now.Unix() > expires {
		return "", errors.New("signature is not valid now")
	}
	pub, ok := keys[p["keyid"]]
	if !ok {
		return "", fmt.Errorf("unknown keyid %q", p["keyid"])
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Trim(sig[2], ":"))
	if err != nil {
		return "", errors.New("signature is not base64")
	}
	base := `"@authority": ` + strings.ToLower(r.Host) + "\n" +
		`"signature-agent";key="` + label + `": ` + agent[2] + "\n" +
		`"@signature-params": ` + params
	if !ed25519.Verify(pub, []byte(base), raw) {
		return "", errors.New("signature does not verify")
	}
	return p["keyid"], nil
}
