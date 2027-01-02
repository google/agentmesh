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

package integration_test

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/agentmesh/api"
)

// TestGoogleCloudEgress checks the federation step of the Google Cloud guide.
// The provider accepts a federated token directly. Real Vertex AI also needs
// service account impersonation through IAM Credentials.
func TestGoogleCloudEgress(t *testing.T) {
	one := buildBinary(t, "./cmd/agentmesh-one")
	node := buildBinary(t, "./cmd/agentmesh-node")
	issuer, mint := startCustomMockOIDC(t)
	port := getFreePort(t)
	cp := fmt.Sprintf("http://127.0.0.1:%d", port)
	admin := rand.Text()
	cmd := exec.CommandContext(t.Context(), one, "--bind-address", "127.0.0.1",
		"--port", strconv.Itoa(port), "--data-dir", t.TempDir(), "--no-join-token",
		"--enroll-qr=false", "--issuer", issuer, "--admin-token-path", tokenPath(t, admin))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	waitForControlPlane(t, port)

	const host = "aiplatform.googleapis.com"
	const path = "/v1/projects/demo/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent"
	const audience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agents/providers/mesh"
	const scope = "https://www.googleapis.com/auth/cloud-platform"
	verifier := oidc.NewVerifier(cp, oidc.NewRemoteKeySet(t.Context(), cp+"/jwks"), &oidc.Config{
		ClientID: audience, SupportedSigningAlgs: []string{oidc.ES256},
	})
	accessToken := rand.Text()
	var exchanges, calls atomic.Int32
	var actor atomic.Value
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/token" {
			exchanges.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil ||
				r.PostForm.Get("grant_type") != api.GrantTypeTokenExchange ||
				r.PostForm.Get("subject_token_type") != api.TokenTypeJWT ||
				r.PostForm.Get("requested_token_type") != api.TokenTypeAccessToken ||
				r.PostForm.Get("audience") != audience || r.PostForm.Get("scope") != scope {
				t.Error("unexpected STS exchange")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			token, err := verifier.Verify(r.Context(), r.PostForm.Get("subject_token"))
			if err != nil || token.Subject != "alice@example.com" {
				t.Errorf("expected a valid border JWT for Alice: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var claims struct{ Act struct{ Sub string } }
			if err := token.Claims(&claims); err != nil {
				t.Error(err)
			}
			actor.Store(claims.Act.Sub)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":300}`, accessToken)
			return
		}
		calls.Add(1)
		if r.Host != host || r.Method != http.MethodPost || r.URL.Path != path ||
			r.Header.Get("Authorization") != "Bearer "+accessToken ||
			r.Header.Get(api.HeaderMeshAuthentication) != "" || r.Header.Get(api.HeaderMeshBiscuit) != "" {
			t.Error("unexpected Vertex request or credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(provider.Close)

	policy := fmt.Sprintf(`roles:
  - name: mesh:role:router
    allowed_services: ["*"]
    allowed_targets: ["*"]
  - name: mesh:role:node
  - name: gateway
    allowed_targets: ["*"]
  - name: caller
    allowed_services: ["egress://%[1]s"]
    allowed_targets: ["*"]
    http:
      - service: "egress://%[1]s"
        methods: ["POST"]
        paths: ["%[2]s"]
  - name: reader
    allowed_services: ["system://mesh.catalog"]
bindings:
  - role: mesh:role:node
    members: ["user:gateway"]
  - role: gateway
    members: ["user:gateway"]
  - role: caller
    members: ["email:alice@example.com"]
  - role: reader
    members: ["email:bob@example.com"]
egress:
  - name: %[1]s
    served_by: ["gateway"]
    target_url: "%[3]s"
    preserve_host: true
    broker:
      oidc_federation:
        token_endpoint: "%[3]s/v1/token"
        audience: "%[4]s"
        scopes: ["%[5]s"]
`, host, path, provider.URL, audience, scope)
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	injectPolicyYAML(t, port, admin, file)
	gateway := launchNode(t, node, os.Environ(), t.TempDir(), "run",
		"--control-plane", cp, "--data-dir", t.TempDir(), "--allow-loopback",
		"--operator-socket-path=", "--socket-path=",
		"--api-token-path", tokenPath(t, rand.Text()),
		"--jwt-path", tokenPath(t, mint(map[string]any{"sub": "gateway"})))
	sidecar := "http://" + gateway.waitForAPI(t)
	base := sidecar + "/egress/" + host
	biscuit := func(name string) string {
		idToken := mint(map[string]any{"sub": name, "email": name + "@example.com"})
		return exchangeJWTForBiscuit(t, sidecar, idToken, "", true)
	}
	alice, bob := biscuit("alice"), biscuit("bob")
	client := &http.Client{Timeout: 5 * time.Second}
	check := func(member, token, target string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+target,
			strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"What is 2+3?"}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		t.Logf("%s POST %s: %d, STS=%d Vertex=%d", member, target, resp.StatusCode, exchanges.Load(), calls.Load())
		if want == http.StatusForbidden && !strings.Contains(resp.Header.Get("Proxy-Status"), "error=http_request_denied") {
			t.Fatalf("expected an egress policy denial, got Proxy-Status %q", resp.Header.Get("Proxy-Status"))
		}
		if resp.StatusCode != want || exchanges.Load() != 1 || calls.Load() != 1 {
			t.Fatalf("want HTTP %d with one exchange and one upstream request in total", want)
		}
	}
	check("Alice", alice, path, http.StatusOK)
	if actor.Load() != gateway.peerID.String() {
		t.Fatal("act.sub does not identify the egress node")
	}
	check("Bob", bob, path, http.StatusForbidden)
	check("Alice", alice, "/v1/projects/demo/locations/us-central1/endpoints", http.StatusForbidden)
}
