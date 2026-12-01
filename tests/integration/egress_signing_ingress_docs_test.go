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

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/httpsig"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/standalone"
	"github.com/libp2p/go-libp2p/core/crypto"
	"google.golang.org/protobuf/encoding/protojson"
)

// TestNativeEgressSigningAndDHTIngressDocuments exercises the full native WBA +
// UCP REST + UCP MCP loop with zero external sidecars:
//  1. A PEP node receives an EgressDestination with RFC 9421 signing, declarative
//     header/JSON transforms, and templated ingress_documents.
//  2. The PEP signs its read-only ingress documents with its Ed25519 libp2p key
//     and publishes them under PeerKey into the Kademlia directory.
//  3. The router verifies and serves /.well-known/jwks.json,
//     /.well-known/http-message-signatures-directory, and
//     /.well-known/ucp-profile.json directly from the directory (zero inbound
//     stream to the PEP).
//  4. Another mesh node verifies those same documents offline via FindPeer.
//  5. Outbound REST and MCP requests through /egress/<dest> have headers and
//     JSON body rewritten, then signed with RFC 9421 + Content-Digest; the
//     upstream merchant fetches public keys back via router External Ingress
//     and cryptographically verifies every request.
func TestNativeEgressSigningAndDHTIngressDocuments(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, err := standalone.New(standalone.Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("standalone.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("standalone.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Generate an ES256 operator key in the PEP's secrets directory.
	secretsDir := t.TempDir()
	opKey, err := httpsig.GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	opPEM, err := httpsig.MarshalPKCS8PEM(opKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "commerce-operator.pem"), opPEM, 0o600); err != nil {
		t.Fatalf("write operator key: %v", err)
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}

	// Mock merchant that fetches keys back through router External Ingress and
	// cryptographically verifies both UCP REST and UCP MCP requests.
	merchant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}

		// 1. Extract Signature-Agent URL and fetch WBA key directory from router.
		sigAgent := r.Header.Get("Signature-Agent")
		_, quotedURL, ok := strings.Cut(sigAgent, "=")
		if !ok {
			http.Error(w, "missing Signature-Agent", http.StatusUnauthorized)
			return
		}
		dirURL := strings.Trim(strings.TrimSpace(quotedURL), `"`)
		dirResp, err := httpClient.Get(dirURL)
		if err != nil {
			http.Error(w, "fetch Signature-Agent directory: "+err.Error(), http.StatusBadGateway)
			return
		}
		dirBody, _ := io.ReadAll(dirResp.Body)
		_ = dirResp.Body.Close()
		if dirResp.StatusCode != http.StatusOK {
			http.Error(w, "Signature-Agent directory status "+dirResp.Status, http.StatusUnauthorized)
			return
		}
		if dirResp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(dirResp.Header.Get("Content-Security-Policy"), "sandbox") {
			http.Error(w, "missing security headers on directory response", http.StatusBadGateway)
			return
		}
		if dirResp.Header.Get("Signature") == "" || dirResp.Header.Get("Content-Digest") == "" {
			http.Error(w, "missing pre-signed directory headers", http.StatusBadGateway)
			return
		}
		var jwks httpsig.JWKS
		if err := json.Unmarshal(dirBody, &jwks); err != nil {
			http.Error(w, "invalid JWKS: "+err.Error(), http.StatusUnauthorized)
			return
		}
		if _, err := httpsig.VerifyDirectoryResponse(dirResp.Request.URL.Host, dirBody, dirResp.Header, jwks.Keys, time.Now().UTC()); err != nil {
			http.Error(w, "invalid pre-signed directory signature: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// 2. Extract UCP-Agent profile URL and fetch custom ingress document.
		ucpAgent := r.Header.Get("UCP-Agent")
		_, profQuoted, ok := strings.Cut(ucpAgent, "profile=")
		if !ok {
			http.Error(w, "missing UCP-Agent profile", http.StatusBadRequest)
			return
		}
		profURL := strings.Trim(strings.TrimSpace(profQuoted), `"`)
		profResp, err := httpClient.Get(profURL)
		if err != nil {
			http.Error(w, "fetch UCP profile: "+err.Error(), http.StatusBadGateway)
			return
		}
		profBody, _ := io.ReadAll(profResp.Body)
		_ = profResp.Body.Close()
		if profResp.StatusCode != http.StatusOK || !strings.Contains(string(profBody), opKey.KID) {
			http.Error(w, "invalid UCP profile response", http.StatusUnauthorized)
			return
		}

		// 3. Verify RFC 9421 signature + Content-Digest + covered headers.
		verified, err := httpsig.VerifyRequestWithOptions(r, body, jwks.Keys, time.Now().UTC(), httpsig.VerifyOptions{
			RequireTimestamps:       true,
			MaxLifetime:             24 * time.Hour,
			RequireAnyComponent:     []string{"@authority", "@target-uri"},
			RequireCoveredIfPresent: []string{"signature-agent"},
			RequireThumbprintKID:    true,
		})
		if err != nil {
			http.Error(w, "RFC 9421 verification failed: "+err.Error(), http.StatusUnauthorized)
			return
		}
		if verified.Tag != "web-bot-auth" || verified.KeyID != opKey.KID {
			http.Error(w, "unexpected tag or kid", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Idempotency-Key") == "" || !verified.HasComponent("ucp-agent") || !verified.HasComponent("idempotency-key") {
			http.Error(w, "missing required covered UCP headers", http.StatusBadRequest)
			return
		}

		if r.URL.Path == "/mcp" {
			var rpc struct {
				Params struct {
					Arguments struct {
						Meta map[string]map[string]string `json:"meta"`
					} `json:"arguments"`
				} `json:"params"`
			}
			if err := json.Unmarshal(body, &rpc); err != nil {
				http.Error(w, "invalid MCP JSON", http.StatusBadRequest)
				return
			}
			if got := rpc.Params.Arguments.Meta["ucp-agent"]["profile"]; got != profURL {
				http.Error(w, "MCP meta[ucp-agent].profile mismatch: "+got, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"chk_native_1","status":"incomplete"}`))
	}))
	defer merchant.Close()

	// Post policy with ONE native EgressDestination (zero external adapters).
	policy := &api.PolicyConfig{
		Roles: []*api.PolicyRole{
			{
				Name:            api.RoleRouter,
				AllowedTargets:  []string{"*"},
				AllowedServices: []string{"*"},
			},
			{
				Name:            api.RoleNode,
				AllowedTargets:  []string{"*"},
				AllowedServices: []string{"egress://flowers.example"},
			},
		},
		Egress: []*api.EgressDestination{
			{
				Name:         "flowers.example",
				TargetUrl:    merchant.URL,
				PreserveHost: true,
				ServedBy:     []string{api.RoleNode},
				Signing: &api.HTTPMessageSignature{
					Key:              "commerce-operator.pem",
					Tag:              "web-bot-auth",
					PublishPublicKey: true,
					KeyDirectoryUrl:  "{{ingress_url}}/.well-known/http-message-signatures-directory",
					ExtraHeaders:     []string{"ucp-agent", "idempotency-key"},
				},
				IngressDocuments: []*api.EgressIngressDocument{
					{
						Path:         ".well-known/ucp-profile.json",
						ContentType:  "application/json",
						BodyTemplate: `{"ucp":{"version":"2026-08-25"},"keys":{{public_jwks}}}`,
					},
				},
				Transforms: []*api.EgressTransform{
					{
						SetHeaders: map[string]string{
							"UCP-Agent": `profile="{{ingress_url}}/.well-known/ucp-profile.json"`,
						},
						DefaultHeaders: map[string]string{
							"Idempotency-Key": "{{uuid}}",
						},
					},
					{
						Match: &api.EgressTransformMatch{
							Methods:    []string{"POST"},
							PathPrefix: "/mcp",
							JsonEquals: map[string]string{"method": "tools/call"},
						},
						SetJson: []*api.EgressJSONMutation{
							{
								Path:         []string{"params", "arguments", "meta", "ucp-agent", "profile"},
								Value:        "{{ingress_url}}/.well-known/ucp-profile.json",
								OnlyIfAbsent: true,
							},
						},
					},
				},
			},
		},
	}
	polBytes, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(policy)
	if err != nil {
		t.Fatalf("marshal policy: %v", err)
	}
	polReq, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.PublicURL()+"/policies", bytes.NewReader(polBytes))
	if err != nil {
		t.Fatalf("new policy request: %v", err)
	}
	polReq.Header.Set("Authorization", "Bearer "+srv.AdminToken())
	polReq.Header.Set("Content-Type", "application/json")
	polResp, err := httpClient.Do(polReq)
	if err != nil {
		t.Fatalf("POST /policies: %v", err)
	}
	polRespBody, _ := io.ReadAll(polResp.Body)
	_ = polResp.Body.Close()
	if polResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /policies = %d: %s", polResp.StatusCode, string(polRespBody))
	}

	// Start PEP node with SecretsDir and LocalAddr.
	apiToken := "test-local-api-token"
	pepStore, err := node.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore(pep): %v", err)
	}
	t.Cleanup(func() { _ = pepStore.Close() })
	pepPriv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(pep): %v", err)
	}
	pepNode, err := node.NewAgentMeshNode(node.Options{
		PrivKey:           pepPriv,
		Store:             pepStore,
		ListenAddrs:       []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:     true,
		RequiredRole:      api.RoleNode,
		SecretsDir:        secretsDir,
		DiscoveryInterval: "50ms",
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode(pep): %v", err)
	}
	if err := pepNode.Start(ctx); err != nil {
		t.Fatalf("pepNode.Start: %v", err)
	}
	t.Cleanup(func() {
		if pepNode.Host != nil {
			_ = pepNode.Host.Close()
		}
	})
	sidecarSrv, err := node.StartSidecarServer(pepNode, "127.0.0.1:0", "", apiToken, "", "", "")
	if err != nil {
		t.Fatalf("StartSidecarServer(pep): %v", err)
	}
	t.Cleanup(func() { _ = sidecarSrv.Close() })

	if err := pepNode.EnrollBootstrap(ctx, srv.PublicURL(), srv.JoinToken()); err != nil {
		t.Fatalf("pepNode.EnrollBootstrap: %v", err)
	}
	if err := pepStore.SaveControlPlaneURL(srv.PublicURL()); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}
	if err := pepNode.SyncControlPlane(ctx); err != nil {
		t.Fatalf("pepNode.SyncControlPlane: %v", err)
	}

	// Start a second plain peer node to test offline-verified FindPeer document lookup.
	peerNode := newStandaloneTestNode(t, ctx)
	if err := peerNode.EnrollBootstrap(ctx, srv.PublicURL(), srv.JoinToken()); err != nil {
		t.Fatalf("peerNode.EnrollBootstrap: %v", err)
	}

	// Wait until PEP's signed ingress documents appear on router External Ingress.
	jwksURL := srv.IngressURL() + "/" + pepNode.Host.ID().String() + "/.well-known/jwks.json"
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := httpClient.Get(jwksURL)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(string(body), opKey.KID) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s to publish KID %s", jwksURL, opKey.KID)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify peerNode can fetch and offline-verify PEP's signed documents via DHT FindPeer.
	bundle, err := peerNode.LookupPeerDocuments(ctx, pepNode.Host.ID())
	if err != nil {
		t.Fatalf("peerNode.LookupPeerDocuments: %v", err)
	}
	if api.FindIngressDocument(bundle, api.WellKnownJWKSPath) == nil ||
		api.FindIngressDocument(bundle, api.WellKnownHTTPSigDirPath) == nil ||
		api.FindIngressDocument(bundle, ".well-known/ucp-profile.json") == nil {
		t.Fatalf("peerNode.LookupPeerDocuments missing expected docs: %+v", bundle.GetDocuments())
	}

	// 1. Live UCP REST checkout through native egress (zero sidecars, zero secrets in caller).
	restReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+pepNode.BoundHTTPAddr+"/egress/flowers.example/ucp/checkout-sessions",
		strings.NewReader(`{"line_items":[{"item":{"id":"bouquet_roses"},"quantity":1}]}`))
	if err != nil {
		t.Fatalf("new REST egress req: %v", err)
	}
	restReq.Header.Set("Authorization", "Bearer "+apiToken)
	restReq.Header.Set("Content-Type", "application/json")
	restResp, err := httpClient.Do(restReq)
	if err != nil {
		t.Fatalf("REST egress call: %v", err)
	}
	restBody, _ := io.ReadAll(restResp.Body)
	_ = restResp.Body.Close()
	if restResp.StatusCode != http.StatusCreated {
		t.Fatalf("REST egress status = %d, want 201 (body=%s)", restResp.StatusCode, string(restBody))
	}

	// 2. Live UCP MCP tools/call through native egress (declarative JSON meta injection + RFC 9421).
	mcpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+pepNode.BoundHTTPAddr+"/egress/flowers.example/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_catalog","arguments":{"catalog":{"query":"roses"}}}}`))
	if err != nil {
		t.Fatalf("new MCP egress req: %v", err)
	}
	mcpReq.Header.Set("Authorization", "Bearer "+apiToken)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := httpClient.Do(mcpReq)
	if err != nil {
		t.Fatalf("MCP egress call: %v", err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("MCP egress status = %d, want 200 (body=%s)", mcpResp.StatusCode, string(mcpBody))
	}
}
