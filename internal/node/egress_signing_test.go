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

package node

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
)

func TestApplyEgressTransforms(t *testing.T) {
	vars := egressTemplateVars{
		IngressURL:  "https://hub.sam-mesh.dev/ingress/12D3KooWTest",
		PeerID:      "12D3KooWTest",
		Destination: "flowers.ucpsandbox.com",
		KeyID:       "kid-1",
	}

	transforms := []*api.EgressTransform{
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
	}

	t.Run("injects MCP meta profile and default Idempotency-Key", func(t *testing.T) {
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_catalog","arguments":{"catalog":{"query":"roses"}}}}`)
		req := httptest.NewRequest(http.MethodPost, "http://egress/mcp", bytes.NewReader(body))
		outBody, err := applyEgressTransforms(req, body, transforms, vars)
		if err != nil {
			t.Fatalf("applyEgressTransforms: %v", err)
		}
		wantAgent := `profile="https://hub.sam-mesh.dev/ingress/12D3KooWTest/.well-known/ucp-profile.json"`
		if got := req.Header.Get("UCP-Agent"); got != wantAgent {
			t.Errorf("UCP-Agent = %q, want %q", got, wantAgent)
		}
		if got := req.Header.Get("Idempotency-Key"); len(got) != 36 {
			t.Errorf("Idempotency-Key = %q, want 36-char UUID", got)
		}

		var parsed map[string]any
		if err := json.Unmarshal(outBody, &parsed); err != nil {
			t.Fatalf("unmarshal transformed body: %v", err)
		}
		gotProfile, ok := lookupJSONStringPath(parsed, []string{"params", "arguments", "meta", "ucp-agent", "profile"})
		if !ok || gotProfile != "https://hub.sam-mesh.dev/ingress/12D3KooWTest/.well-known/ucp-profile.json" {
			t.Fatalf("transformed profile = %q (ok=%v), want ingress ucp-profile URL", gotProfile, ok)
		}
	})

	t.Run("preserves caller Idempotency-Key and ignores non-matching MCP method", func(t *testing.T) {
		body := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
		req := httptest.NewRequest(http.MethodPost, "http://egress/mcp", bytes.NewReader(body))
		req.Header.Set("Idempotency-Key", "caller-key-42")
		outBody, err := applyEgressTransforms(req, body, transforms, vars)
		if err != nil {
			t.Fatalf("applyEgressTransforms: %v", err)
		}
		if got := req.Header.Get("Idempotency-Key"); got != "caller-key-42" {
			t.Errorf("Idempotency-Key = %q, want caller-key-42", got)
		}
		if !bytes.Equal(outBody, body) {
			t.Errorf("non-matching tools/list body was mutated: got %s", string(outBody))
		}
	})
}

func TestEgressServiceSigningAndTransformsPipeline(t *testing.T) {
	secretsDir := t.TempDir()

	// Write a 2-key PEM bundle (ES256 primary + Ed25519 secondary for rotation).
	primaryKey, err := httpsig.GenerateES256()
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	secondaryKey, err := httpsig.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	pem1, err := httpsig.MarshalPKCS8PEM(primaryKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM(1): %v", err)
	}
	pem2, err := httpsig.MarshalPKCS8PEM(secondaryKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PEM(2): %v", err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "commerce.pem"), append(pem1, pem2...), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "api-token"), []byte("upstream-secret-token"), 0o600); err != nil {
		t.Fatalf("write static secret: %v", err)
	}

	var (
		gotHeaders  http.Header
		gotBody     []byte
		gotHost     string
		verifyErr   error
		verifiedSig *httpsig.VerifiedSignature
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotHost = r.Host
		gotBody, _ = io.ReadAll(r.Body)
		verifiedSig, verifyErr = httpsig.VerifyRequest(r, gotBody, []httpsig.JWK{primaryKey.JWK, secondaryKey.JWK}, time.Now().UTC())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	keyDirURL := "https://keys.corp.example/.well-known/http-message-signatures-directory"
	dest := &api.EgressDestination{
		Name:         "flowers.ucpsandbox.com",
		TargetUrl:    upstream.URL,
		Credential:   "api-token",
		PreserveHost: true,
		ServedBy:     []string{"pep"},
		Signing: &api.HTTPMessageSignature{
			Key:             "commerce.pem",
			Tag:             httpsig.TagWebBotAuth,
			KeyDirectoryUrl: keyDirURL,
			ExtraHeaders:    []string{"ucp-agent", "idempotency-key"},
			MaxBodyBytes:    1024,
		},
		Transforms: []*api.EgressTransform{
			{
				SetHeaders: map[string]string{
					"UCP-Agent": `profile="https://keys.corp.example/.well-known/ucp-profile.json"`,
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
						Path:  []string{"params", "arguments", "meta", "ucp-agent", "profile"},
						Value: "https://keys.corp.example/.well-known/ucp-profile.json",
					},
				},
			},
		},
	}

	svc, err := newEgressService(dest, secretsDir)
	if err != nil {
		t.Fatalf("newEgressService: %v", err)
	}
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}

	t.Run("strips spoofed headers, runs transforms, brokers auth, and signs final request", func(t *testing.T) {
		inBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_checkout","arguments":{}}}`)
		req := httptest.NewRequest(http.MethodPost, "http://local/mcp?v=1", bytes.NewReader(inBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer caller-spoofed")
		req.Header.Set("Signature", "sig1=:spoofed:")
		req.Header.Set("Signature-Input", `sig1=("@method");keyid="spoofed"`)
		req.Header.Set("Signature-Agent", `sig1="https://evil.example"`)
		req.Header.Set("Content-Digest", "sha-256=:spoofed:")

		rr := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201 (body=%s)", rr.Code, rr.Body.String())
		}
		if verifyErr != nil {
			t.Fatalf("upstream RFC 9421 verification failed: %v", verifyErr)
		}
		if gotHost != "flowers.ucpsandbox.com" {
			t.Errorf("upstream Host = %q, want flowers.ucpsandbox.com", gotHost)
		}
		if got := gotHeaders.Get("Authorization"); got != "Bearer upstream-secret-token" {
			t.Errorf("Authorization = %q, want Bearer upstream-secret-token", got)
		}
		if got := gotHeaders.Get("Signature-Agent"); got != `sig1="`+keyDirURL+`"` {
			t.Errorf("Signature-Agent = %q, want sig1=%q", got, keyDirURL)
		}
		if verifiedSig.KeyID != primaryKey.KID || verifiedSig.Tag != httpsig.TagWebBotAuth {
			t.Errorf("verifiedSig = %+v, want kid=%s tag=%s", verifiedSig, primaryKey.KID, httpsig.TagWebBotAuth)
		}
		for _, comp := range []string{"@method", "@authority", "@path", "@query", "authorization", "content-digest", "signature-agent", "ucp-agent", "idempotency-key"} {
			if !verifiedSig.HasComponent(comp) {
				t.Errorf("verified signature missing component %q", comp)
			}
		}
		if !strings.Contains(string(gotBody), "https://keys.corp.example/.well-known/ucp-profile.json") {
			t.Errorf("upstream MCP body missing injected profile URL: %s", string(gotBody))
		}
	})

	t.Run("oversized body fails closed with 413", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), 2048)
		req := httptest.NewRequest(http.MethodPost, "http://local/mcp", bytes.NewReader(big))
		rr := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized status = %d, want 413", rr.Code)
		}
	})

	t.Run("missing signing key fails fast in Init", func(t *testing.T) {
		badDest := &api.EgressDestination{
			Name:     "missing.example",
			ServedBy: []string{"pep"},
			Signing:  &api.HTTPMessageSignature{Key: "does-not-exist.pem"},
		}
		badSvc, err := newEgressService(badDest, secretsDir)
		if err != nil {
			t.Fatalf("newEgressService: %v", err)
		}
		if err := badSvc.Init(context.Background()); err == nil {
			t.Fatal("expected Init to fail when signing key file is missing")
		}
	})
}
