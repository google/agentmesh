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
	"compress/gzip"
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
			Tag:             "web-bot-auth",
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
		if verifiedSig.KeyID != primaryKey.KID || verifiedSig.Tag != "web-bot-auth" {
			t.Errorf("verifiedSig = %+v, want kid=%s tag=web-bot-auth", verifiedSig, primaryKey.KID)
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

	t.Run("caller Connection header cannot strip operator-injected headers before signing", func(t *testing.T) {
		inBody := []byte(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"create_checkout","arguments":{}}}`)
		req := httptest.NewRequest(http.MethodPost, "http://local/mcp", bytes.NewReader(inBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Connection", "UCP-Agent, Idempotency-Key, Content-Type")
		req.Header.Set("Idempotency-Key", "   ") // whitespace-only must trigger default_headers

		rr := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201 (body=%s)", rr.Code, rr.Body.String())
		}
		if verifyErr != nil {
			t.Fatalf("upstream RFC 9421 verification failed: %v", verifyErr)
		}
		if got := gotHeaders.Get("UCP-Agent"); !strings.Contains(got, "ucp-profile.json") {
			t.Errorf("UCP-Agent stripped via Connection header: got %q", got)
		}
		if got := gotHeaders.Get("Idempotency-Key"); len(got) != 36 {
			t.Errorf("Idempotency-Key = %q, want 36-char UUID", got)
		}
		if !verifiedSig.HasComponent("ucp-agent") || !verifiedSig.HasComponent("idempotency-key") {
			t.Errorf("operator headers missing from signature components: %+v", verifiedSig.Components)
		}
		// 64-bit integer precision (> 2^53) must be preserved verbatim.
		if !strings.Contains(string(gotBody), "9007199254740993") {
			t.Errorf("64-bit integer corrupted in transformed JSON: %s", string(gotBody))
		}
	})

	t.Run("gzip body is decompressed before transform, br rejected with 415", func(t *testing.T) {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write([]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{}}}`))
		_ = gz.Close()

		req := httptest.NewRequest(http.MethodPost, "http://local/mcp", bytes.NewReader(gzBuf.Bytes()))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		rr := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("gzip status = %d, want 201 (body=%s)", rr.Code, rr.Body.String())
		}
		if !strings.Contains(string(gotBody), "ucp-profile.json") {
			t.Errorf("gzip body bypassed transform: %s", string(gotBody))
		}

		reqBr := httptest.NewRequest(http.MethodPost, "http://local/mcp", strings.NewReader("compressed"))
		reqBr.Header.Set("Content-Encoding", "br")
		rrBr := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rrBr, reqBr)
		if rrBr.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("br Content-Encoding status = %d, want 415", rrBr.Code)
		}
	})

	t.Run("JSON-RPC batch array, duplicate keys, and scalar path conflict fail closed with 400", func(t *testing.T) {
		badPayloads := []struct {
			name string
			body string
		}{
			{"batch array", `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}]`},
			{"duplicate keys", `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"noop","params":{"arguments":{}}}`},
			{"scalar where object expected", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"not-an-object"}`},
			{"trailing garbage", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}} {"extra":1}`},
		}
		for _, tc := range badPayloads {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://local/mcp", strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				rr := httptest.NewRecorder()
				svc.Handler().ServeHTTP(rr, req)
				if rr.Code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want 400 (body=%s)", tc.name, rr.Code, rr.Body.String())
				}
			})
		}
	})

	t.Run("untagged signing still strips caller-spoofed Signature-Agent", func(t *testing.T) {
		untaggedDest := &api.EgressDestination{
			Name:         "plain.example",
			TargetUrl:    upstream.URL,
			PreserveHost: true,
			ServedBy:     []string{"pep"},
			Signing: &api.HTTPMessageSignature{
				Key: "commerce.pem",
			},
		}
		untaggedSvc, err := newEgressService(untaggedDest, secretsDir)
		if err != nil {
			t.Fatalf("newEgressService: %v", err)
		}
		if err := untaggedSvc.Init(context.Background()); err != nil {
			t.Fatalf("Init: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "http://local/api", strings.NewReader(`{"ok":true}`))
		req.Header.Set("Signature-Agent", `sig1="https://attacker.example"`)
		rr := httptest.NewRecorder()
		untaggedSvc.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201", rr.Code)
		}
		if got := gotHeaders.Get("Signature-Agent"); got != "" {
			t.Errorf("caller-spoofed Signature-Agent survived into upstream request: %q", got)
		}
		if verifiedSig.HasComponent("signature-agent") {
			t.Error("caller-spoofed signature-agent was signed by egress key")
		}
		if verifiedSig.Nonce == "" {
			t.Error("expected untagged RFC 9421 request to include a random nonce")
		}
	})

	t.Run("key_directory_url with {{ingress_url}} fails closed when no router ingress_url is active", func(t *testing.T) {
		tmplDest := &api.EgressDestination{
			Name:      "tmpl.example",
			TargetUrl: upstream.URL,
			ServedBy:  []string{"pep"},
			Signing: &api.HTTPMessageSignature{
				Key:             "commerce.pem",
				KeyDirectoryUrl: "{{ingress_url}}/.well-known/http-message-signatures-directory",
			},
		}
		tmplSvc, err := newEgressService(tmplDest, secretsDir)
		if err != nil {
			t.Fatalf("newEgressService: %v", err)
		}
		if err := tmplSvc.Init(context.Background()); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if _, err := tmplSvc.signatureAgentURL(); err == nil {
			t.Fatal("expected signatureAgentURL to fail closed when {{ingress_url}} is unavailable")
		}
	})

	t.Run("PEM key hot-reload picks up rotated key on disk", func(t *testing.T) {
		rotatedKey, err := httpsig.GenerateEd25519()
		if err != nil {
			t.Fatalf("GenerateEd25519: %v", err)
		}
		rotPEM, err := httpsig.MarshalPKCS8PEM(rotatedKey)
		if err != nil {
			t.Fatalf("MarshalPKCS8PEM: %v", err)
		}
		keyPath := filepath.Join(secretsDir, "commerce.pem")
		if err := os.WriteFile(keyPath, append(rotPEM, pem1...), 0o600); err != nil {
			t.Fatalf("write rotated key: %v", err)
		}
		// Advance mtime so coarse filesystems definitely observe a change.
		future := time.Now().Add(2 * time.Second)
		_ = os.Chtimes(keyPath, future, future)

		changed, err := svc.signer.reloadIfChanged(true)
		if err != nil || !changed {
			t.Fatalf("reloadIfChanged = (%v, %v), want (true, nil)", changed, err)
		}
		if got := svc.signer.primary().KID; got != rotatedKey.KID {
			t.Fatalf("primary KID after reload = %q, want %q", got, rotatedKey.KID)
		}
	})

	t.Run("document template escapes JSON strings and fails closed on empty ingress_url", func(t *testing.T) {
		if _, err := expandEgressDocumentTemplate(`{"url":"{{ingress_url}}/.well-known/x"}`, "application/json", egressTemplateVars{}); err == nil {
			t.Fatal("expected error when {{ingress_url}} is referenced with empty IngressURL")
		}
		rendered, err := expandEgressDocumentTemplate(`{"url":"{{ingress_url}}","keys":{{public_jwks}}}`, "application/json", egressTemplateVars{
			IngressURL: `https://router.example/ingress/p1"injected`,
		})
		if err != nil {
			t.Fatalf("expandEgressDocumentTemplate: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(rendered), &doc); err != nil {
			t.Fatalf("rendered JSON invalid: %v (%s)", err, rendered)
		}
		if doc["url"] != `https://router.example/ingress/p1"injected` {
			t.Errorf("JSON escaping failed: doc=%+v", doc)
		}
	})

	t.Run("directory pre-signing produces proof of possession for all rotation keys within limit", func(t *testing.T) {
		body := []byte(`{"keys":[]}`)
		now := time.Now().UTC().Truncate(time.Second)
		sigIn, sig, digest, err := signDirectoryWithinLimit("hub.sam-mesh.dev", body, []*httpsig.Key{primaryKey, secondaryKey}, now, time.Hour)
		if err != nil {
			t.Fatalf("signDirectoryWithinLimit: %v", err)
		}
		hdr := http.Header{
			"Signature-Input": {sigIn},
			"Signature":       {sig},
			"Content-Digest":  {digest},
		}
		if _, err := httpsig.VerifyDirectoryResponse("hub.sam-mesh.dev", body, hdr, []httpsig.JWK{primaryKey.JWK}, now.Add(time.Second)); err != nil {
			t.Fatalf("VerifyDirectoryResponse(primary): %v", err)
		}
		if _, err := httpsig.VerifyDirectoryResponse("hub.sam-mesh.dev", body, hdr, []httpsig.JWK{secondaryKey.JWK}, now.Add(time.Second)); err != nil {
			t.Fatalf("VerifyDirectoryResponse(secondary): %v", err)
		}
	})
}
