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

package api

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

func TestValidateIngressDocumentPath(t *testing.T) {
	valid := []string{
		".well-known/jwks.json",
		".well-known/http-message-signatures-directory",
		".well-known/ucp-profile.json",
		"ucp-profile.json",
		"meta/v1/agent.json",
	}
	for _, p := range valid {
		if err := ValidateIngressDocumentPath(p); err != nil {
			t.Errorf("ValidateIngressDocumentPath(%q) = %v, want nil", p, err)
		}
	}

	invalid := []string{
		"",
		"/leading/slash",
		"trailing/slash/",
		"double//slash",
		".",
		"..",
		".well-known/../secret.json",
		".well-known/./jwks.json",
		"a2a/agent.json",
		"mcp/tools.json",
		"inference/models.json",
		"egress/keys.json",
		"healthz",
		"has space.json",
		"has\nnewline.json",
		"a/b/c/d/e/f/g",
		strings.Repeat("a", MaxIngressDocumentPathLen+1),
	}
	for _, p := range invalid {
		if err := ValidateIngressDocumentPath(p); err == nil {
			t.Errorf("ValidateIngressDocumentPath(%q) = nil, want error", p)
		}
	}
}

func TestValidateIngressDocumentContentType(t *testing.T) {
	valid := []string{
		"application/json",
		"application/http-message-signatures-directory+json",
		"application/jwk-set+json",
		"text/plain",
	}
	for _, ct := range valid {
		if err := ValidateIngressDocumentContentType(ct); err != nil {
			t.Errorf("ValidateIngressDocumentContentType(%q) = %v, want nil", ct, err)
		}
	}

	invalid := []string{
		"",
		"text/html",
		"image/svg+xml",
		"application/javascript",
		"application/json; charset=utf-8",
		"application/octet-stream",
		"text/html+json",
	}
	for _, ct := range invalid {
		if err := ValidateIngressDocumentContentType(ct); err == nil {
			t.Errorf("ValidateIngressDocumentContentType(%q) = nil, want error", ct)
		}
	}
}

func TestSignAndVerifyIngressDocuments(t *testing.T) {
	priv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("IDFromPrivateKey: %v", err)
	}
	otherPriv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key (other): %v", err)
	}
	otherPID, err := peer.IDFromPrivateKey(otherPriv)
	if err != nil {
		t.Fatalf("IDFromPrivateKey (other): %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	docs := []*IngressDocument{
		{
			Path:        WellKnownJWKSPath,
			ContentType: "application/json",
			Body:        []byte(`{"keys":[]}`),
		},
		{
			Path:               WellKnownHTTPSigDirPath,
			ContentType:        "application/http-message-signatures-directory+json",
			Body:               []byte(`{"keys":[]}`),
			SignatureAuthority: "hub.sam-mesh.dev",
			Headers: map[string]string{
				"Signature-Input": `sig1=("@authority" "content-digest");keyid="k1"`,
				"Signature":       `sig1=:AAAA:`,
				"Content-Digest":  `sha-256=:BBBB:`,
			},
		},
	}

	signed, err := SignIngressDocuments(priv, pid, docs, now, time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments: %v", err)
	}
	bundle, err := VerifySignedIngressDocuments(pid, signed, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifySignedIngressDocuments: %v", err)
	}
	if len(bundle.GetDocuments()) != 2 {
		t.Fatalf("documents count = %d, want 2", len(bundle.GetDocuments()))
	}
	gotDir := FindIngressDocument(bundle, WellKnownHTTPSigDirPath)
	if gotDir == nil || gotDir.GetHeaders()["signature"] != `sig1=:AAAA:` {
		t.Fatalf("unexpected directory doc: %+v", gotDir)
	}

	t.Run("wrong peer rejected", func(t *testing.T) {
		if _, err := VerifySignedIngressDocuments(otherPID, signed, now); err == nil {
			t.Fatal("expected verification failure for wrong peer ID")
		}
	})

	t.Run("tampered payload rejected", func(t *testing.T) {
		tampered := proto.Clone(signed).(*SignedIngressDocuments)
		tampered.Payload[len(tampered.Payload)-1] ^= 0x01
		if _, err := VerifySignedIngressDocuments(pid, tampered, now); err == nil {
			t.Fatal("expected verification failure for tampered payload")
		}
	})

	t.Run("expired bundle rejected", func(t *testing.T) {
		if _, err := VerifySignedIngressDocuments(pid, signed, now.Add(2*time.Hour)); err == nil {
			t.Fatal("expected verification failure for expired bundle")
		}
	})

	t.Run("future sign_time rejected", func(t *testing.T) {
		if _, err := VerifySignedIngressDocuments(pid, signed, now.Add(-10*time.Minute)); err == nil {
			t.Fatal("expected verification failure for future sign_time")
		}
	})

	t.Run("forbidden header rejected", func(t *testing.T) {
		_, err := SignIngressDocuments(priv, pid, []*IngressDocument{{
			Path:        ".well-known/test.json",
			ContentType: "application/json",
			Body:        []byte(`{}`),
			Headers:     map[string]string{"Set-Cookie": "evil=1"},
		}}, now, time.Hour)
		if err == nil {
			t.Fatal("expected error for forbidden header Set-Cookie")
		}
	})

	t.Run("invalid JSON body rejected", func(t *testing.T) {
		_, err := SignIngressDocuments(priv, pid, []*IngressDocument{{
			Path:        ".well-known/test.json",
			ContentType: "application/json",
			Body:        []byte(`not-json`),
		}}, now, time.Hour)
		if err == nil {
			t.Fatal("expected error for invalid JSON body")
		}
	})
}

func TestValidateEgressSigningTransformsAndDocuments(t *testing.T) {
	roles := map[string]bool{"pep": true}

	validDest := &EgressDestination{
		Name:     "flowers.ucpsandbox.com",
		ServedBy: []string{"pep"},
		Signing: &HTTPMessageSignature{
			Key:              "commerce-operator.pem",
			Label:            "sig1",
			Tag:              "web-bot-auth",
			PublishPublicKey: true,
			ExtraHeaders:     []string{"ucp-agent", "idempotency-key"},
		},
		IngressDocuments: []*EgressIngressDocument{
			{
				Path:         ".well-known/ucp-profile.json",
				ContentType:  "application/json",
				BodyTemplate: `{"keys":{{public_jwks}}}`,
			},
		},
		Transforms: []*EgressTransform{
			{
				SetHeaders:     map[string]string{"UCP-Agent": `profile="{{ingress_url}}/.well-known/ucp-profile.json"`},
				DefaultHeaders: map[string]string{"Idempotency-Key": "{{uuid}}"},
			},
			{
				Match: &EgressTransformMatch{
					Methods:    []string{"POST"},
					PathPrefix: "/mcp",
					JsonEquals: map[string]string{"method": "tools/call"},
				},
				SetJson: []*EgressJSONMutation{
					{
						Path:  []string{"params", "arguments", "meta", "ucp-agent", "profile"},
						Value: "{{ingress_url}}/.well-known/ucp-profile.json",
					},
				},
			},
		},
	}
	if err := ValidateEgressDestination(validDest, roles); err != nil {
		t.Fatalf("ValidateEgressDestination(valid) = %v, want nil", err)
	}

	rules := BuildEgressServingRules([]*EgressDestination{validDest})
	foundDocGrant := false
	for _, r := range rules {
		if strings.Contains(r.Text, FactGrantedIngressDocuments+"(true)") {
			foundDocGrant = true
			break
		}
	}
	if !foundDocGrant {
		t.Fatalf("BuildEgressServingRules did not emit %s(true): %+v", FactGrantedIngressDocuments, rules)
	}

	publishedRoles := WithEgressPublish([]*PolicyRole{{Name: "pep"}}, []*EgressDestination{validDest}, []string{"pep"}, nil)
	if len(publishedRoles) != 1 || !publishedRoles[0].GetAllowIngressDocuments() {
		t.Fatalf("WithEgressPublish did not set AllowIngressDocuments on role: %+v", publishedRoles)
	}

	badCases := []struct {
		name   string
		mutate func(*EgressDestination)
	}{
		{
			name:   "signing in TCP mode",
			mutate: func(d *EgressDestination) { d.Mode = EgressMode_EGRESS_MODE_TCP; d.Ports = []uint32{443} },
		},
		{
			name:   "signing key path traversal",
			mutate: func(d *EgressDestination) { d.Signing.Key = "../secret.pem" },
		},
		{
			name:   "signing extra header uppercase",
			mutate: func(d *EgressDestination) { d.Signing.ExtraHeaders = []string{"UCP-Agent"} },
		},
		{
			name: "transform protected header Authorization",
			mutate: func(d *EgressDestination) {
				d.Transforms = []*EgressTransform{{SetHeaders: map[string]string{"Authorization": "Bearer evil"}}}
			},
		},
		{
			name: "transform protected header X-Mesh-Task",
			mutate: func(d *EgressDestination) {
				d.Transforms = []*EgressTransform{{DefaultHeaders: map[string]string{"X-Mesh-Task": "spoof"}}}
			},
		},
		{
			name: "ingress document HTML content type",
			mutate: func(d *EgressDestination) {
				d.IngressDocuments = []*EgressIngressDocument{{
					Path:         ".well-known/phish.html",
					ContentType:  "text/html",
					BodyTemplate: "<html></html>",
				}}
			},
		},
		{
			name: "ingress document reserved prefix a2a",
			mutate: func(d *EgressDestination) {
				d.IngressDocuments = []*EgressIngressDocument{{
					Path:         "a2a/card.json",
					ContentType:  "application/json",
					BodyTemplate: `{}`,
				}}
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := proto.Clone(validDest).(*EgressDestination)
			tc.mutate(cp)
			if err := ValidateEgressDestination(cp, roles); err == nil {
				t.Fatalf("ValidateEgressDestination(%s) = nil, want error", tc.name)
			}
		})
	}
}
