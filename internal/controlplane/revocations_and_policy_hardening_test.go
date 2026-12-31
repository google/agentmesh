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

package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestHandleRevocationsIsSignedAndVerifiable(t *testing.T) {
	ctx := context.Background()
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()

	if err := store.SavePolicyDocument(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}},
		nil,
	); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	nodePriv, nodePeerID, nodeBiscuit, cpPub := enrollTestNodeForSTS(t, baseURL, mintOIDC)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/revocations", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(nodeBiscuit))
	ts := time.Now().UnixMilli()
	sig, err := nodePriv.Sign(api.RevocationsChallenge(nodePeerID.String(), ts))
	if err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	req.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /revocations: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /revocations status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var revResp api.RevocationsResponse
	if err := proto.Unmarshal(body, &revResp); err != nil {
		t.Fatalf("unmarshal RevocationsResponse: %v", err)
	}
	if err := api.VerifyRevocationsResponse(&revResp, []ed25519.PublicKey{cpPub}, nil, time.Now()); err != nil {
		t.Fatalf("VerifyRevocationsResponse failed on live /revocations answer: %v", err)
	}

	// Tampering with banned_peer_ids must invalidate signature.
	tampered := proto.Clone(&revResp).(*api.RevocationsResponse)
	tampered.BannedPeerIds = append(tampered.BannedPeerIds, "12D3KooWInjected")
	if err := api.VerifyRevocationsResponse(tampered, []ed25519.PublicKey{cpPub}, nil, time.Now()); err == nil {
		t.Fatal("VerifyRevocationsResponse accepted tampered /revocations payload")
	}
}

func TestPostPoliciesRejectsReservedCustomDatalog(t *testing.T) {
	const adminSecret = "test-admin-secret"
	issuer, _ := startCustomMockOIDC(t)
	srv, _, baseURL := setupTestServer(t, issuer, func(o *Options) {
		o.AdminToken = adminSecret
	})
	defer func() { _ = srv.Close() }()

	for _, entry := range []string{
		`hw_tier(0, "tier_0_silicon_interlock")`,
		`role("mesh:role:router") <- user($u)`,
		`declassifier_key(hex:00)`,
		`right("relay")`,
		`custom_ok(true) <- fact("a") trusting previous`,
	} {
		cfg := &api.PolicyConfig{
			Roles: []*api.PolicyRole{{
				Name:          "bad-role",
				CustomDatalog: []string{entry},
			}},
		}
		raw, err := protojson.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal policy: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+"/policies", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+adminSecret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /policies (%q): %v", entry, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /policies(%q): status = %d, want 400 Bad Request", entry, resp.StatusCode)
		}
	}
}
