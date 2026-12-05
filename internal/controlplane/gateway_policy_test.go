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
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

func TestControlPlaneGatewayPolicyDistributionAndValidation(t *testing.T) {
	issuer, _ := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = store.Close()
	})
	const adminToken = "gw-policy-admin-token"
	srv.config.AdminToken = adminToken
	srv.config.AutoApproveEnrollment = true
	ctx := context.Background()
	client := &http.Client{Timeout: 5 * time.Second}

	if err := store.SaveMeshPolicy(ctx, []*api.PolicyRole{{Name: api.RoleNode}}, nil); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	postPolicy := func(body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/policies", strings.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /policies: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return resp.StatusCode, string(raw)
	}

	// Negative check: invalid gateway_policy.max_session_ttl must be rejected with 400.
	badStatus, _ := postPolicy(`{
		"roles": [{"name": "mesh:role:node"}],
		"gateway_policy": {"max_session_ttl": "-10s"}
	}`)
	if badStatus != http.StatusBadRequest {
		t.Fatalf("invalid gateway_policy status = %d, want 400", badStatus)
	}

	// Valid policy with gateway_policy is stored and returned on GET /policies (field 2).
	goodPolicy := `{
		"roles": [{"name": "mesh:role:node"}],
		"bindings": [{"role": "mesh:role:node", "members": ["mesh:system:authenticated"]}],
		"gateway_policy": {
			"locked_mode": "GATEWAY_MODE_MESH",
			"forbid_mesh_detach": true,
			"require_inspected_inference": true,
			"max_session_ttl": "3600s",
			"mandatory_egress_floor": {"region": "eu"}
		}
	}`
	if status, body := postPolicy(goodPolicy); status != http.StatusOK {
		t.Fatalf("POST /policies status = %d, body = %s", status, body)
	}

	// Enroll a node and fetch GET /policies over the binary mesh surface.
	token := createAdminBootstrapToken(t, baseURL, adminToken, api.RoleNode, 1)
	priv, pub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("IDFromPrivateKey: %v", err)
	}
	pubBytes, err := crypto.MarshalPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPublicKey: %v", err)
	}
	enrolled := bootstrapEnroll(t, baseURL, token, priv, pid, pubBytes, api.RoleNode, nil)
	if enrolled.Status != api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
		t.Fatalf("bootstrapEnroll status = %v (%s)", enrolled.Status, enrolled.ErrorMessage)
	}

	ts := time.Now().UnixMilli()
	sig, err := priv.Sign(api.PoliciesChallenge(pid.String(), ts))
	if err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/policies", nil)
	if err != nil {
		t.Fatalf("new GET /policies: %v", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(enrolled.BiscuitToken))
	getReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
	getReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET /policies: %v", err)
	}
	defer func() { _ = getResp.Body.Close() }()
	polRaw, err := io.ReadAll(getResp.Body)
	if err != nil {
		t.Fatalf("read GET /policies: %v", err)
	}
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /policies status = %d: %s", getResp.StatusCode, string(polRaw))
	}
	var got api.PolicyConfigGetResponse
	if err := proto.Unmarshal(polRaw, &got); err != nil {
		t.Fatalf("unmarshal PolicyConfigGetResponse: %v", err)
	}
	gwPol := got.GetGatewayPolicy()
	if gwPol == nil {
		t.Fatalf("expected non-nil GatewayPolicy on GET /policies")
	}
	if gwPol.GetLockedMode() != api.GatewayMode_GATEWAY_MODE_MESH || !gwPol.GetForbidMeshDetach() || !gwPol.GetRequireInspectedInference() {
		t.Fatalf("unexpected GatewayPolicy: %+v", gwPol)
	}
	if gwPol.GetMandatoryEgressFloor()["region"] != "eu" {
		t.Fatalf("mandatory_egress_floor = %v, want region=eu", gwPol.GetMandatoryEgressFloor())
	}
}
