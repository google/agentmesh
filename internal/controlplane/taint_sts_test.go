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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestControlPlaneSealGuardAndSTSTaintEnforcement verifies:
//  1. POST /token/exchange rejects premature seal=true on taint-governed roles
//     (carrying AllowedDeclassifierKeyHashes) or meshes with flow-classified egress.
//  2. POST /sts/token enforces chronological taint & P-256 tp_declassify on
//     EgressDestinations carrying FLOW_ROLE_EXTERNAL_EGRESS (blocks tainted
//     Biscuit, allows single-shot declassified payload matching PayloadSha256,
//     blocks replay and mutated payload).
func TestControlPlaneSealGuardAndSTSTaintEnforcement(t *testing.T) {
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()

	approverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate approver P-256 key: %v", err)
	}
	approverHash, approverAlg, approverPubBytes, err := api.ComputeHardwareKeyHashFromPublicKey(&approverKey.PublicKey)
	if err != nil {
		t.Fatalf("ComputeHardwareKeyHashFromPublicKey: %v", err)
	}
	srv.SetTrustedThirdPartyKeys([]*api.ThirdPartyVerifierKey{{
		KeyId:          "cp-declassifier-t2",
		Algorithm:      approverAlg,
		PublicKey:      approverPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		ExpireTime:     timestamppb.New(time.Now().Add(time.Hour)),
	}})

	ctx := context.Background()
	roles := []*api.PolicyRole{
		{
			Name:                         api.RoleNode,
			AllowedServices:              []string{"egress://*"},
			AllowedTargets:               []string{"*"},
			AllowedDeclassifierKeyHashes: [][]byte{approverHash[:]},
		},
		{
			Name:                         "taint-analyst",
			AllowedServices:              []string{"egress://*"},
			AllowedTargets:               []string{"*"},
			AllowedDeclassifierKeyHashes: [][]byte{approverHash[:]},
		},
		{
			Name:            "basic-worker",
			AllowedServices: []string{"egress://*"},
			AllowedTargets:  []string{"*"},
			// Intentionally NO AllowedDeclassifierKeyHashes to verify non-declassifier roles fail closed.
		},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}},
		{Role: "taint-analyst", Members: []string{"user:alice"}},
		{Role: "basic-worker", Members: []string{"user:bob"}},
	}
	egressDests := []*api.EgressDestination{
		{
			Name:      "api.external.example",
			TargetUrl: "https://api.external.example",
			ServedBy:  []string{api.RoleNode},
			FlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		},
		{
			Name:      "untagged.external.example",
			TargetUrl: "https://untagged.external.example",
			ServedBy:  []string{api.RoleNode},
			// Intentionally empty FlowRoles to verify fail-closed EXTERNAL_EGRESS default.
		},
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, egressDests); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	nodePriv, nodePeer, enrollResp, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "egress-node", "email": "eg@example.com", "email_verified": true}),
		nil, nil,
	)
	if code != http.StatusOK {
		t.Fatalf("register node failed (%d): %s", code, string(body))
	}

	// 1. Premature TokenExchangeRequest.seal=true on taint-governed role OR any
	// role in a mesh with flow-role-classified egress MUST return 400!
	aliceJWT := mintOIDC(map[string]any{"sub": "alice", "email": "alice@example.com", "email_verified": true})
	bobJWT := mintOIDC(map[string]any{"sub": "bob", "email": "bob@example.com", "email_verified": true})
	doExchangeJWT := func(jwtTok string, seal bool) (int, []byte) {
		ts := time.Now().UnixMilli()
		sig, _ := nodePriv.Sign([]byte(api.TokenExchangeChallenge(nodePeer.String(), ts)))
		rb, _ := proto.Marshal(&api.TokenExchangeRequest{
			SubjectToken:       jwtTok,
			Seal:               seal,
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/token/exchange", bytes.NewReader(rb))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(enrollResp.BiscuitToken))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /token/exchange: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if st, b := doExchangeJWT(aliceJWT, true); st != http.StatusBadRequest {
		t.Fatalf("premature seal=true on taint-governed role returned %d (%s), want 400", st, string(b))
	}
	if st, b := doExchangeJWT(bobJWT, true); st != http.StatusBadRequest {
		t.Fatalf("premature seal=true on role without AllowedDeclassifierKeyHashes returned %d (%s), want 400", st, string(b))
	}
	st, exRaw := doExchangeJWT(aliceJWT, false)
	if st != http.StatusOK {
		t.Fatalf("unsealed /token/exchange failed (%d): %s", st, string(exRaw))
	}
	var exResp api.TokenExchangeResponse
	if err := proto.Unmarshal(exRaw, &exResp); err != nil {
		t.Fatalf("unmarshal TokenExchangeResponse: %v", err)
	}

	// Append taint tar_block denying EXTERNAL_EGRESS.
	taintedBiscuit, err := identity.AttenuateBiscuit(exResp.BiscuitToken, &api.TaskAuthorizationRule{
		Name:        "taint-private",
		Rules:       []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels: []string{"secret"},
		DeniedRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit: %v", err)
	}

	callSTSDest := func(dest string, callerTok, payloadHash []byte) int {
		ts := time.Now().UnixMilli()
		sig, _ := nodePriv.Sign([]byte(api.STSTokenChallenge(nodePeer.String(), ts)))
		rb, _ := proto.Marshal(&api.STSTokenRequest{
			Biscuit:            callerTok,
			Destination:        dest,
			Audience:           "https://api.external.example",
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
			PayloadSha256:      payloadHash,
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/sts/token", bytes.NewReader(rb))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(enrollResp.BiscuitToken))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /sts/token(%s): %v", dest, err)
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}
	callSTS := func(callerTok, payloadHash []byte) int {
		return callSTSDest("api.external.example", callerTok, payloadHash)
	}

	// 2. Tainted Biscuit without tp_declassify MUST be denied at /sts/token (403),
	// including on untagged/unlisted egress destinations and malformed
	// case/slash destination variants!
	if st := callSTS(taintedBiscuit, nil); st != http.StatusForbidden {
		t.Fatalf("tainted Biscuit /sts/token = %d, want 403", st)
	}
	if st := callSTSDest("untagged.external.example", taintedBiscuit, nil); st != http.StatusForbidden {
		t.Fatalf("tainted Biscuit bypassed untagged egress /sts/token = %d, want 403", st)
	}
	if st := callSTSDest("unlisted.evil.example", taintedBiscuit, nil); st != http.StatusForbidden {
		t.Fatalf("tainted Biscuit bypassed unlisted egress /sts/token = %d, want 403", st)
	}
	if st := callSTSDest("EGRESS://api.external.example", taintedBiscuit, nil); st != http.StatusForbidden {
		t.Fatalf("tainted Biscuit with uppercase EGRESS:// prefix = %d, want 403", st)
	}
	if st := callSTSDest("api.external.example/path", exResp.BiscuitToken, nil); st != http.StatusBadRequest {
		t.Fatalf("slash-smuggled STS destination = %d, want 400", st)
	}

	// 3. Append P-256 tp_declassify pinned to egress://api.external.example@<nodePeer> + exact payload hash.
	payloadHash := identity.DeclassifyPayloadDigest(nodePeer.String(), 1, []byte("approved-export"))
	declassScope := "egress://api.external.example@" + nodePeer.String()
	declassBiscuit, err := identity.AppendDeclassifyBlock(
		taintedBiscuit, approverKey, "secops@example.com", declassScope,
		payloadHash[:], nil, time.Now().Add(45*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "flow_role", Value: "external_egress"},
			{Kind: "taint_label", Value: "secret"},
		},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock: %v", err)
	}

	// Mutated payload hash -> 403!
	badHash := identity.DeclassifyPayloadDigest(nodePeer.String(), 1, []byte("approved-exporT"))
	if st := callSTS(declassBiscuit, badHash[:]); st != http.StatusForbidden {
		t.Fatalf("mutated PayloadSha256 /sts/token = %d, want 403", st)
	}
	// Exact payload hash -> 200 OK!
	if st := callSTS(declassBiscuit, payloadHash[:]); st != http.StatusOK {
		t.Fatalf("valid declassified /sts/token = %d, want 200", st)
	}
	// Replay of same tp_declassify nonce -> 403!
	if st := callSTS(declassBiscuit, payloadHash[:]); st != http.StatusForbidden {
		t.Fatalf("replayed tp_declassify /sts/token = %d, want 403", st)
	}

	// 4. Expired pinned-scope tp_declassify followed by valid
	// canonical-scope tp_declassify MUST succeed without shadowing!
	payloadHash2 := identity.DeclassifyPayloadDigest(nodePeer.String(), 2, []byte("approved-export-2"))
	expFirst, err := identity.AppendDeclassifyBlock(
		taintedBiscuit, approverKey, "secops@example.com", declassScope,
		payloadHash2[:], nil, time.Now().Add(-2*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "flow_role", Value: "external_egress"},
			{Kind: "taint_label", Value: "secret"},
		},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(expFirst): %v", err)
	}
	validSecond, err := identity.AppendDeclassifyBlock(
		expFirst, approverKey, "secops@example.com", "egress://api.external.example",
		payloadHash2[:], nil, time.Now().Add(45*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "flow_role", Value: "external_egress"},
			{Kind: "taint_label", Value: "secret"},
		},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock(validSecond): %v", err)
	}
	if st := callSTS(validSecond, payloadHash2[:]); st != http.StatusOK {
		t.Fatalf("expired first-scope tp_declassify shadowed valid canonical scope at /sts/token = %d, want 200", st)
	}

	// 5. GET /egress?scope=flow_metadata returns sanitized
	// mesh-wide flow metadata (Name, FlowRoles, TaintLabels ONLY — zero URLs or
	// secrets) for all egress destinations so non-gateway workload nodes enforce
	// pre-delivery tainting on remote PRIVATE_DATA egress destinations.
	ts := time.Now().UnixMilli()
	sig, _ := nodePriv.Sign([]byte(api.EgressChallenge(nodePeer.String(), ts)))
	metaReq, _ := http.NewRequest(http.MethodGet, baseURL+"/egress?scope=flow_metadata", nil)
	metaReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(enrollResp.BiscuitToken))
	metaReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
	metaReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
	metaResp, err := http.DefaultClient.Do(metaReq)
	if err != nil {
		t.Fatalf("GET /egress?scope=flow_metadata: %v", err)
	}
	metaRaw, _ := io.ReadAll(metaResp.Body)
	_ = metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("/egress?scope=flow_metadata returned %d (%s), want 200", metaResp.StatusCode, string(metaRaw))
	}
	var metaProto api.EgressAssignmentsResponse
	if err := proto.Unmarshal(metaRaw, &metaProto); err != nil {
		t.Fatalf("unmarshal flow_metadata response: %v", err)
	}
	if len(metaProto.GetEgress()) != 2 {
		t.Fatalf("expected 2 egress flow metadata entries, got %d", len(metaProto.GetEgress()))
	}
	for _, d := range metaProto.GetEgress() {
		if d.GetTargetUrl() != "" || d.GetBroker() != nil {
			t.Fatalf("flow_metadata leaked secret/target fields on %q: %+v", d.GetName(), d)
		}
	}
}
