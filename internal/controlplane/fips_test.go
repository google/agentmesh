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
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestControlPlaneFIPSRejectsInsecureSkipTLSVerify(t *testing.T) {
	opts := Options{
		DriverName:            "sqlite",
		DataSourceName:        ":memory:",
		InsecureSkipTLSVerify: true,
		FIPS:                  true,
	}
	opts.Default()
	err := opts.Validate()
	if err == nil || !strings.Contains(err.Error(), "InsecureSkipTLSVerify") {
		t.Fatalf("Options.Validate() with FIPS+InsecureSkipTLSVerify = %v, want error naming InsecureSkipTLSVerify", err)
	}
}

func TestControlPlaneFIPSKeyTypeEnforcement(t *testing.T) {
	issuer, mintToken := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer, func(o *Options) {
		o.FIPS = true
		o.AutoApproveEnrollment = true
	})
	defer func() {
		_ = srv.Close()
		_ = store.Close()
	}()

	ctx := context.Background()
	roles := []*api.PolicyRole{
		{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleNode, Members: []string{"mesh:system:authenticated"}},
	}
	if err := store.SaveMeshPolicy(ctx, roles, bindings); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	const bootToken = "fips-key-test-bootstrap-token"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(bootToken)))
	if err := store.SaveBootstrapToken(ctx, &storage.BootstrapToken{
		ID:        hash,
		TokenHash: hash,
		Role:      api.RoleNode,
		MaxUsages: 10,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveBootstrapToken: %v", err)
	}

	tests := []struct {
		name         string
		keyType      int
		wantRegister int
		wantEnroll   api.EnrollmentStatus
	}{
		{name: "Ed25519 accepted", keyType: crypto.Ed25519, wantRegister: http.StatusOK, wantEnroll: api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED},
		{name: "ECDSA P-256 accepted", keyType: crypto.ECDSA, wantRegister: http.StatusOK, wantEnroll: api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED},
		{name: "Secp256k1 rejected", keyType: crypto.Secp256k1, wantRegister: http.StatusBadRequest, wantEnroll: api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Test /register
			regPriv, regPub, err := crypto.GenerateKeyPair(tc.keyType, -1)
			if err != nil {
				t.Fatalf("GenerateKeyPair(%d): %v", tc.keyType, err)
			}
			regPeerID, err := peer.IDFromPublicKey(regPub)
			if err != nil {
				t.Fatalf("IDFromPublicKey: %v", err)
			}
			regPubBytes, err := crypto.MarshalPublicKey(regPub)
			if err != nil {
				t.Fatalf("MarshalPublicKey: %v", err)
			}
			ts := time.Now().UnixMilli()
			regSig, err := regPriv.Sign(api.RegisterChallenge(regPeerID.String(), ts))
			if err != nil {
				t.Fatalf("Sign(register): %v", err)
			}
			regReqBytes, err := proto.Marshal(&api.EnrollRequest{
				PeerId:             regPeerID.String(),
				PublicKey:          regPubBytes,
				Jwt:                mintToken(map[string]any{"sub": "user-" + tc.name, "email": "u@example.com", "email_verified": true}),
				RequestedRole:      api.RoleNode,
				ChallengeUnixMs:    ts,
				ChallengeSignature: regSig,
			})
			if err != nil {
				t.Fatalf("proto.Marshal(EnrollRequest): %v", err)
			}
			resp, err := client.Post(baseURL+"/register", "application/x-protobuf", bytes.NewReader(regReqBytes))
			if err != nil {
				t.Fatalf("POST /register: %v", err)
			}
			var regBody bytes.Buffer
			_, _ = regBody.ReadFrom(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantRegister {
				t.Fatalf("POST /register status = %d (body=%q), want %d", resp.StatusCode, regBody.String(), tc.wantRegister)
			}

			// Test /enroll
			enrPriv, enrPub, err := crypto.GenerateKeyPair(tc.keyType, -1)
			if err != nil {
				t.Fatalf("GenerateKeyPair(%d): %v", tc.keyType, err)
			}
			enrPeerID, err := peer.IDFromPublicKey(enrPub)
			if err != nil {
				t.Fatalf("IDFromPublicKey: %v", err)
			}
			enrPubBytes, err := crypto.MarshalPublicKey(enrPub)
			if err != nil {
				t.Fatalf("MarshalPublicKey: %v", err)
			}
			enrSig, err := enrPriv.Sign(api.EnrollChallenge(enrPeerID.String(), ts))
			if err != nil {
				t.Fatalf("Sign(enroll): %v", err)
			}
			enrReqBytes, err := proto.Marshal(&api.BootstrapEnrollRequest{
				PeerId:             enrPeerID.String(),
				PublicKey:          enrPubBytes,
				BootstrapToken:     bootToken,
				RequestedRole:      api.RoleNode,
				ChallengeUnixMs:    ts,
				ChallengeSignature: enrSig,
			})
			if err != nil {
				t.Fatalf("proto.Marshal(BootstrapEnrollRequest): %v", err)
			}
			enrResp, err := client.Post(baseURL+"/enroll", "application/x-protobuf", bytes.NewReader(enrReqBytes))
			if err != nil {
				t.Fatalf("POST /enroll: %v", err)
			}
			defer func() { _ = enrResp.Body.Close() }()
			var parsed api.BootstrapEnrollResponse
			var buf bytes.Buffer
			if _, err := buf.ReadFrom(enrResp.Body); err != nil {
				t.Fatalf("read /enroll body: %v", err)
			}
			if err := proto.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("unmarshal BootstrapEnrollResponse (status=%d): %v", enrResp.StatusCode, err)
			}
			if parsed.Status != tc.wantEnroll {
				t.Fatalf("POST /enroll status = %v (msg=%q), want %v", parsed.Status, parsed.ErrorMessage, tc.wantEnroll)
			}
			if tc.wantEnroll == api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED && !strings.Contains(parsed.ErrorMessage, "FIPS 140-3") {
				t.Fatalf("POST /enroll rejection message = %q, want FIPS 140-3 reason", parsed.ErrorMessage)
			}
		})
	}
}

func TestControlPlaneFIPSRejectsPendingNonFIPSApproveAndStatus(t *testing.T) {
	issuer, _ := startCustomMockOIDC(t)
	const adminTok = "fips-admin-token"
	srv, store, baseURL := setupTestServer(t, issuer, func(o *Options) {
		o.FIPS = true
		o.AdminToken = adminTok
	})
	defer func() {
		_ = srv.Close()
		_ = store.Close()
	}()

	ctx := context.Background()
	roles := []*api.PolicyRole{
		{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleNode, Members: []string{"mesh:system:authenticated"}},
	}
	if err := store.SaveMeshPolicy(ctx, roles, bindings); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	const bootToken = "fips-pending-test-token"
	tokenID := fmt.Sprintf("%x", sha256.Sum256([]byte(bootToken)))
	if err := store.SaveBootstrapToken(ctx, &storage.BootstrapToken{
		ID:        tokenID,
		TokenHash: tokenID,
		Role:      api.RoleNode,
		MaxUsages: 5,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveBootstrapToken: %v", err)
	}

	tests := []struct {
		name           string
		keyType        int
		wantStatusCode int
		wantApprove    int
		wantConsumed   int
	}{
		{name: "Secp256k1 pending blocked on status and approve", keyType: crypto.Secp256k1, wantStatusCode: http.StatusUnauthorized, wantApprove: http.StatusBadRequest, wantConsumed: 0},
		{name: "ECDSA P-256 pending allowed on status and approve", keyType: crypto.ECDSA, wantStatusCode: http.StatusOK, wantApprove: http.StatusOK, wantConsumed: 1},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	consumedBefore := 0
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			priv, pub, err := crypto.GenerateKeyPair(tc.keyType, -1)
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			pID, err := peer.IDFromPublicKey(pub)
			if err != nil {
				t.Fatalf("IDFromPublicKey: %v", err)
			}
			pubBytes, err := crypto.MarshalPublicKey(pub)
			if err != nil {
				t.Fatalf("MarshalPublicKey: %v", err)
			}
			reqID := "req-" + pID.String()
			if err := store.CreateEnrollmentRequest(ctx, &storage.EnrollmentRequest{
				ID:        reqID,
				PeerID:    pID.String(),
				PublicKey: pubBytes,
				TokenID:   tokenID,
				Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
				CreatedAt: time.Now(),
			}); err != nil {
				t.Fatalf("CreateEnrollmentRequest: %v", err)
			}

			// Check GET /enroll/status
			ts := time.Now().UnixMilli()
			sig, err := priv.Sign(api.EnrollStatusChallenge(pID.String(), ts))
			if err != nil {
				t.Fatalf("Sign(enroll/status): %v", err)
			}
			q := url.Values{
				"peer_id": {pID.String()},
			}
			statusReq, err := http.NewRequest(http.MethodGet, baseURL+"/enroll/status?"+q.Encode(), nil)
			if err != nil {
				t.Fatalf("NewRequest(/enroll/status): %v", err)
			}
			statusReq.Header.Set(api.HeaderChallengeTimestamp, fmt.Sprintf("%d", ts))
			statusReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
			statusResp, err := client.Do(statusReq)
			if err != nil {
				t.Fatalf("GET /enroll/status: %v", err)
			}
			_ = statusResp.Body.Close()
			if statusResp.StatusCode != tc.wantStatusCode {
				t.Fatalf("GET /enroll/status status = %d, want %d", statusResp.StatusCode, tc.wantStatusCode)
			}

			// Check POST /admin/enrollments/{id}/approve
			approveReq, err := http.NewRequest(http.MethodPost, baseURL+"/admin/enrollments/"+reqID+"/approve", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			approveReq.Header.Set("Authorization", "Bearer "+adminTok)
			approveResp, err := client.Do(approveReq)
			if err != nil {
				t.Fatalf("POST /approve: %v", err)
			}
			_ = approveResp.Body.Close()
			if approveResp.StatusCode != tc.wantApprove {
				t.Fatalf("POST /approve status = %d, want %d", approveResp.StatusCode, tc.wantApprove)
			}

			tok, err := store.GetBootstrapToken(ctx, tokenID)
			if err != nil {
				t.Fatalf("GetBootstrapToken: %v", err)
			}
			if got := tok.UsagesCount - consumedBefore; got != tc.wantConsumed {
				t.Fatalf("bootstrap token usages delta = %d, want %d", got, tc.wantConsumed)
			}
			consumedBefore = tok.UsagesCount
		})
	}
}

func TestNewMeshPublisherWithFIPS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	pub, err := NewMeshPublisherWithFIPS(ctx, store, time.Hour, true)
	if err != nil {
		t.Fatalf("NewMeshPublisherWithFIPS: %v", err)
	}
	t.Cleanup(func() { _ = pub.Close() })

	tests := []struct {
		name    string
		opts    []libp2p.Option
		wantErr bool
	}{
		{
			name: "Noise-only peer rejected",
			opts: []libp2p.Option{
				libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.Transport(ws.New),
				libp2p.Security(noise.ID, noise.New),
			},
			wantErr: true,
		},
		{
			name: "Secp256k1 TLS peer rejected by FIPS gater",
			opts: func() []libp2p.Option {
				priv, _, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
				if err != nil {
					t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
				}
				return []libp2p.Option{
					libp2p.Identity(priv),
					libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
					libp2p.Transport(tcp.NewTCPTransport),
					libp2p.Security(libp2ptls.ID, libp2ptls.New),
				}
			}(),
			wantErr: true,
		},
		{
			name: "ECDSA P-256 TLS peer accepted",
			opts: func() []libp2p.Option {
				priv, _, err := crypto.GenerateKeyPair(crypto.ECDSA, -1)
				if err != nil {
					t.Fatalf("GenerateKeyPair(ECDSA): %v", err)
				}
				return []libp2p.Option{
					libp2p.Identity(priv),
					libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
					libp2p.Transport(tcp.NewTCPTransport),
					libp2p.Security(libp2ptls.ID, libp2ptls.New),
				}
			}(),
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := libp2p.New(tc.opts...)
			if err != nil {
				t.Fatalf("libp2p.New: %v", err)
			}
			t.Cleanup(func() { _ = target.Close() })

			dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
			defer dialCancel()
			err = pub.host.Connect(dialCtx, peer.AddrInfo{ID: target.ID(), Addrs: target.Addrs()})
			if tc.wantErr && err == nil {
				t.Fatalf("publisher.Connect(%s) = nil, want FIPS rejection", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("publisher.Connect(%s) unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestControlPlaneFIPSRejectsPreExistingNonFIPSNodeInAdmittedNodeAndOAuth(t *testing.T) {
	issuer, mintToken := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer, func(o *Options) {
		o.FIPS = true
	})
	defer func() {
		_ = srv.Close()
		_ = store.Close()
	}()

	ctx := context.Background()
	signingKey, _, err := store.GetCurrentKey(ctx)
	if err != nil {
		t.Fatalf("GetCurrentKey: %v", err)
	}

	_, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	secpPID, err := peer.IDFromPublicKey(secpPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}
	secpPubBytes, err := crypto.MarshalPublicKey(secpPub)
	if err != nil {
		t.Fatalf("MarshalPublicKey: %v", err)
	}
	secpBiscuit, err := identity.MintBootstrapBiscuitToken(signingKey, secpPID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken: %v", err)
	}
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         secpPID.String(),
		PublicKey:      secpPubBytes,
		Biscuit:        secpBiscuit,
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     time.Now(),
	}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. admittedNode MUST refuse the pre-existing Secp256k1 node's standing Biscuit
	// on member endpoints (e.g. POST /nodes/catalog and POST /oauth/token).
	catReq, err := http.NewRequest(http.MethodPost, baseURL+"/nodes/catalog", nil)
	if err != nil {
		t.Fatalf("NewRequest(/nodes/catalog): %v", err)
	}
	catReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(secpBiscuit))
	catResp, err := client.Do(catReq)
	if err != nil {
		t.Fatalf("POST /nodes/catalog: %v", err)
	}
	_ = catResp.Body.Close()
	if catResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /nodes/catalog with pre-existing Secp256k1 Biscuit = %d, want 401", catResp.StatusCode)
	}

	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {base64.RawURLEncoding.EncodeToString(secpBiscuit)},
		"subject_token_type": {"urn:agentmesh:params:oauth:token-type:biscuit"},
	}
	tokReq, err := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest(/oauth/token): %v", err)
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(secpBiscuit))
	tokResp, err := client.Do(tokReq)
	if err != nil {
		t.Fatalf("POST /oauth/token: %v", err)
	}
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /oauth/token with pre-existing Secp256k1 Biscuit = %d, want 403", tokResp.StatusCode)
	}

	// 2. /oauth/authorize MUST reject a pre-existing Secp256k1 actor_peer_id.
	authQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {"test-client"},
		"redirect_uri":          {"http://127.0.0.1:9999/cb"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"actor_peer_id":         {secpPID.String()},
	}
	authReq, err := http.NewRequest(http.MethodGet, baseURL+"/oauth/authorize?"+authQ.Encode(), nil)
	if err != nil {
		t.Fatalf("NewRequest(/oauth/authorize): %v", err)
	}
	authReq.Header.Set("Authorization", "Bearer "+mintToken(map[string]any{
		"sub":            "user-fips-oauth",
		"email":          "u@example.com",
		"email_verified": true,
	}))
	authResp, err := client.Do(authReq)
	if err != nil {
		t.Fatalf("GET /oauth/authorize: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /oauth/authorize with pre-existing Secp256k1 actor_peer_id = %d, want 403", authResp.StatusCode)
	}

	// 3. Offline-attenuated Secp256k1 Biscuit MUST also be rejected on POST /oauth/token
	// (cannot bypass admittedNode via len(TaskRules) > 0).
	attenuatedSecp, err := identity.AttenuateBiscuit(secpBiscuit, &api.TaskAuthorizationRule{
		Name:       "bypass-attempt",
		ExpireTime: timestamppb.New(time.Now().Add(30 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"*"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit: %v", err)
	}
	attForm := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {base64.RawURLEncoding.EncodeToString(attenuatedSecp)},
		"subject_token_type": {"urn:agentmesh:params:oauth:token-type:biscuit"},
	}
	attReq, err := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(attForm.Encode()))
	if err != nil {
		t.Fatalf("NewRequest(/oauth/token attenuated): %v", err)
	}
	attReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attResp, err := client.Do(attReq)
	if err != nil {
		t.Fatalf("POST /oauth/token (attenuated): %v", err)
	}
	_ = attResp.Body.Close()
	if attResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /oauth/token with offline-attenuated Secp256k1 Biscuit = %d, want 403", attResp.StatusCode)
	}

	// 4. POST /sts/token presented by a valid Ed25519 egress node on behalf of a
	// pre-existing Secp256k1 caller Biscuit MUST reach checkBiscuitRevocationAndBans
	// and be rejected with a FIPS 140-3 error.
	egPriv, egPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	egPID, err := peer.IDFromPublicKey(egPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Ed25519): %v", err)
	}
	egPubBytes, err := crypto.MarshalPublicKey(egPub)
	if err != nil {
		t.Fatalf("MarshalPublicKey(Ed25519): %v", err)
	}
	egBiscuit, err := identity.MintBootstrapBiscuitToken(signingKey, egPID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken(egress): %v", err)
	}
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         egPID.String(),
		PublicKey:      egPubBytes,
		Biscuit:        egBiscuit,
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     time.Now(),
	}); err != nil {
		t.Fatalf("EnrollNode(egress): %v", err)
	}
	if err := store.SavePolicyDocument(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"egress://bigquery.googleapis.com"}, AllowedTargets: []string{"*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}},
		[]*api.EgressDestination{{
			Name:     "bigquery.googleapis.com",
			ServedBy: []string{api.RoleNode},
			Broker: &api.CredentialBroker{
				Kind: &api.CredentialBroker_OidcFederation{
					OidcFederation: &api.OIDCFederation{
						TokenEndpoint: "https://sts.googleapis.com/v1/token",
						Audience:      "https://sts.example.com",
					},
				},
			},
		}},
	); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	callSTS := func(callerBiscuit []byte) (int, string) {
		t.Helper()
		ts := time.Now().UnixMilli()
		sig, signErr := egPriv.Sign(api.STSTokenChallenge(egPID.String(), ts))
		if signErr != nil {
			t.Fatalf("Sign(sts): %v", signErr)
		}
		stsReqBytes, mErr := proto.Marshal(&api.STSTokenRequest{
			Biscuit:            callerBiscuit,
			Destination:        "bigquery.googleapis.com",
			Audience:           "https://sts.example.com",
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		})
		if mErr != nil {
			t.Fatalf("proto.Marshal(STSTokenRequest): %v", mErr)
		}
		stsReq, reqErr := http.NewRequest(http.MethodPost, baseURL+"/sts/token", bytes.NewReader(stsReqBytes))
		if reqErr != nil {
			t.Fatalf("NewRequest(/sts/token): %v", reqErr)
		}
		stsReq.Header.Set("Content-Type", "application/x-protobuf")
		stsReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(egBiscuit))
		stsResp, doErr := client.Do(stsReq)
		if doErr != nil {
			t.Fatalf("POST /sts/token: %v", doErr)
		}
		body, _ := io.ReadAll(stsResp.Body)
		_ = stsResp.Body.Close()
		return stsResp.StatusCode, string(body)
	}

	if code, body := callSTS(attenuatedSecp); code != http.StatusForbidden || !strings.Contains(body, "FIPS 140-3") {
		t.Fatalf("POST /sts/token with Secp256k1 caller Biscuit = %d (%q), want 403 containing %q", code, body, "FIPS 140-3")
	}

	// 5. Pre-existing non-inline non-FIPS key (RSA-2048, whose peer ID is a SHA-256
	// multihash rather than an inline key) MUST also be rejected via nodeRec.PublicKey
	// validation in checkBiscuitRevocationAndBans on both /oauth/token and /sts/token.
	_, rsaPub, err := crypto.GenerateKeyPair(crypto.RSA, 2048)
	if err != nil {
		t.Fatalf("GenerateKeyPair(RSA): %v", err)
	}
	rsaPID, err := peer.IDFromPublicKey(rsaPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(RSA): %v", err)
	}
	rsaPubBytes, err := crypto.MarshalPublicKey(rsaPub)
	if err != nil {
		t.Fatalf("MarshalPublicKey(RSA): %v", err)
	}
	rsaBiscuit, err := identity.MintBootstrapBiscuitToken(signingKey, rsaPID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken(RSA): %v", err)
	}
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         rsaPID.String(),
		PublicKey:      rsaPubBytes,
		Biscuit:        rsaBiscuit,
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     time.Now(),
	}); err != nil {
		t.Fatalf("EnrollNode(RSA): %v", err)
	}
	attenuatedRSA, err := identity.AttenuateBiscuit(rsaBiscuit, &api.TaskAuthorizationRule{
		Name:       "rsa-bypass-attempt",
		ExpireTime: timestamppb.New(time.Now().Add(30 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"*"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(RSA): %v", err)
	}
	rsaForm := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {base64.RawURLEncoding.EncodeToString(attenuatedRSA)},
		"subject_token_type": {"urn:agentmesh:params:oauth:token-type:biscuit"},
	}
	rsaReq, err := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(rsaForm.Encode()))
	if err != nil {
		t.Fatalf("NewRequest(/oauth/token RSA): %v", err)
	}
	rsaReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsaResp, err := client.Do(rsaReq)
	if err != nil {
		t.Fatalf("POST /oauth/token (RSA): %v", err)
	}
	rsaOAuthBody, _ := io.ReadAll(rsaResp.Body)
	_ = rsaResp.Body.Close()
	if rsaResp.StatusCode != http.StatusForbidden || !strings.Contains(string(rsaOAuthBody), "FIPS 140-3") {
		t.Fatalf("POST /oauth/token with offline-attenuated RSA Biscuit = %d (%q), want 403 containing %q", rsaResp.StatusCode, string(rsaOAuthBody), "FIPS 140-3")
	}
	if code, body := callSTS(attenuatedRSA); code != http.StatusForbidden || !strings.Contains(body, "FIPS 140-3") {
		t.Fatalf("POST /sts/token with RSA caller Biscuit = %d (%q), want 403 containing %q", code, body, "FIPS 140-3")
	}

	// 6. Positive control: a valid Ed25519 caller Biscuit MUST succeed (200 OK)
	// on the exact same POST /sts/token path.
	attenuatedEd25519, err := identity.AttenuateBiscuit(egBiscuit, &api.TaskAuthorizationRule{
		Name:       "valid-ed25519-task",
		ExpireTime: timestamppb.New(time.Now().Add(30 * time.Minute)),
		Rules:      []*api.TaskRule{{AllowedServices: []string{"egress://bigquery.googleapis.com"}}},
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit(Ed25519): %v", err)
	}
	if code, body := callSTS(attenuatedEd25519); code != http.StatusOK {
		t.Fatalf("POST /sts/token with valid Ed25519 caller Biscuit = %d (%q), want 200", code, body)
	}
}

func TestControlPlaneFIPSRouterLeaseRejectsNonFIPSMultiaddrs(t *testing.T) {
	ctx := context.Background()
	srv, store, baseURL := setupTestServer(t, "", func(o *Options) {
		o.FIPS = true
	})
	defer func() {
		_ = srv.Close()
		_ = store.Close()
	}()
	signingKey, _, err := store.GetCurrentKey(ctx)
	if err != nil {
		t.Fatalf("GetCurrentKey: %v", err)
	}

	rPriv, rPub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Ed25519): %v", err)
	}
	rPID, err := peer.IDFromPublicKey(rPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}
	rPubBytes, err := crypto.MarshalPublicKey(rPub)
	if err != nil {
		t.Fatalf("MarshalPublicKey: %v", err)
	}
	rBiscuit, err := identity.MintBootstrapBiscuitToken(signingKey, rPID, api.RoleRouter, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken(router): %v", err)
	}
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         rPID.String(),
		PublicKey:      rPubBytes,
		Biscuit:        rBiscuit,
		Role:           api.RoleRouter,
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     time.Now(),
	}); err != nil {
		t.Fatalf("EnrollNode(router): %v", err)
	}

	tests := []struct {
		name       string
		addrs      []string
		wantStatus int
		wantSubstr string
	}{
		{
			name:       "reject ws multiaddr",
			addrs:      []string{"/ip4/127.0.0.1/tcp/4001/ws/p2p/" + rPID.String()},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "FIPS 140-3",
		},
		{
			name:       "reject wss multiaddr",
			addrs:      []string{"/ip4/127.0.0.1/tcp/443/wss/p2p/" + rPID.String()},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "FIPS 140-3",
		},
		{
			name:       "reject webtransport multiaddr",
			addrs:      []string{"/ip4/127.0.0.1/udp/4001/quic-v1/webtransport/p2p/" + rPID.String()},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "FIPS 140-3",
		},
		{
			name: "accept tcp and quic-v1 multiaddrs",
			addrs: []string{
				"/ip4/127.0.0.1/tcp/4001/p2p/" + rPID.String(),
				"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/" + rPID.String(),
			},
			wantStatus: http.StatusOK,
		},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := time.Now().UnixMilli()
			sig, sErr := rPriv.Sign(api.RouterLeaseChallenge(rPID.String(), ts))
			if sErr != nil {
				t.Fatalf("Sign: %v", sErr)
			}
			bodyBytes, mErr := proto.Marshal(&api.RouterLeaseRequest{
				PeerId:             rPID.String(),
				Biscuit:            rBiscuit,
				Addresses:          tc.addrs,
				ChallengeUnixMs:    ts,
				ChallengeSignature: sig,
			})
			if mErr != nil {
				t.Fatalf("proto.Marshal: %v", mErr)
			}
			req, rErr := http.NewRequest(http.MethodPost, baseURL+"/routers/lease", bytes.NewReader(bodyBytes))
			if rErr != nil {
				t.Fatalf("NewRequest: %v", rErr)
			}
			req.Header.Set("Content-Type", "application/x-protobuf")
			req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(rBiscuit))
			resp, dErr := client.Do(req)
			if dErr != nil {
				t.Fatalf("POST /routers/lease: %v", dErr)
			}
			respBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("POST /routers/lease = %d (%q), want %d", resp.StatusCode, string(respBody), tc.wantStatus)
			}
			if tc.wantSubstr != "" && !strings.Contains(string(respBody), tc.wantSubstr) {
				t.Fatalf("response body %q does not contain %q", string(respBody), tc.wantSubstr)
			}
		})
	}
}
