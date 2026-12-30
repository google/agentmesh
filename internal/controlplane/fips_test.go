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
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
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
