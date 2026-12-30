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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/logging"
	"github.com/google/agentmesh/internal/storage"
	"github.com/google/agentmesh/internal/tlsconfig"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// TestM2_UserBootstrapTokensEnforcePolicyBindings verifies R3-S03-01:
// non-admin OIDC callers cannot mint bootstrap tokens for roles not bound
// to their identity in the mesh policy.
func TestM2_UserBootstrapTokensEnforcePolicyBindings(t *testing.T) {
	issuer, mintToken := startCustomMockOIDC(t)
	_, store, baseURL := setupTestServer(t, issuer)
	ctx := context.Background()

	mintReq := func(jwtStr string) int {
		t.Helper()
		body, _ := protojson.Marshal(&api.BootstrapTokenCreateRequest{})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/user/bootstrap-tokens", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+jwtStr)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /user/bootstrap-tokens: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	bobJWT := mintToken(map[string]any{"sub": "bob", "groups": []string{"ops"}})
	aliceJWT := mintToken(map[string]any{"sub": "alice", "groups": []string{"devs"}})

	// 1. Empty policy denies non-admin bootstrap token minting.
	if got := mintReq(aliceJWT); got != http.StatusForbidden {
		t.Fatalf("empty policy: POST /user/bootstrap-tokens status = %d, want 403", got)
	}

	// 2. Policy binding mesh:role:node to group:devs denies bob and allows alice.
	if err := store.SaveMeshPolicy(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"mcp://*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{"group:devs"}}},
	); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}
	if got := mintReq(bobJWT); got != http.StatusForbidden {
		t.Fatalf("unbound bob: POST /user/bootstrap-tokens status = %d, want 403", got)
	}
	if got := mintReq(aliceJWT); got != http.StatusCreated {
		t.Fatalf("bound alice: POST /user/bootstrap-tokens status = %d, want 201", got)
	}
}

// TestM2_UserSelfRevokeBansDeviceNotIdentity verifies R3-S03-02:
// revoking one's own OIDC node via POST /user/revoke bans only that device
// and leaves the caller's OIDC identity and other devices active.
func TestM2_UserSelfRevokeBansDeviceNotIdentity(t *testing.T) {
	issuer, mintToken := startCustomMockOIDC(t)
	_, store, baseURL := setupTestServer(t, issuer)
	ctx := context.Background()

	if err := store.SaveMeshPolicy(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}},
	); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	aliceJWT := mintToken(map[string]any{"sub": "alice-self-revoke"})
	// Ensure alice's users row exists before /register so OwnerID is populated.
	statusReq, _ := http.NewRequest(http.MethodGet, baseURL+"/user/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	statusResp, err := http.DefaultClient.Do(statusReq)
	if err != nil {
		t.Fatalf("GET /user/status: %v", err)
	}
	_ = statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("initial GET /user/status = %d, want 200", statusResp.StatusCode)
	}

	registerNode := func(name string) (crypto.PrivKey, peer.ID, []byte) {
		t.Helper()
		priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		if err != nil {
			t.Fatal(err)
		}
		pID, err := peer.IDFromPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
		ts, sig := registerPoP(t, priv, pID.String())
		body, _ := proto.Marshal(&api.EnrollRequest{
			Jwt:                aliceJWT,
			PeerId:             pID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      api.RoleNode,
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		})
		resp, err := http.Post(baseURL+"/register", "application/x-protobuf", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("register %s status = %d: %s", name, resp.StatusCode, string(b))
		}
		var er api.EnrollResponse
		b, _ := io.ReadAll(resp.Body)
		if err := proto.Unmarshal(b, &er); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		return priv, pID, er.BiscuitToken
	}

	_, pID1, _ := registerNode("device-1")
	priv2, _, biscuit2 := registerNode("device-2")

	// Alice revokes device-1 via /user/revoke.
	revReq, _ := http.NewRequest(http.MethodPost, baseURL+"/user/revoke?id="+url.QueryEscape(pID1.String()), nil)
	revReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatalf("POST /user/revoke: %v", err)
	}
	_ = revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /user/revoke status = %d, want 200", revResp.StatusCode)
	}

	// device-1 is banned, alice's identity is not.
	if banned, err := store.IsNodeBanned(ctx, pID1.String()); err != nil || !banned {
		t.Fatalf("IsNodeBanned(device-1) = (%v, %v), want (true, nil)", banned, err)
	}
	if idBanned, err := store.IsIdentityBanned(ctx, issuer+"|alice-self-revoke"); err != nil || idBanned {
		t.Fatalf("IsIdentityBanned(alice) = (%v, %v), want (false, nil)", idBanned, err)
	}

	// Alice's /user/status remains 200.
	statusReq2, _ := http.NewRequest(http.MethodGet, baseURL+"/user/status", nil)
	statusReq2.Header.Set("Authorization", "Bearer "+aliceJWT)
	statusResp2, err := http.DefaultClient.Do(statusReq2)
	if err != nil {
		t.Fatalf("GET /user/status after self-revoke: %v", err)
	}
	_ = statusResp2.Body.Close()
	if statusResp2.StatusCode != http.StatusOK {
		t.Fatalf("GET /user/status after self-revoke = %d, want 200", statusResp2.StatusCode)
	}

	// device-2 can still refresh.
	refBody := signedRefreshRequest(t, priv2, time.Now().UnixMilli())
	refReq, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(refBody))
	refReq.Header.Set("Content-Type", "application/x-protobuf")
	refReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuit2))
	refResp, err := http.DefaultClient.Do(refReq)
	if err != nil {
		t.Fatalf("POST /refresh: %v", err)
	}
	_ = refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("device-2 POST /refresh after device-1 self-revoke = %d, want 200", refResp.StatusCode)
	}
}

// TestM2_AutonomousRecoveryStrictJSON verifies R3-S03-06:
// unknown fields, missing enabled, and trailing tokens return 400 without
// flipping autonomous_recovery.
func TestM2_AutonomousRecoveryStrictJSON(t *testing.T) {
	issuer, _ := startCustomMockOIDC(t)
	_, store, baseURL := setupTestServer(t, issuer, func(o *Options) {
		o.AdminToken = "test-admin-token"
	})
	ctx := context.Background()

	priv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	pID, _ := peer.IDFromPrivateKey(priv)
	pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:             pID.String(),
		PublicKey:          pubBytes,
		Biscuit:            []byte("b"),
		Role:               api.RoleNode,
		AutonomousRecovery: true,
		EnrolledAt:         time.Now(),
	}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}

	postAction := func(body string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/nodes/"+pID.String()+"/autonomous-recovery", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-admin-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST autonomous-recovery: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, bad := range []string{
		`{"enable":true,"junk":1}`,
		`{}`,
		`{"enabled":true} trailing`,
	} {
		if got := postAction(bad); got != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want 400", bad, got)
		}
		rec, err := store.GetNode(ctx, pID.String())
		if err != nil || !rec.AutonomousRecovery {
			t.Fatalf("body %q mutated AutonomousRecovery to %v (err=%v), want true", bad, rec.AutonomousRecovery, err)
		}
	}

	if got := postAction(`{"enabled":false}`); got != http.StatusNoContent {
		t.Fatalf("valid body: status = %d, want 204", got)
	}
	rec, err := store.GetNode(ctx, pID.String())
	if err != nil || rec.AutonomousRecovery {
		t.Fatalf("valid disable left AutonomousRecovery = %v (err=%v), want false", rec.AutonomousRecovery, err)
	}
}

// TestM2_OversizedPeerIDAndIssuerLogsTruncated verifies R3-S03-07:
// unauthenticated /register and /user/status requests with oversized peer_id
// or JWT iss strings emit no ERROR line and no log line exceeding 1 KiB.
func TestM2_OversizedPeerIDAndIssuerLogsTruncated(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	issuer, _ := startCustomMockOIDC(t)
	_, _, baseURL := setupTestServer(t, issuer)

	// 1. /register with 32 KiB peer_id + invalid JWT.
	bigPeer := strings.Repeat("A", 32*1024)
	regBody, _ := proto.Marshal(&api.EnrollRequest{
		PeerId: bigPeer,
		Jwt:    "not.a.jwt",
	})
	resp, err := http.Post(baseURL+"/register", "application/x-protobuf", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	_ = resp.Body.Close()

	// 2. /user/status with forged JWT carrying 8 KiB iss claim.
	bigIss := "https://" + strings.Repeat("x", 8*1024) + ".example"
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": bigIss,
		"sub": "attacker",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tokStr, _ := tok.SignedString([]byte("test-hmac-secret-key-at-least-32b"))
	uReq, _ := http.NewRequest(http.MethodGet, baseURL+"/user/status", nil)
	uReq.Header.Set("Authorization", "Bearer "+tokStr)
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		t.Fatalf("GET /user/status: %v", err)
	}
	_ = uResp.Body.Close()

	lines := logging.RecentLogs()
	for _, line := range lines {
		if strings.Contains(line, "\tERROR\t") || strings.Contains(line, " ERROR ") {
			t.Errorf("unexpected ERROR log line from unauthenticated request: %s", line)
		}
		if len(line) > 1024 {
			t.Errorf("log line length = %d (> 1024): %s...", len(line), line[:120])
		}
	}
}

type failGetUserStore struct {
	storage.Store
	err error
}

func (f *failGetUserStore) GetUser(context.Context, string) (*storage.User, error) {
	return nil, f.err
}

// TestM2_HandleRefreshFailClosedOnGetUserError verifies R3-S03-09:
// HandleRefresh returns 500 rather than failing open when GetUser fails.
func TestM2_HandleRefreshFailClosedOnGetUserError(t *testing.T) {
	issuer, _ := startCustomMockOIDC(t)
	memStore, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = memStore.Close() }()
	wrapped := &failGetUserStore{Store: memStore, err: errors.New("db unavailable")}

	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := memStore.SaveInitialKey(ctx, priv, pub); err != nil {
		t.Fatal(err)
	}
	if err := memStore.SaveMeshPolicy(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}},
	); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Options{
		DriverName: "sqlite", DataSourceName: "unused",
		OIDCIssuer:       issuer,
		AllowedAudiences: []string{"agentmesh-audience"},
		BiscuitTTL:       time.Hour,
	}, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Init(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	nodePriv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	pID, _ := peer.IDFromPrivateKey(nodePriv)
	pubBytes, _ := crypto.MarshalPublicKey(nodePriv.GetPublic())
	biscuit, err := identity.MintBootstrapBiscuitToken(priv, pID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := memStore.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         pID.String(),
		PublicKey:      pubBytes,
		Biscuit:        biscuit,
		Role:           api.RoleNode,
		OwnerID:        "alice",
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	refBody := signedRefreshRequest(t, nodePriv, time.Now().UnixMilli())
	req := httptest.NewRequest(http.MethodPost, "/refresh", bytes.NewReader(refBody))
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuit))
	rec := httptest.NewRecorder()
	srv.HandleRefresh(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("HandleRefresh status = %d, want 500 on GetUser error", rec.Code)
	}
}

// TestM2_ConcurrentEnrollmentApproveRejectAtomicity verifies R3-S03-10 /
// R3-C02-02 / R3-S03-05 across concurrent auto-approve /enroll and manual
// admin approve/reject races.
func TestM2_ConcurrentEnrollmentApproveRejectAtomicity(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "enroll-race.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	store, err := storage.NewSQLStore("sqlite", dsn)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	issuer, _ := startCustomMockOIDC(t)
	srv, err := NewServer(Options{
		ListenAddr:            "127.0.0.1:0",
		DriverName:            "sqlite",
		DataSourceName:        dsn,
		OIDCIssuer:            issuer,
		AllowedAudiences:      []string{"agentmesh-audience"},
		AdminToken:            "test-admin-token",
		BiscuitTTL:            time.Hour,
		AutoApproveEnrollment: true,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + srv.Addr()
	ctx := context.Background()

	createTok := func(maxUsages int) (string, string) {
		t.Helper()
		raw := fmt.Sprintf("tok-%d-%d", maxUsages, time.Now().UnixNano())
		sum := sha256.Sum256([]byte(raw))
		id := fmt.Sprintf("%x", sum)
		if err := store.SaveBootstrapToken(ctx, &storage.BootstrapToken{
			ID:        id,
			TokenHash: id,
			Role:      api.RoleNode,
			MaxUsages: maxUsages,
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("SaveBootstrapToken: %v", err)
		}
		return raw, id
	}

	t.Run("concurrent auto-approve /enroll", func(t *testing.T) {
		rawTok, tokID := createTok(1)
		priv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		pID, _ := peer.IDFromPrivateKey(priv)
		pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
		tsMs, sig := enrollPoP(t, priv, pID.String())
		reqBytes, _ := proto.Marshal(&api.BootstrapEnrollRequest{
			BootstrapToken:     rawTok,
			PeerId:             pID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      api.RoleNode,
			ChallengeUnixMs:    tsMs,
			ChallengeSignature: sig,
		})

		var wg sync.WaitGroup
		codes := make([]int, 2)
		statuses := make([]api.EnrollmentStatus, 2)
		biscuits := make([][]byte, 2)
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				resp, err := http.Post(baseURL+"/enroll", "application/x-protobuf", bytes.NewReader(reqBytes))
				if err != nil {
					t.Errorf("enroll %d: %v", idx, err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				codes[idx] = resp.StatusCode
				if resp.StatusCode == http.StatusOK {
					var er api.BootstrapEnrollResponse
					b, _ := io.ReadAll(resp.Body)
					_ = proto.Unmarshal(b, &er)
					statuses[idx] = er.Status
					biscuits[idx] = er.BiscuitToken
				}
			}(i)
		}
		wg.Wait()

		approvedCount := 0
		for i, c := range codes {
			if c != http.StatusOK {
				t.Fatalf("caller %d status = %d, want 200", i, c)
			}
			if statuses[i] == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
				approvedCount++
				if len(biscuits[i]) == 0 {
					t.Fatalf("caller %d returned APPROVED with empty biscuit", i)
				}
			}
		}
		if approvedCount == 0 {
			t.Fatalf("expected at least 1 APPROVED caller, got statuses=%v", statuses)
		}
		tok, err := store.GetBootstrapToken(ctx, tokID)
		if err != nil || tok.UsagesCount != 1 {
			t.Fatalf("UsagesCount = %d (err=%v), want 1", tok.UsagesCount, err)
		}
	})

	t.Run("concurrent admin approve+approve", func(t *testing.T) {
		_, tokID := createTok(5)
		priv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		pID, _ := peer.IDFromPrivateKey(priv)
		pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
		reqID := fmt.Sprintf("req-aa-%d", time.Now().UnixNano())
		if err := store.CreateEnrollmentRequest(ctx, &storage.EnrollmentRequest{
			ID:        reqID,
			PeerID:    pID.String(),
			PublicKey: pubBytes,
			TokenID:   tokID,
			Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
			CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("CreateEnrollmentRequest: %v", err)
		}

		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/enrollments/"+reqID+"/approve", nil)
				req.Header.Set("Authorization", "Bearer test-admin-token")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("approve %d: %v", idx, err)
					return
				}
				_ = resp.Body.Close()
				codes[idx] = resp.StatusCode
			}(i)
		}
		wg.Wait()

		okCount, conflictCount := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusOK:
				okCount++
			case http.StatusConflict:
				conflictCount++
			}
		}
		if okCount != 1 || conflictCount != 1 {
			t.Fatalf("approve+approve codes = %v, want one 200 and one 409", codes)
		}
		tok, _ := store.GetBootstrapToken(ctx, tokID)
		if tok.UsagesCount != 1 {
			t.Fatalf("UsagesCount = %d, want 1", tok.UsagesCount)
		}
		savedReq, _ := store.GetEnrollmentRequest(ctx, pID.String())
		savedNode, _ := store.GetNode(ctx, pID.String())
		if !bytes.Equal(savedReq.BiscuitToken, savedNode.Biscuit) {
			t.Fatal("enrollment_requests.biscuit_token != nodes.biscuit_token")
		}
	})

	t.Run("concurrent admin approve+reject", func(t *testing.T) {
		_, tokID := createTok(5)
		priv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		pID, _ := peer.IDFromPrivateKey(priv)
		pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
		reqID := fmt.Sprintf("req-ar-%d", time.Now().UnixNano())
		if err := store.CreateEnrollmentRequest(ctx, &storage.EnrollmentRequest{
			ID:        reqID,
			PeerID:    pID.String(),
			PublicKey: pubBytes,
			TokenID:   tokID,
			Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
			CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("CreateEnrollmentRequest: %v", err)
		}

		var wg sync.WaitGroup
		var approveCode, rejectCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/enrollments/"+reqID+"/approve", nil)
			req.Header.Set("Authorization", "Bearer test-admin-token")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				approveCode = resp.StatusCode
			}
		}()
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/enrollments/"+reqID+"/reject", nil)
			req.Header.Set("Authorization", "Bearer test-admin-token")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				rejectCode = resp.StatusCode
			}
		}()
		wg.Wait()

		savedReq, err := store.GetEnrollmentRequest(ctx, pID.String())
		if err != nil {
			t.Fatalf("GetEnrollmentRequest: %v", err)
		}
		switch savedReq.Status {
		case api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED:
			if rejectCode != http.StatusOK || approveCode != http.StatusConflict {
				t.Fatalf("reject won: codes=(approve:%d, reject:%d), want (409, 200)", approveCode, rejectCode)
			}
			if _, err := store.GetNode(ctx, pID.String()); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("rejected peer exists in nodes (err=%v)", err)
			}
			tok, _ := store.GetBootstrapToken(ctx, tokID)
			if tok.UsagesCount != 0 {
				t.Fatalf("rejected request spent %d token usages, want 0", tok.UsagesCount)
			}
		case api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED:
			if approveCode != http.StatusOK || rejectCode != http.StatusConflict {
				t.Fatalf("approve won: codes=(approve:%d, reject:%d), want (200, 409)", approveCode, rejectCode)
			}
		default:
			t.Fatalf("unexpected final status: %v", savedReq.Status)
		}
	})

	t.Run("banned peer approve returns 409", func(t *testing.T) {
		_, tokID := createTok(5)
		priv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		pID, _ := peer.IDFromPrivateKey(priv)
		pubBytes, _ := crypto.MarshalPublicKey(priv.GetPublic())
		if err := store.EnrollNode(ctx, &storage.EnrolledNode{
			PeerID: pID.String(), PublicKey: pubBytes, Biscuit: []byte("old"),
			Role: api.RoleNode, EnrolledAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.SetNodeBanned(ctx, pID.String(), true); err != nil {
			t.Fatal(err)
		}
		reqID := fmt.Sprintf("req-banned-%d", time.Now().UnixNano())
		if err := store.CreateEnrollmentRequest(ctx, &storage.EnrollmentRequest{
			ID:        reqID,
			PeerID:    pID.String(),
			PublicKey: pubBytes,
			TokenID:   tokID,
			Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
			CreatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}

		req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/enrollments/"+reqID+"/approve", nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("approve banned peer status = %d, want 409", resp.StatusCode)
		}
	})
}

// TestM2_MeshPublisherWSSPrivateCA verifies R3-S03-11:
// NewMeshPublisher connects to a private-CA WSS router when configured with
// WithMeshPublisherTLSClientConfig.
func TestM2_MeshPublisherWSSPrivateCA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Generate a private CA + localhost leaf certificate.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mesh-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}

	store, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInitialKey(ctx, priv, pub); err != nil {
		t.Fatal(err)
	}

	routerHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0/tls/ws"),
		libp2p.Transport(ws.New, ws.WithTLSConfig(serverTLS)),
	)
	if err != nil {
		t.Fatalf("libp2p router WSS host: %v", err)
	}
	defer func() { _ = routerHost.Close() }()

	routerPS, err := pubsub.NewGossipSub(ctx, routerHost, pubsub.WithMessageSignaturePolicy(pubsub.StrictSign))
	if err != nil {
		t.Fatal(err)
	}
	routerTopic, err := routerPS.Join(api.GossipEvents)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := routerTopic.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	admitted := make(chan struct{}, 1)
	routerHost.SetStreamHandler(api.AuthProtocolID, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		out, _ := proto.Marshal(&api.AuthResponse{Success: true})
		if err := msgio.NewVarintWriter(s).WriteMsg(out); err == nil {
			select {
			case admitted <- struct{}{}:
			default:
			}
		}
	})

	now := time.Now()
	var addrs []string
	for _, a := range routerHost.Addrs() {
		addrs = append(addrs, a.String()+"/p2p/"+routerHost.ID().String())
	}
	if err := store.UpsertRouterLease(ctx, &storage.RouterLease{
		PeerID:      routerHost.ID().String(),
		Addresses:   addrs,
		LastRenewal: now,
		ExpiresAt:   now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	clientTLS, err := tlsconfig.ClientTLSConfig(caPath)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := NewMeshPublisher(ctx, store, 50*time.Millisecond, WithMeshPublisherTLSClientConfig(clientTLS))
	if err != nil {
		t.Fatalf("NewMeshPublisher: %v", err)
	}
	defer func() { _ = publisher.Close() }()

	if fipsmode.Active() {
		// In strict FIPS 140-3 mode, RFC 6455 WebSocket handshakes are disabled
		// because Sec-WebSocket-Accept mandates SHA-1 (forbidden under fips140=only).
		// Verify the publisher refuses to dial the /tls/ws router directly.
		dialCtx, dialCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dialCancel()
		if err := publisher.host.Connect(dialCtx, peer.AddrInfo{ID: routerHost.ID(), Addrs: routerHost.Addrs()}); err == nil {
			t.Fatal("FIPS mesh publisher connected over /tls/ws; expected WebSocket rejection under fips140=only")
		}
		return
	}

	select {
	case <-admitted:
	case <-ctx.Done():
		t.Fatal("timed out waiting for WSS private-CA publisher admission")
	}

	// Wait until gossipsub on the publisher has observed the router's topic
	// subscription (condition wait, not a timed retry publish).
	for len(publisher.topic.ListPeers()) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for gossipsub topic peer on publisher")
		case <-time.After(10 * time.Millisecond):
		}
	}

	_, targetPID := newTestKey(t)
	if err := publisher.PublishEvent(ctx, api.MeshEvent_BANNED, targetPID.String(), nil); err != nil {
		t.Fatalf("PublishEvent: %v", err)
	}
	msg, err := sub.Next(ctx)
	if err != nil {
		t.Fatalf("sub.Next: %v", err)
	}
	var ev api.MeshEvent
	if err := proto.Unmarshal(msg.Data, &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if ev.Type != api.MeshEvent_BANNED {
		t.Fatalf("event type = %v, want BANNED", ev.Type)
	}
}

type metricsProbeStore struct {
	storage.Store
	failNodes    bool
	nodeCalls    atomic.Int32
	listUserCall atomic.Int32
}

func (m *metricsProbeStore) CountNodes(ctx context.Context, now time.Time) ([]storage.NodeCount, error) {
	m.nodeCalls.Add(1)
	if m.failNodes {
		return nil, errors.New("db outage")
	}
	return m.Store.CountNodes(ctx, now)
}

func (m *metricsProbeStore) ListUsers(ctx context.Context) ([]storage.User, error) {
	m.listUserCall.Add(1)
	return nil, errors.New("ListUsers should not be called by readMeshSnapshot")
}

// TestM2_MeshStateCollectorErrorCooldownAndUserCount verifies R3-S03-12:
// failing scrapes respect the TTL cooldown and user counts come from CountRows
// without calling ListUsers.
func TestM2_MeshStateCollectorErrorCooldownAndUserCount(t *testing.T) {
	base := newMetricsTestStore(t)
	ctx := context.Background()
	if err := base.SaveUser(ctx, &storage.User{ID: "u1", Email: "u1@example.com", Role: "user", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	probe := &metricsProbeStore{Store: base, failNodes: true}
	c := newMeshStateCollector(probe)
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }

	for range 5 {
		g := gather(t, c)
		g.want(t, "agentmesh_control_plane_mesh_state_scrape_success", 0)
	}
	if got := probe.nodeCalls.Load(); got != 1 {
		t.Fatalf("5 scrapes within TTL triggered %d DB refresh attempts, want 1", got)
	}

	// Advance past TTL with healthy store: succeeds without calling ListUsers.
	probe.failNodes = false
	now = now.Add(meshStateTTL + time.Second)
	g := gather(t, c)
	g.want(t, "agentmesh_control_plane_mesh_state_scrape_success", 1)
	g.want(t, "agentmesh_control_plane_users", 1)
	if got := probe.listUserCall.Load(); got != 0 {
		t.Fatalf("readMeshSnapshot called ListUsers %d times, want 0", got)
	}
}

// TestM2_NodeGCIntervalUsesEphemeralRetention verifies R3-S03-13:
// runNodeGCLoop sweeps on min(NodeRetention, EphemeralNodeRetention).
func TestM2_NodeGCIntervalUsesEphemeralRetention(t *testing.T) {
	got := nodeGCInterval(min(30*24*time.Hour, 10*time.Second))
	if got != time.Second {
		t.Fatalf("nodeGCInterval(min(30d, 10s)) = %v, want 1s", got)
	}
}

// TestM2_ServerInitOperatorKeysAndConcurrentClose verifies R3-C01-12 /
// R3-C02-05 and R3-C02-14 under -race.
func TestM2_ServerInitOperatorKeysAndConcurrentClose(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.keys")
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	ecDER, _ := x509.MarshalECPrivateKey(ecPriv)
	pemData := append(
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})...,
	)
	if err := os.WriteFile(keyPath, pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	issuer, _ := startCustomMockOIDC(t)
	srv, err := NewServer(Options{
		DriverName:       "sqlite",
		DataSourceName:   ":memory:",
		OIDCIssuer:       issuer,
		AllowedAudiences: []string{"agentmesh-audience"},
		SigningKeyPath:   keyPath,
		BiscuitTTL:       time.Hour,
	}, store)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Close(); err != nil {
				t.Errorf("concurrent Close: %v", err)
			}
		}()
	}
	wg.Wait()
}

type slowOIDCKeyStore struct {
	storage.Store
	entered chan struct{}
	release chan struct{}
}

func (s *slowOIDCKeyStore) GetCurrentOIDCKey(ctx context.Context) (*storage.OIDCKeyPair, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return s.Store.GetCurrentOIDCKey(ctx)
}

// TestM2_LocalES256SignerStaleRefreshDoesNotOverwriteReload verifies R3-C02-06:
// a stale GetCurrentOIDCKey read in SignJWT cannot overwrite a newer key
// installed by a concurrent Reload().
func TestM2_LocalES256SignerStaleRefreshDoesNotOverwriteReload(t *testing.T) {
	base, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = base.Close() }()

	signer, err := NewLocalES256SignerWithStore(base)
	if err != nil {
		t.Fatal(err)
	}
	signer.mu.RLock()
	oldKid := signer.current.kid
	signer.mu.RUnlock()

	// Rotate directly in base store to k2.
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2Priv, _ := x509.MarshalECPrivateKey(k2)
	k2Pub, _ := x509.MarshalPKIXPublicKey(&k2.PublicKey)
	if err := base.RotateOIDCKeys(context.Background(), "k2-new", k2Priv, k2Pub, time.Hour); err != nil {
		t.Fatal(err)
	}

	// Force SignJWT to take the slow refresh path while Reload runs.
	slow := &slowOIDCKeyStore{
		Store:   base,
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	signer.mu.Lock()
	signer.store = slow
	signer.loadedAt = time.Now().Add(-2 * oidcKeyCacheTTL)
	signer.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(1)
	var tokStr string
	var signErr error
	go func() {
		defer wg.Done()
		tokStr, signErr = signer.SignJWT(context.Background(), jwt.MapClaims{"sub": "s"})
	}()

	<-slow.entered
	// Reload installs k2-new cleanly on base store.
	signer.mu.Lock()
	signer.store = base
	signer.mu.Unlock()
	if err := signer.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	close(slow.release)
	wg.Wait()

	if signErr != nil {
		t.Fatalf("SignJWT: %v", signErr)
	}
	signer.mu.RLock()
	gotKid := signer.current.kid
	signer.mu.RUnlock()
	if gotKid != "k2-new" {
		t.Fatalf("CurrentKID after concurrent Reload = %q, want k2-new (old=%q)", gotKid, oldKid)
	}
	parsed, _, err := jwt.NewParser().ParseUnverified(tokStr, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	if parsed.Header["kid"] != "k2-new" {
		t.Fatalf("signed token kid = %v, want k2-new", parsed.Header["kid"])
	}
}

// TestM2_OAuthAuthorizeSecurityAndBounds verifies R3-C01-01, R3-S04-06,
// and R3-S04-14.
func TestM2_OAuthAuthorizeSecurityAndBounds(t *testing.T) {
	issuer, mintToken := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	ctx := context.Background()

	aliceJWT := mintToken(map[string]any{"sub": "alice", "email": "alice@example.com", "email_verified": true})
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Non-HTML GET with approve=true must NOT mint a code or redirect.
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {"planner"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"approve":               {"true"},
	}
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/oauth/authorize?"+q.Encode(), nil)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(bodyBytes), aliceJWT) {
		t.Fatalf("GET /oauth/authorize status=%d containsJWT=%v, want 200 without raw JWT", resp.StatusCode, strings.Contains(string(bodyBytes), aliceJWT))
	}

	// 2. CSRF-less POST is rejected with 403.
	postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/authorize", strings.NewReader("approve=true"))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	postResp, err := noRedirect.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF-less POST /oauth/authorize status = %d, want 403", postResp.StatusCode)
	}

	// 3. Unallowlisted https:// redirect_uri and oversized parameters return 400.
	badCases := []struct {
		name   string
		params url.Values
	}{
		{
			name: "unallowlisted_https_redirect",
			params: url.Values{
				"client_id": {"c"}, "code_challenge": {challenge}, "redirect_uri": {"https://evil.example/cb"},
			},
		},
		{
			name: "oversized_client_id",
			params: url.Values{
				"client_id": {strings.Repeat("x", maxOAuthClientIDLen+1)}, "code_challenge": {challenge},
			},
		},
		{
			name: "oversized_state",
			params: url.Values{
				"client_id": {"c"}, "code_challenge": {challenge}, "state": {strings.Repeat("s", maxOAuthStateLen+1)},
			},
		},
		{
			name: "invalid_pkce_challenge",
			params: url.Values{
				"client_id": {"c"}, "code_challenge": {"short"},
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest(http.MethodGet, baseURL+"/oauth/authorize?"+tc.params.Encode(), nil)
			r.Header.Set("Authorization", "Bearer "+aliceJWT)
			rsp, err := noRedirect.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = rsp.Body.Close()
			if rsp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400", tc.name, rsp.StatusCode)
			}
		})
	}

	srv.oauthCodesMu.Lock()
	pendingCount := len(srv.oauthPendingConsents)
	srv.oauthCodesMu.Unlock()
	if pendingCount != 1 {
		t.Fatalf("oauthPendingConsents = %d, want 1 (from initial GET only)", pendingCount)
	}

	// 4. R3-S04-06: Router node credential rejected on /oauth/authorize and /oauth/token.
	rPriv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	rPID, _ := peer.IDFromPrivateKey(rPriv)
	rPub, _ := crypto.MarshalPublicKey(rPriv.GetPublic())
	privKey, _, _ := store.GetCurrentKey(ctx)
	rBiscuit, _ := identity.MintBootstrapBiscuitToken(privKey, rPID, api.RoleRouter, time.Now().Add(time.Hour), nil, nil)
	if err := store.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID: rPID.String(), PublicKey: rPub, Biscuit: rBiscuit,
		Role: api.RoleRouter, EnrolledAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	authzRouterReq, _ := http.NewRequest(http.MethodGet, baseURL+"/oauth/authorize?client_id=c&code_challenge="+challenge+"&actor_peer_id="+rPID.String(), nil)
	authzRouterReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	authzRouterResp, err := noRedirect.Do(authzRouterReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = authzRouterResp.Body.Close()
	if authzRouterResp.StatusCode != http.StatusForbidden {
		t.Fatalf("/oauth/authorize with router actor_peer_id = %d, want 403", authzRouterResp.StatusCode)
	}

	tokForm := url.Values{
		"grant_type":         {api.GrantTypeTokenExchange},
		"subject_token":      {aliceJWT},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"},
	}
	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(rBiscuit))
	tokResp, err := noRedirect.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusForbidden {
		t.Fatalf("/oauth/token with router actor = %d, want 403", tokResp.StatusCode)
	}
}

// TestM2_CheckBiscuitRevocationAndBansFailClosedOnGetUserError verifies R3-S04-02.
func TestM2_CheckBiscuitRevocationAndBansFailClosedOnGetUserError(t *testing.T) {
	memStore, err := storage.NewSQLStore("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = memStore.Close() }()

	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := memStore.SaveInitialKey(ctx, priv, pub); err != nil {
		t.Fatal(err)
	}
	nodePriv, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	pID, _ := peer.IDFromPrivateKey(nodePriv)
	pubBytes, _ := crypto.MarshalPublicKey(nodePriv.GetPublic())
	biscuit, _ := identity.MintBootstrapBiscuitToken(priv, pID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err := memStore.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID: pID.String(), PublicKey: pubBytes, Biscuit: biscuit,
		Role: api.RoleNode, OwnerID: "alice", EnrolledAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	claims := &identity.VerifiedBiscuitClaims{NodePeerID: pID.String()}

	// Non-ErrNotFound error fails closed with 500.
	failSrv, err := NewServer(Options{DriverName: "sqlite", DataSourceName: "unused"}, &failGetUserStore{Store: memStore, err: errors.New("db error")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = failSrv.Close() }()
	if status, err := failSrv.checkBiscuitRevocationAndBans(ctx, claims); status != http.StatusInternalServerError || err == nil {
		t.Fatalf("GetUser error: status=%d err=%v, want (500, non-nil)", status, err)
	}

	// ErrNotFound continues and succeeds.
	notFoundSrv, err := NewServer(Options{DriverName: "sqlite", DataSourceName: "unused"}, &failGetUserStore{Store: memStore, err: storage.ErrNotFound})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = notFoundSrv.Close() }()
	if status, err := notFoundSrv.checkBiscuitRevocationAndBans(ctx, claims); status != http.StatusOK || err != nil {
		t.Fatalf("GetUser ErrNotFound: status=%d err=%v, want (200, nil)", status, err)
	}
}
