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
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var reseedTestTSOffset atomic.Int64

func postReseed(t *testing.T, mux *http.ServeMux, path string, isPartition bool, priv crypto.PrivKey, pid peer.ID, biscuitRaw []byte, req *api.RestoreReseedRequest, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	httpReq := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/x-protobuf")
	httpReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
	for k, v := range extraHeaders {
		httpReq.Header.Set(k, v)
	}
	ts := time.Now().UnixMilli() + reseedTestTSOffset.Add(1)
	bodyDigest := sha256.Sum256(body)
	var challenge []byte
	if isPartition {
		var toks []string
		for _, part := range strings.Split(httpReq.Header.Get(api.HeaderPartitionSubEpochCert), ",") {
			if p := strings.TrimSpace(part); p != "" {
				toks = append(toks, p)
			}
		}
		hdrDigest := api.CanonicalPartitionHeaderDigest(toks)
		challenge = api.PartitionReseedChallenge(pid.String(), ts, bodyDigest, hdrDigest)
	} else {
		challenge = api.RestoreReseedChallenge(pid.String(), ts, bodyDigest)
	}
	sig, err := priv.Sign(challenge)
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
	httpReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	return rec
}

func TestHandleRestoreReseedAndPartition(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cp.db")
	st, err := storage.NewSQLStore("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	oidcSigner := newMemOnlyOIDCSigner(t)
	a1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	encP256 := func(k *ecdsa.PublicKey) []byte {
		e, _ := k.ECDH()
		u := e.Bytes()
		c := make([]byte, 33)
		c[0] = 0x02 | (u[64] & 1)
		copy(c[1:], u[1:33])
		return c
	}
	var (
		tier0Signer stdcrypto.Signer
		tier0PubKey stdcrypto.PublicKey
		rootEntry   GenesisRootKey
		makeRoot    func() RootSigner
		requireBFT  bool
	)
	if fipsmode.Active() {
		p256Root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tier0Signer = p256Root
		tier0PubKey = &p256Root.PublicKey
		rootEntry = GenesisRootKey{RootKeyID: tier0ID, Algorithm: "secp256r1", PublicKey: encP256(&p256Root.PublicKey)}
		makeRoot = func() RootSigner {
			rs, rErr := NewExternalRootSigner(p256Root, tier0ID, now.Add(-time.Hour), now.Add(24*time.Hour), oidcSigner)
			if rErr != nil {
				t.Fatal(rErr)
			}
			return rs
		}
	} else {
		tier0Coord, tier0Pub := makeFROSTCoordinator(t, 2, 3, 0, 0)
		tier0Signer = tier0Coord
		tier0PubKey = tier0Pub.GroupPublicKey()
		rootEntry = GenesisRootKey{RootKeyID: tier0ID, Algorithm: "ed25519", PublicKey: tier0Pub.GroupPublicKey()}
		requireBFT = true
		makeRoot = func() RootSigner {
			rs, rErr := NewBFTRootSigner(BFTRootSignerConfig{Tier0: tier0Coord, Tier0KeyID: tier0ID, OIDCSigner: oidcSigner})
			if rErr != nil {
				t.Fatal(rErr)
			}
			return rs
		}
	}
	manifest := &GenesisManifest{
		MeshID:              "reseed-test-mesh",
		RPID:                "mesh.example.com",
		RequireBFTThreshold: requireBFT,
		QuorumN:             3,
		QuorumT:             2,
		RootKeys:            []GenesisRootKey{rootEntry},
		AdminThreshold:      2,
		Admins: []GenesisAdmin{
			{AdminID: "a1", PublicKey: encP256(&a1.PublicKey)},
			{AdminID: "a2", PublicKey: encP256(&a2.PublicKey)},
		},
	}
	opts := Options{
		DriverName:          "sqlite",
		DataSourceName:      dbPath,
		RequireBFTThreshold: requireBFT,
		RootSigner:          makeRoot(),
		GenesisManifest:     manifest,
		QuorumEpoch:         5,
		DHTMaxPerHWFamily:   2,
		DHTMaxPerOperator:   1,
		DHTMinDomains:       2,
	}
	if !fipsmode.Active() {
		opts.PartitionMaxHorizon = 30 * time.Minute
		opts.PartitionMinStratum0 = 2
		opts.PartitionMinDomains = 2
	} else {
		// Verify FIPS mode fails closed when valid partition ECVRF parameters are set.
		badOpts := opts
		badOpts.Default()
		badOpts.PartitionMaxHorizon = 30 * time.Minute
		badOpts.PartitionMinStratum0 = 2
		badOpts.PartitionMinDomains = 2
		if err := badOpts.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("expected Options.Validate to reject PartitionMaxHorizon in FIPS mode, got %v", err)
		}
	}
	srv, err := NewServer(opts, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Init(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	nodePriv, nodePub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePID, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := crypto.MarshalPublicKey(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	biscuitRaw, err := identity.MintBootstrapBiscuitTokenWithSigner(tier0Signer, &tier0ID, nodePID, api.RoleNode, now.Add(time.Hour), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         nodePID.String(),
		PublicKey:      pubRaw,
		Biscuit:        biscuitRaw,
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
		EnrolledAt:     now.Add(-time.Minute),
		ExpiresAt:      now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	trustedTier0 := map[uint32]stdcrypto.PublicKey{tier0ID: tier0PubKey}
	vmgen1 := bytes.Repeat([]byte{0xaa}, 16)
	vmgen2 := bytes.Repeat([]byte{0xbb}, 16)
	nonce1 := bytes.Repeat([]byte{0x11}, 32)
	nonce2 := bytes.Repeat([]byte{0x22}, 32)
	nonce3 := bytes.Repeat([]byte{0x33}, 32)

	// Reject GET, missing Content-Type, unknown field, mismatched old_peer_id.
	if rec := httptest.NewRecorder(); func() int {
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, api.RestoreReseedPath, nil))
		return rec.Code
	}() != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	_, otherPub, _ := crypto.GenerateEd25519Key(rand.Reader)
	otherPID, _ := peer.IDFromPublicKey(otherPub)
	if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: otherPID.String(), EntropyEpoch: 0,
	}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched old_peer_id = %d, want 403", rec.Code)
	}
	badReq := &api.RestoreReseedRequest{CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0}
	badReq.ProtoReflect().SetUnknown([]byte{0xf8, 0x03, 0x01})
	if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, badReq, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown protobuf field = %d, want 400", rec.Code)
	}

	// First reseed at epoch 0 -> clone_detected=false, verified Tier-0 signature.
	rec1 := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first reseed = %d (%s), want 200", rec1.Code, rec1.Body.String())
	}
	var resp1 api.RestoreReseedResponse
	if err := proto.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyRestoreReseedResponse(&resp1, nonce1, nodePID.String(), nil, trustedTier0); err != nil {
		t.Fatalf("VerifyRestoreReseedResponse(1): %v", err)
	}
	if resp1.GetCloneDetected() || resp1.GetQuorumMinEpoch() != 5 {
		t.Fatalf("resp1 clone=%v epoch=%d, want false/5", resp1.GetCloneDetected(), resp1.GetQuorumMinEpoch())
	}

	// Restart Server on the same SQLite DB; twin clone at same epoch 0 MUST be detected durably!
	_ = srv.Close()
	st2, err := storage.NewSQLStore("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	opts.RootSigner = makeRoot()
	srv2, err := NewServer(opts, st2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv2.Close() })
	if err := srv2.Init(); err != nil {
		t.Fatal(err)
	}
	mux2 := http.NewServeMux()
	srv2.RegisterRoutes(mux2)

	rec2 := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce2, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("twin reseed after restart = %d (%s)", rec2.Code, rec2.Body.String())
	}
	var resp2 api.RestoreReseedResponse
	if err := proto.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyRestoreReseedResponse(&resp2, nonce2, nodePID.String(), nil, trustedTier0); err != nil {
		t.Fatalf("VerifyRestoreReseedResponse(2): %v", err)
	}
	if !resp2.GetCloneDetected() {
		t.Fatal("expected clone_detected=true after CP restart for twin at same epoch")
	}
	if bytes.Equal(resp1.GetQuorumEntropy(), resp2.GetQuorumEntropy()) {
		t.Fatal("expected independent quorum_entropy across twin clones")
	}

	// Frozen RDSEED (exact duplicate nonce1, epoch 0, vmgen1) -> clone_detected=true + fresh entropy.
	recDup := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil)
	if recDup.Code != http.StatusOK {
		t.Fatalf("dup nonce reseed = %d", recDup.Code)
	}
	var respDup api.RestoreReseedResponse
	_ = proto.Unmarshal(recDup.Body.Bytes(), &respDup)
	if !respDup.GetCloneDetected() || bytes.Equal(respDup.GetQuorumEntropy(), resp1.GetQuorumEntropy()) {
		t.Fatal("dup nonce must flag clone_detected=true and return fresh entropy")
	}

	// Advancing epoch with same vmgen1 -> clone_detected=false; stale clone with
	// different vmgen MUST NOT poison last_vmgenid for the next honest epoch.
	rec3 := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce3, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 1,
	}, nil)
	var resp3 api.RestoreReseedResponse
	_ = proto.Unmarshal(rec3.Body.Bytes(), &resp3)
	if rec3.Code != http.StatusOK || resp3.GetCloneDetected() {
		t.Fatalf("sequential epoch 1 same vmgen: code=%d clone=%v", rec3.Code, resp3.GetCloneDetected())
	}
	nonceStale := bytes.Repeat([]byte{0x42}, 32)
	recStale := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonceStale, Vmgenid: vmgen2, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil)
	var respStale api.RestoreReseedResponse
	_ = proto.Unmarshal(recStale.Body.Bytes(), &respStale)
	if recStale.Code != http.StatusOK || !respStale.GetCloneDetected() {
		t.Fatalf("stale clone epoch 0: code=%d clone=%v, want 200/true", recStale.Code, respStale.GetCloneDetected())
	}
	nonceHonest2 := bytes.Repeat([]byte{0x43}, 32)
	recHonest2 := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonceHonest2, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 2,
	}, nil)
	var respHonest2 api.RestoreReseedResponse
	_ = proto.Unmarshal(recHonest2.Body.Bytes(), &respHonest2)
	if recHonest2.Code != http.StatusOK || respHonest2.GetCloneDetected() {
		t.Fatalf("honest epoch 2 after stale clone poisoned vmgen: code=%d clone=%v, want 200/false", recHonest2.Code, respHonest2.GetCloneDetected())
	}
	nonce4 := bytes.Repeat([]byte{0x44}, 32)
	rec4 := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce4, Vmgenid: vmgen2, OldPeerId: nodePID.String(), EntropyEpoch: 3,
	}, nil)
	var resp4 api.RestoreReseedResponse
	_ = proto.Unmarshal(rec4.Body.Bytes(), &resp4)
	if rec4.Code != http.StatusOK || !resp4.GetCloneDetected() {
		t.Fatalf("changed vmgen at epoch 3: code=%d clone=%v, want 200/true", rec4.Code, resp4.GetCloneDetected())
	}
	// duplicate nonce past maxDuplicateReseedNonces (4) returns 429.
	for attempt := 0; attempt < 2; attempt++ {
		r := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
			CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0,
		}, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("dup nonce attempt %d = %d, want 200", attempt, r.Code)
		}
	}
	if r := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce1, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil); r.Code != http.StatusTooManyRequests {
		t.Fatalf("5th duplicate nonce = %d, want 429", r.Code)
	}
	// malformed Content-Type and oversized body (413).
	badCT := httptest.NewRequest(http.MethodPost, api.RestoreReseedPath, bytes.NewReader([]byte{1}))
	badCT.Header.Set("Content-Type", "application/x-protobuf-foo")
	badCT.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
	recCT := httptest.NewRecorder()
	mux2.ServeHTTP(recCT, badCT)
	if recCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad Content-Type = %d, want 415", recCT.Code)
	}
	bigReq := httptest.NewRequest(http.MethodPost, api.RestoreReseedPath, bytes.NewReader(make([]byte, maxRestoreReseedBodyBytes+16)))
	bigReq.Header.Set("Content-Type", "application/x-protobuf")
	bigReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
	recBig := httptest.NewRecorder()
	mux2.ServeHTTP(recBig, bigReq)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", recBig.Code)
	}

	// Reset the per-peer bucket between the restore-reseed and partition sub-suites
	// so fast non-race runs do not hit the production burst of 15 across both
	// combined suites on the same test peer ID.
	srv2.reseedLimiter, err = ratelimit.NewPeerRateLimiterWithRate(4096, 5, 15)
	if err != nil {
		t.Fatal(err)
	}
	// POST /partition/reseed: denied in FIPS mode fail-closed, or denied without partition_reseed_allowed=true.
	nonce5 := bytes.Repeat([]byte{0x55}, 32)
	if rec := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce5, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 4,
	}, map[string]string{api.HeaderPartitionSubEpochCert: base64.RawURLEncoding.EncodeToString([]byte("x"))}); rec.Code != http.StatusForbidden {
		t.Fatalf("Partition reseed without policy flag (or in FIPS mode) = %d, want 403", rec.Code)
	}
	if fipsmode.Active() {
		// RFC 9381 ECVRF-P256 partition contingency reseed is disabled fail-closed in FIPS 140-3 mode.
		return
	}

	// Enable partition_reseed_allowed=true on mesh:role:node, register 2 Stratum-0 routers, still reject without cert.
	if err := st2.SavePolicyConfig(ctx, &api.PolicyConfig{
		Roles: []*api.PolicyRole{{Name: api.RoleNode, PartitionReseedAllowed: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if rec := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce5, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 4,
	}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("Partition reseed without cert header = %d, want 403", rec.Code)
	}

	// Seed 2 Stratum-0 routers in distinct domains and sign a valid PartitionSubEpochCert.
	makeS0 := func(domain, hwFamily string) (peer.ID, ed25519.PrivateKey, *ecdsa.PrivateKey) {
		rPriv, rPub, _ := crypto.GenerateEd25519Key(rand.Reader)
		rPID, _ := peer.IDFromPublicKey(rPub)
		rawEd, _ := rPriv.Raw()
		rPubRaw, _ := crypto.MarshalPublicKey(rPub)
		vrfPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		vrfComp := encP256(&vrfPriv.PublicKey)
		hwh := sha256.Sum256([]byte("hw-" + domain))
		if err := st2.EnrollNode(ctx, &storage.EnrolledNode{
			PeerID: rPID.String(), PublicKey: rPubRaw, Biscuit: []byte("router-" + domain), Role: api.RoleRouter,
			EnrollmentType: "BOOTSTRAP", EnrolledAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
			HWTier: api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, HWFamily: hwFamily, HWKeyHash: hwh[:],
		}); err != nil {
			t.Fatal(err)
		}
		if err := st2.UpsertRouterAuthorization(ctx, &storage.RouterAuthorization{
			PeerID: rPID.String(), AllowedStratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE,
			OperatorDomain: domain, VRFPublicKeyP256: vrfComp,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st2.UpsertRouterLease(ctx, &storage.RouterLease{
			PeerID: rPID.String(), Addresses: []string{"/ip4/127.0.0.1/tcp/4001"},
			LastRenewal: now, ExpiresAt: now.Add(time.Hour),
			Stratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE, OperatorDomain: domain, VRFPublicKeyP256: vrfComp,
		}); err != nil {
			t.Fatal(err)
		}
		return rPID, ed25519.PrivateKey(rawEd), vrfPriv
	}
	r0PID, r0Ed, r0VRF := makeS0("dom-a", "sev-snp")
	r1PID, r1Ed, _ := makeS0("dom-b", "tdx")
	dirEp, dirSalt, _, _, err := srv2.directoryEpochSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	alpha, err := api.PartitionVRFAlpha(dirEp, 1, dirSalt)
	if err != nil {
		t.Fatal(err)
	}
	proof, beta, err := api.ECVRFProveP256(r0VRF, alpha)
	if err != nil {
		t.Fatal(err)
	}
	nextSalt, err := api.DerivePartitionSubEpochSalt(dirEp, 1, dirSalt, beta[:])
	if err != nil {
		t.Fatal(err)
	}
	// GET /info and invalid-signature partition certs must NOT pin partition_epoch_anchors.
	if recInfo := httptest.NewRecorder(); func() int {
		mux2.ServeHTTP(recInfo, httptest.NewRequest(http.MethodGet, "/info", nil))
		return recInfo.Code
	}() != http.StatusOK {
		t.Fatal("GET /info failed")
	}
	if _, has, aErr := st2.GetPartitionEpochAnchor(ctx, dirEp); aErr != nil || has {
		t.Fatalf("GET /info pinned partition epoch anchor (has=%v err=%v)", has, aErr)
	}
	badCert := &api.PartitionSubEpochCert{
		BaseQuorumEpoch:    dirEp,
		SubEpoch:           1,
		SubEpochSalt:       nextSalt[:],
		VrfOutput:          beta[:],
		VrfProof:           proof,
		LeaderPeerId:       r0PID.String(),
		PartitionStartTime: timestamppb.New(now.Add(-5 * time.Minute)),
		ExpireTime:         timestamppb.New(now.Add(10 * time.Minute)),
	}
	badCertRaw, _ := proto.Marshal(badCert)
	if recBad := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce5, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 4,
	}, map[string]string{api.HeaderPartitionSubEpochCert: base64.RawURLEncoding.EncodeToString(badCertRaw)}); recBad.Code != http.StatusForbidden {
		t.Fatalf("unsigned partition cert = %d, want 403", recBad.Code)
	}
	if _, has, aErr := st2.GetPartitionEpochAnchor(ctx, dirEp); aErr != nil || has {
		t.Fatalf("invalid partition cert pinned partition epoch anchor (has=%v err=%v)", has, aErr)
	}
	// valid partition cert started 5m ago (> 1m skew, inside 30m horizon) succeeds and pins startAt.
	partitionStart := now.Add(-5 * time.Minute).UTC().Truncate(time.Millisecond)
	partitionCert := &api.PartitionSubEpochCert{
		BaseQuorumEpoch:    dirEp,
		SubEpoch:           1,
		SubEpochSalt:       nextSalt[:],
		VrfOutput:          beta[:],
		VrfProof:           proof,
		LeaderPeerId:       r0PID.String(),
		PartitionStartTime: timestamppb.New(partitionStart),
		ExpireTime:         timestamppb.New(now.Add(10 * time.Minute)),
	}
	if err := api.CosignPartitionSubEpochCert(partitionCert, r0PID, r0Ed); err != nil {
		t.Fatal(err)
	}
	if err := api.CosignPartitionSubEpochCert(partitionCert, r1PID, r1Ed); err != nil {
		t.Fatal(err)
	}
	certRaw, err := proto.Marshal(partitionCert)
	if err != nil {
		t.Fatal(err)
	}
	recPartition := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce5, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 4,
	}, map[string]string{api.HeaderPartitionSubEpochCert: base64.RawURLEncoding.EncodeToString(certRaw)})
	if recPartition.Code != http.StatusOK {
		t.Fatalf("valid partition reseed = %d (%s), want 200", recPartition.Code, recPartition.Body.String())
	}
	// once the server-owned anchor is pinned for dirEp (equal to partitionStart),
	// a second call with a later candidate still returns the originally pinned anchor.
	pinned1, err := st2.PinOrGetPartitionEpochAnchor(ctx, dirEp, now.Add(time.Hour))
	pinned2, err2 := st2.PinOrGetPartitionEpochAnchor(ctx, dirEp, now.Add(2*time.Hour))
	if err != nil || err2 != nil || !pinned1.Equal(pinned2) || !pinned1.Equal(partitionStart) {
		t.Fatalf("Partition epoch anchor shifted: p1=%v p2=%v want=%v err=%v/%v", pinned1, pinned2, partitionStart, err, err2)
	}
	// banning a Stratum-0 router removes it from the partition roster immediately.
	if err := st2.SetNodeBanned(ctx, r1PID.String(), true); err != nil {
		t.Fatal(err)
	}
	// Spoofed/invalid hardware_evidence on /enclave/restore-reseed MUST fail closed with 403.
	if recBadHW := postReseed(t, mux2, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw:     bytes.Repeat([]byte{0x77}, 32),
		Vmgenid:          vmgen1,
		OldPeerId:        nodePID.String(),
		EntropyEpoch:     6,
		HardwareEvidence: &api.HardwareEvidence{BindingNonce: bytes.Repeat([]byte{0x01}, 32)},
	}, nil); recBadHW.Code != http.StatusForbidden {
		t.Fatalf("restore reseed with invalid hardware_evidence = %d, want 403", recBadHW.Code)
	}

	// Partition reseed enforces PolicyRole.MinHwTier against enrolled hardware posture.
	if err := st2.SaveMeshPolicy(ctx, []*api.PolicyRole{{
		Name:                   api.RoleNode,
		PartitionReseedAllowed: true,
		MinHwTier:              api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
	}}, []*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}}); err != nil {
		t.Fatal(err)
	}
	if recLowHW := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: bytes.Repeat([]byte{0x88}, 32), Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 6,
	}, map[string]string{api.HeaderPartitionSubEpochCert: base64.RawURLEncoding.EncodeToString(certRaw)}); recLowHW.Code != http.StatusForbidden {
		t.Fatalf("partition reseed with software-only node under Tier-1 role floor = %d, want 403", recLowHW.Code)
	}

	nonce6 := bytes.Repeat([]byte{0x66}, 32)
	if recBanned := postReseed(t, mux2, api.PartitionReseedPath, true, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce6, Vmgenid: vmgen1, OldPeerId: nodePID.String(), EntropyEpoch: 5,
	}, map[string]string{api.HeaderPartitionSubEpochCert: base64.RawURLEncoding.EncodeToString(certRaw)}); recBanned.Code != http.StatusForbidden {
		t.Fatalf("partition reseed with banned Stratum-0 cosigner = %d, want 403", recBanned.Code)
	}
}

func TestHandleRestoreReseedConcurrencyAndPolicyRegressions(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cp.db")
	st, err := storage.NewSQLStore("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	now := time.Now()
	vmgen := bytes.Repeat([]byte{0xdd}, 16)

	// 20 concurrent RecordRestoreReseed calls for the same
	// (peerID, epoch, vmgenid) with distinct nonces -> exactly 1 non-clone, 19 clones.
	const workers = 20
	var (
		wg         sync.WaitGroup
		nonClones  atomic.Int32
		clones     atomic.Int32
		recordErrs atomic.Int32
		startGate  = make(chan struct{})
	)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			nonce := sha256.Sum256([]byte("concurrent-nonce-" + strconv.Itoa(idx)))
			<-startGate
			cd, _, rErr := st.RecordRestoreReseed(ctx, "12D3KooWConcurrentPeer", 0, vmgen, nonce[:], now)
			if rErr != nil {
				recordErrs.Add(1)
				return
			}
			if cd {
				clones.Add(1)
			} else {
				nonClones.Add(1)
			}
		}(i)
	}
	close(startGate)
	wg.Wait()
	if recordErrs.Load() != 0 || nonClones.Load() != 1 || clones.Load() != workers-1 {
		t.Fatalf("concurrent RecordRestoreReseed: nonClones=%d clones=%d errs=%d, want 1/%d/0",
			nonClones.Load(), clones.Load(), recordErrs.Load(), workers-1)
	}

	// Set up server and verify Init() populates directory_epoch_state.
	srvOpts := Options{
		DriverName:     "sqlite",
		DataSourceName: dbPath,
		QuorumEpoch:    3,
	}
	if !fipsmode.Active() {
		srvOpts.PartitionMaxHorizon = 30 * time.Minute
		srvOpts.PartitionMinStratum0 = 1
		srvOpts.PartitionMinDomains = 1
	}
	srv, err := NewServer(srvOpts, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Init(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	if epState, eErr := st.GetDirectoryEpochState(ctx); eErr != nil || epState == nil || epState.QuorumEpoch != 3 {
		t.Fatalf("directory_epoch_state after Init = %+v (err=%v), want epoch 3", epState, eErr)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	cpPriv, cpPub, err := st.GetCurrentKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = cpPub
	nodePriv, nodePub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePID, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, _ := crypto.MarshalPublicKey(nodePub)
	biscuitRaw, err := identity.MintBootstrapBiscuitToken(cpPriv, nodePID, api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID: nodePID.String(), PublicKey: pubRaw, Biscuit: biscuitRaw, Role: api.RoleNode,
		EnrollmentType: "BOOTSTRAP", EnrolledAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// exhausting s.limiter (shared with /enroll) must NOT starve admitted restore-reseed.
	for srv.limiter.Allow() {
	}

	// malformed protobuf signed request returns 400 and does NOT consume reseedReplaySeen.
	badBody := []byte{0xff, 0xff, 0xff}
	badTS := time.Now().UnixMilli() + reseedTestTSOffset.Add(1)
	badSig, err := nodePriv.Sign(api.RestoreReseedChallenge(nodePID.String(), badTS, sha256.Sum256(badBody)))
	if err != nil {
		t.Fatal(err)
	}
	badHTTP := httptest.NewRequest(http.MethodPost, api.RestoreReseedPath, bytes.NewReader(badBody))
	badHTTP.Header.Set("Content-Type", "application/x-protobuf")
	badHTTP.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
	badHTTP.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(badTS, 10))
	badHTTP.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(badSig))
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badHTTP)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("malformed protobuf = %d, want 400", badRec.Code)
	}
	srv.reseedReplayMu.Lock()
	cacheLenAfterBad := len(srv.reseedReplaySeen)
	srv.reseedReplayMu.Unlock()
	if cacheLenAfterBad != 0 {
		t.Fatalf("malformed request consumed %d replay cache slots, want 0", cacheLenAfterBad)
	}

	// Tampered body rejected (401) without burning slot;
	// genuine request succeeds (200) despite drained s.limiter; exact replay returns 401.
	nonce := bytes.Repeat([]byte{0x91}, 32)
	body, err := proto.Marshal(&api.RestoreReseedRequest{
		CloneNonceHw: nonce, Vmgenid: vmgen, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UnixMilli() + reseedTestTSOffset.Add(1)
	sig, err := nodePriv.Sign(api.RestoreReseedChallenge(nodePID.String(), ts, sha256.Sum256(body)))
	if err != nil {
		t.Fatal(err)
	}
	sendRaw := func(path string, payload []byte, extra map[string]string) int {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/x-protobuf")
		r.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
		r.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
		r.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-1] ^= 0x01
	if code := sendRaw(api.RestoreReseedPath, tampered, nil); code != http.StatusUnauthorized {
		t.Fatalf("tampered body = %d, want 401", code)
	}
	if code := sendRaw(api.RestoreReseedPath, body, nil); code != http.StatusOK {
		t.Fatalf("valid reseed after drained s.limiter & tampered body = %d, want 200", code)
	}
	if code := sendRaw(api.RestoreReseedPath, body, nil); code != http.StatusUnauthorized {
		t.Fatalf("exact replay = %d, want 401", code)
	}
	// Tampered partition header with mismatched challenge signature returns 401 (or 403 in FIPS mode).
	partitionTS := time.Now().UnixMilli() + reseedTestTSOffset.Add(1)
	origHdr := base64.RawURLEncoding.EncodeToString([]byte("orig-cert"))
	tamperedHdr := base64.RawURLEncoding.EncodeToString([]byte("evil-cert"))
	partitionSig, err := nodePriv.Sign(api.PartitionReseedChallenge(nodePID.String(), partitionTS, sha256.Sum256(body), api.CanonicalPartitionHeaderDigest([]string{origHdr})))
	if err != nil {
		t.Fatal(err)
	}
	partitionReq := httptest.NewRequest(http.MethodPost, api.PartitionReseedPath, bytes.NewReader(body))
	partitionReq.Header.Set("Content-Type", "application/x-protobuf")
	partitionReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(biscuitRaw))
	partitionReq.Header.Set(api.HeaderPartitionSubEpochCert, tamperedHdr)
	partitionReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(partitionTS, 10))
	partitionReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(partitionSig))
	partitionRec := httptest.NewRecorder()
	mux.ServeHTTP(partitionRec, partitionReq)
	wantPartitionCode := http.StatusUnauthorized
	if fipsmode.Active() {
		wantPartitionCode = http.StatusForbidden
	}
	if partitionRec.Code != wantPartitionCode {
		t.Fatalf("tampered partition header = %d, want %d", partitionRec.Code, wantPartitionCode)
	}

	// replay-cache capacity strictly exceeds max globally admitted requests
	// across 2 * challengeMaxAge, and 429-rejected duplicate nonces release their slots.
	maxWindowAdmissions := reseedGlobalRateLimit*int((2*challengeMaxAge)/time.Second) + reseedGlobalBurst
	if maxReseedReplayCacheEntries <= maxWindowAdmissions {
		t.Fatalf("maxReseedReplayCacheEntries=%d must exceed global window admissions=%d", maxReseedReplayCacheEntries, maxWindowAdmissions)
	}
	for i := 0; i < 3; i++ {
		if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
			CloneNonceHw: nonce, Vmgenid: vmgen, OldPeerId: nodePID.String(), EntropyEpoch: 0,
		}, nil); rec.Code != http.StatusOK {
			t.Fatalf("dup setup %d = %d, want 200", i, rec.Code)
		}
	}
	srv.reseedReplayMu.Lock()
	before429 := len(srv.reseedReplaySeen)
	srv.reseedReplayMu.Unlock()
	if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: nonce, Vmgenid: vmgen, OldPeerId: nodePID.String(), EntropyEpoch: 0,
	}, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("5th duplicate nonce = %d, want 429", rec.Code)
	}
	srv.reseedReplayMu.Lock()
	after429 := len(srv.reseedReplaySeen)
	srv.reseedReplayMu.Unlock()
	if after429 != before429 {
		t.Fatalf("429-rejected request leaked replay cache slot: %d -> %d", before429, after429)
	}
	// saturated replay cache returns 503 (not bogus 401) and lazy-sweeps
	// expired entries before rejecting once at capacity.
	var expiredKey [sha256.Size]byte
	srv.reseedReplayMu.Lock()
	futureExp := time.Now().Add(time.Hour)
	for i := 0; len(srv.reseedReplaySeen) < maxReseedReplayCacheEntries; i++ {
		k := sha256.Sum256([]byte("fill-" + strconv.Itoa(i)))
		srv.reseedReplaySeen[k] = futureExp
		expiredKey = k
	}
	srv.reseedReplayMu.Unlock()
	freshNonce := bytes.Repeat([]byte{0x92}, 32)
	if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: freshNonce, Vmgenid: vmgen, OldPeerId: nodePID.String(), EntropyEpoch: 1,
	}, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("full replay cache = %d, want 503", rec.Code)
	}
	srv.reseedReplayMu.Lock()
	srv.reseedReplaySeen[expiredKey] = time.Now().Add(-time.Second)
	srv.reseedReplayMu.Unlock()
	if rec := postReseed(t, mux, api.RestoreReseedPath, false, nodePriv, nodePID, biscuitRaw, &api.RestoreReseedRequest{
		CloneNonceHw: freshNonce, Vmgenid: vmgen, OldPeerId: nodePID.String(), EntropyEpoch: 1,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("full replay cache after expiring 1 entry = %d, want 200", rec.Code)
	}
}
