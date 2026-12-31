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
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/frost"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memOnlyOIDCSigner struct {
	key *ecdsa.PrivateKey
}

func newMemOnlyOIDCSigner(t testing.TB) *memOnlyOIDCSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &memOnlyOIDCSigner{key: k}
}

func (m *memOnlyOIDCSigner) SignJWT(_ context.Context, claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = "mem-es256-1"
	return tok.SignedString(m.key)
}

func (m *memOnlyOIDCSigner) JWKS(context.Context) (*JSONWebKeySet, error) {
	return &JSONWebKeySet{}, nil
}

type faultyROASTParticipant struct {
	inner       frost.Participant
	corrupt     bool
	wiped       bool
	waitCommit  <-chan struct{}
	onSignStart func()
}

func (f *faultyROASTParticipant) ID() frost.Identifier { return f.inner.ID() }

func (f *faultyROASTParticipant) Commit(ctx context.Context) (frost.SigningCommitments, [16]byte, error) {
	if f.waitCommit != nil {
		select {
		case <-f.waitCommit:
		case <-ctx.Done():
			return frost.SigningCommitments{}, [16]byte{}, ctx.Err()
		}
	}
	if f.wiped {
		<-ctx.Done()
		return frost.SigningCommitments{}, [16]byte{}, ctx.Err()
	}
	return f.inner.Commit(ctx)
}

func (f *faultyROASTParticipant) Sign(ctx context.Context, tok [16]byte, comms []frost.SigningCommitments, msg []byte) (frost.SignatureShare, error) {
	if f.onSignStart != nil {
		f.onSignStart()
	}
	if f.wiped {
		<-ctx.Done()
		return frost.SignatureShare{}, ctx.Err()
	}
	sh, err := f.inner.Sign(ctx, tok, comms, msg)
	if err != nil {
		return sh, err
	}
	if f.corrupt {
		sh.Share[0] ^= 0x01
	}
	return sh, nil
}

type recordedEvent struct {
	eventType api.MeshEvent_Type
	peerID    string
	payload   []byte
}

type capturingMeshAdapter struct {
	NopMeshAdapter
	mu     sync.Mutex
	events []recordedEvent
}

func (c *capturingMeshAdapter) PublishEvent(_ context.Context, eventType api.MeshEvent_Type, peerID string, payload []byte) error {
	c.mu.Lock()
	c.events = append(c.events, recordedEvent{
		eventType: eventType,
		peerID:    peerID,
		payload:   slices.Clone(payload),
	})
	c.mu.Unlock()
	return nil
}

func (c *capturingMeshAdapter) snapshot() []recordedEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

func compressP256(t testing.TB, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	_, raw, err := encodeSigningPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signP256DER(t testing.TB, priv *ecdsa.PrivateKey, msg []byte, forceHighS bool) []byte {
	t.Helper()
	sum := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	order := elliptic.P256().Params().N
	half := new(big.Int).Rsh(order, 1)
	if s.Cmp(half) > 0 {
		s = new(big.Int).Sub(order, s)
	}
	if forceHighS {
		s = new(big.Int).Sub(order, s)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{R: r, S: s})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func makeWebAuthnApproval(t testing.TB, adminID string, priv *ecdsa.PrivateKey, rpID string, digest [32]byte, flags byte, typ, origin string, forceHighS bool) *api.WebAuthnAdminApproval {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = flags
	binary.BigEndian.PutUint32(authData[33:37], 1)

	cdBytes, err := json.Marshal(fido2ClientData{
		Type:      typ,
		Challenge: base64.RawURLEncoding.EncodeToString(digest[:]),
		Origin:    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdBytes)
	signed := append(slices.Clone(authData), cdHash[:]...)
	return &api.WebAuthnAdminApproval{
		AdminId:           adminID,
		AuthenticatorData: authData,
		ClientDataJson:    cdBytes,
		Signature:         signP256DER(t, priv, signed, forceHighS),
	}
}

func makeFROSTCoordinator(t testing.TB, tMin, nMax int, corruptID, wipedID frost.Identifier) (*frost.Coordinator, *frost.PublicKeyPackage) {
	t.Helper()
	kps, pub, err := frost.TrustedDealerKeygen(tMin, nMax, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]frost.Participant, 0, nMax)
	var corruptSigned chan struct{}
	var closeOnce sync.Once
	var gateHonestID frost.Identifier
	if corruptID != 0 {
		corruptSigned = make(chan struct{})
		for i := nMax; i >= 1; i-- {
			cand := frost.Identifier(i)
			if cand != corruptID && cand != wipedID {
				gateHonestID = cand
				break
			}
		}
	}
	for i := 1; i <= nMax; i++ {
		id := frost.Identifier(i)
		s, err := frost.NewSigner(kps[id], &frost.SimulatedHWCounter{})
		if err != nil {
			t.Fatal(err)
		}
		var p frost.Participant = frost.LocalParticipant{Signer: s}
		switch id {
		case corruptID:
			p = &faultyROASTParticipant{
				inner:       p,
				corrupt:     true,
				onSignStart: func() { closeOnce.Do(func() { close(corruptSigned) }) },
			}
		case wipedID:
			p = &faultyROASTParticipant{inner: p, wiped: true}
		case gateHonestID:
			if corruptSigned != nil {
				p = &faultyROASTParticipant{inner: p, waitCommit: corruptSigned}
			}
		}
		parts = append(parts, p)
	}
	coord, err := frost.NewCoordinator(pub, parts)
	if err != nil {
		t.Fatal(err)
	}
	return coord, pub
}

func encodeBundleHeader(t testing.TB, b *api.AdminApprovalBundle) string {
	t.Helper()
	raw, err := proto.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestBFTControlPlaneAndTier1FastCells(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	const rpID = "mesh.example.com"

	// Mixed-fault Tier-0 quorum: f=1 Byzantine (id=1) + w=1 wiped (id=2) => t=4, n=6.
	tier0Coord, tier0Pub := makeFROSTCoordinator(t, 4, 6, 1, 2)
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Tier-1 fast cell: 2-of-3 ROAST+FROST.
	tier1Coord, tier1Pub := makeFROSTCoordinator(t, 2, 3, 0, 0)
	tier1ID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	tier1Cert := &api.IntermediateIssuerCert{
		KeyId:     tier1ID,
		Algorithm: "ed25519",
		PublicKey: tier1Pub.GroupPublicKey(),
		Scope: &api.IssuerScopeConstraints{
			AllowedRoles:         []string{api.RoleNode, "worker"},
			MaxTokenTtl:          durationpb.New(15 * time.Minute),
			MaxAssuredHwTier:     api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			AllowedLabelPatterns: []string{"env=prod"},
			AllowedHwCapsMask:    1 << 0,
		},
		NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:    timestamppb.New(now.Add(24 * time.Hour)),
	}
	if err := api.SignIntermediateIssuerCert(tier1Cert, tier0ID, tier0Coord); err != nil {
		t.Fatalf("SignIntermediateIssuerCert: %v", err)
	}

	// Verify mixed-fault attribution: replica 1 (corrupt) was identified and ejected.
	if !slices.Contains(tier0Coord.Culprits(), frost.Identifier(1)) {
		t.Fatalf("expected Byzantine replica 1 in culprits, got %v", tier0Coord.Culprits())
	}

	oidcSigner := newMemOnlyOIDCSigner(t)
	if fipsmode.Active() {
		// In strict FIPS 140-3 mode, software FROST(Ed25519) BFT threshold
		// signing MUST fail closed because it executes custom curve math outside
		// Go's validated FIPS cryptographic module.
		if _, err := NewBFTRootSigner(BFTRootSignerConfig{
			Tier0:          tier0Coord,
			Tier0KeyID:     tier0ID,
			Tier0NotBefore: now.Add(-time.Hour),
			Tier0ExpiresAt: now.Add(30 * 24 * time.Hour),
			Tier1:          tier1Coord,
			Tier1Cert:      tier1Cert,
			OIDCSigner:     oidcSigner,
		}); err == nil {
			t.Fatal("NewBFTRootSigner MUST fail closed when FIPS 140-3 mode is active")
		}
		fipsBFTOpts := &Options{
			DriverName:          "sqlite",
			DataSourceName:      ":memory:",
			RequireBFTThreshold: true,
			FIPS:                true,
		}
		fipsBFTOpts.Default()
		if err := fipsBFTOpts.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("Options.Validate MUST reject RequireBFTThreshold in FIPS 140-3 mode, got %v", err)
		}
		return
	}
	// Also verify FIPS config rejection unconditionally in standard builds.
	fipsBFTOpts := &Options{
		DriverName:          "sqlite",
		DataSourceName:      ":memory:",
		RequireBFTThreshold: true,
		FIPS:                true,
	}
	fipsBFTOpts.Default()
	if err := fipsBFTOpts.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
		t.Fatalf("Options.Validate MUST reject RequireBFTThreshold when FIPS=true, got %v", err)
	}
	bftSigner, err := NewBFTRootSigner(BFTRootSignerConfig{
		Tier0:          tier0Coord,
		Tier0KeyID:     tier0ID,
		Tier0NotBefore: now.Add(-time.Hour),
		Tier0ExpiresAt: now.Add(30 * 24 * time.Hour),
		Tier1:          tier1Coord,
		Tier1Cert:      tier1Cert,
		OIDCSigner:     oidcSigner,
	})
	if err != nil {
		t.Fatalf("NewBFTRootSigner: %v", err)
	}

	// Verify Options.Validate rejects RequireBFTThreshold when FIPS: true is requested programmatically.
	if err := (&Options{
		DriverName:             "sqlite",
		DataSourceName:         ":memory:",
		NodeRetention:          DefaultNodeRetention,
		EphemeralNodeRetention: DefaultEphemeralNodeRetention,
		DHTReplication:         api.DefaultDHTReplication,
		DHTReprovideInterval:   api.DefaultReprovideInterval,
		RequireBFTThreshold:    true,
		FIPS:                   true,
		RootSigner:             bftSigner,
	}).Validate(); err == nil {
		t.Fatal("Options.Validate MUST reject FIPS: true combined with RequireBFTThreshold")
	}

	// 2-of-3 WebAuthn hardware admin keys.
	adminKeys := make([]*ecdsa.PrivateKey, 3)
	adminIDs := []string{"admin-alice", "admin-bob", "admin-carol"}
	admins := make([]GenesisAdmin, 3)
	for i := range 3 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		adminKeys[i] = k
		admins[i] = GenesisAdmin{
			AdminID:       adminIDs[i],
			PublicKey:     compressP256(t, &k.PublicKey),
			AllowedOrigin: "https://mesh.example.com",
		}
	}
	manifest := &GenesisManifest{
		MeshID:              "bft-mesh-test",
		RPID:                rpID,
		RequireBFTThreshold: true,
		QuorumN:             6,
		QuorumT:             4,
		QuorumF:             1,
		QuorumW:             1,
		RootKeys:            []GenesisRootKey{{RootKeyID: tier0ID, Algorithm: "ed25519", PublicKey: tier0Pub.GroupPublicKey()}},
		AdminThreshold:      2,
		Admins:              admins,
	}
	if d, err := manifest.ManifestSHA256(); err != nil || d == ([32]byte{}) {
		t.Fatalf("ManifestSHA256 failed: %x, %v", d, err)
	}

	newMemStore := func(t *testing.T) *storage.SQLStore {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "cp.db")
		st, err := storage.NewSQLStore("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}

	// 1. BFT threshold startup refusal checks.
	t.Run("bft threshold startup refusals", func(t *testing.T) {
		st := newMemStore(t)
		baseOpts := func() Options {
			return Options{
				DriverName:          "sqlite",
				DataSourceName:      ":memory:",
				RequireBFTThreshold: true,
				RootSigner:          bftSigner,
				GenesisManifest:     manifest,
				QuorumEpoch:         1,
			}
		}
		cases := []struct {
			name   string
			mutate func(*Options)
		}{
			{"admin token forbidden", func(o *Options) { o.AdminToken = "static-secret" }},
			{"signing key path forbidden", func(o *Options) { o.SigningKeyPath = "/tmp/fake.pem" }},
			{"nil root signer", func(o *Options) { o.RootSigner = nil }},
			{"local-dev signer rejected", func(o *Options) { o.RootSigner = NewLocalRootSigner(st) }},
			{"invalid mixed-fault quorum", func(o *Options) {
				bad := *manifest
				bad.QuorumN = 5
				o.GenesisManifest = &bad
			}},
			{"unpinned tier0 root key", func(o *Options) {
				otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
				bad := *manifest
				bad.RootKeys = []GenesisRootKey{{RootKeyID: tier0ID, Algorithm: "ed25519", PublicKey: otherPub}}
				o.GenesisManifest = &bad
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				o := baseOpts()
				tc.mutate(&o)
				if _, err := NewServer(o, st); err == nil {
					t.Fatalf("expected NewServer to fail for %s", tc.name)
				}
			})
		}
	})

	// 2. Boot BFT threshold server and verify ZERO private keys in SQLStore.
	st := newMemStore(t)
	srv, err := NewServer(Options{
		DriverName:          "sqlite",
		DataSourceName:      ":memory:",
		RequireBFTThreshold: true,
		RootSigner:          bftSigner,
		GenesisManifest:     manifest,
		QuorumEpoch:         1,
	}, st)
	if err != nil {
		t.Fatalf("NewServer(BFT threshold): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	meshCap := &capturingMeshAdapter{}
	srv.SetMeshAdapter(meshCap)
	if err := srv.Init(); err != nil {
		t.Fatalf("Server.Init(BFT threshold): %v", err)
	}

	if _, _, err := st.GetCurrentKey(ctx); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for SQL signing keys in BFT threshold mode, got %v", err)
	}
	if valid, err := st.GetAllValidKeys(ctx); err != nil || len(valid) != 0 {
		t.Fatalf("expected 0 SQL Ed25519 keys in BFT threshold, got %d (err=%v)", len(valid), err)
	}
	if esKeys, err := st.GetAllValidOIDCKeys(ctx); err != nil || len(esKeys) != 0 {
		t.Fatalf("expected 0 SQL ES256 keys in BFT threshold, got %d (err=%v)", len(esKeys), err)
	}

	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	trustedTier0 := map[uint32]stdcrypto.PublicKey{tier0ID: tier0Pub.GroupPublicKey()}

	// Enroll a valid workload node (signed by Tier-1 cell) so we can hit GET /policies.
	nodePriv, nodePub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePubRaw, err := crypto.MarshalPublicKey(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	nodePID, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	hwDigest := sha256.Sum256([]byte("enclave-hw-key"))
	tupleDigest := sha256.Sum256([]byte("enclave-tuple"))
	nodeHW := &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		Family:      "sev-snp",
		CapMask:     1 << 0,
		HWKeyHash:   hwDigest[:],
		TupleDigest: tupleDigest[:],
		AttestedAt:  now,
	}
	wlSigner, wlKID, err := srv.signerForMintRequest(ctx, []string{api.RoleNode, "worker"}, nodeHW, nil, map[string]string{"env": "prod"}, nil, nil, nil)
	if err != nil || wlKID == nil || *wlKID != tier1ID {
		t.Fatalf("expected Tier-1 signer 0x%08x for workload, got %v (err=%v)", tier1ID, wlKID, err)
	}
	wlBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(wlSigner, wlKID, nodePID, api.RoleNode, now.Add(10*time.Minute), nil, map[string]string{"env": "prod"}, nodeHW)
	if err != nil {
		t.Fatalf("mint workload biscuit: %v", err)
	}
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         nodePID.String(),
		PublicKey:      nodePubRaw,
		Biscuit:        wlBiscuit,
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
		Labels:         map[string]string{"env": "prod"},
		EnrolledAt:     now,
		HWTier:         nodeHW.Tier,
		HWFamily:       nodeHW.Family,
	}); err != nil {
		t.Fatal(err)
	}

	// Verify privileged roles route strictly to Tier-0 (never Tier-1).
	for _, privRole := range []string{api.RoleRouter, api.RoleControlPlane, api.RoleAuditor, api.RoleAdmin, "Mesh:Role:Router"} {
		_, gotKID, err := srv.signerForMintRequest(ctx, []string{privRole}, nodeHW, nil, nil, nil, nil, nil)
		if err != nil || gotKID == nil || *gotKID != tier0ID {
			t.Fatalf("role %s routed to %v, want Tier-0 0x%08x (err=%v)", privRole, gotKID, tier0ID, err)
		}
	}
	// Tier-1 split-enclave hardware posture (subject or delegated actor) and
	// out-of-scope labels/roles also route strictly to Tier-0.
	tier1HW := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE, Family: "sev-snp", AttestedAt: now}
	if _, gotKID, err := srv.signerForMintRequest(ctx, []string{api.RoleNode}, tier1HW, nil, nil, nil, nil, nil); err != nil || gotKID == nil || *gotKID != tier0ID {
		t.Fatalf("Tier-1 split-enclave subject routed to %v, want Tier-0 0x%08x", gotKID, tier0ID)
	}
	if _, gotKID, err := srv.signerForMintRequest(ctx, []string{api.RoleNode}, nodeHW, tier1HW, nil, nil, nil, nil); err != nil || gotKID == nil || *gotKID != tier0ID {
		t.Fatalf("Tier-1 split-enclave actor routed to %v, want Tier-0 0x%08x", gotKID, tier0ID)
	}
	if _, gotKID, err := srv.signerForMintRequest(ctx, []string{api.RoleNode}, nodeHW, nil, map[string]string{"env": "staging"}, nil, nil, nil); err != nil || gotKID == nil || *gotKID != tier0ID {
		t.Fatalf("out-of-scope label routed to %v, want Tier-0 0x%08x", gotKID, tier0ID)
	}

	// 3. mixed-fault BFT f=1 Byzantine + w=1 wipe fault tolerance on /keys, /info, /revocations, /policies.
	t.Run("signed control-plane endpoints under f=1 w=1 faults", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/keys", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /keys = %d: %s", rec.Code, rec.Body.String())
		}
		var keysResp api.KeysResponse
		if err := proto.Unmarshal(rec.Body.Bytes(), &keysResp); err != nil {
			t.Fatal(err)
		}
		if err := api.VerifyKeysResponseV2(&keysResp, trustedTier0, time.Now()); err != nil {
			t.Fatalf("VerifyKeysResponseV2: %v", err)
		}
		if len(keysResp.IntermediateCerts) != 1 || keysResp.IntermediateCerts[0].KeyId != tier1ID {
			t.Fatalf("expected 1 active Tier-1 cert, got %d", len(keysResp.IntermediateCerts))
		}

		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/info", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /info = %d: %s", rec.Code, rec.Body.String())
		}
		var infoResp api.ControlPlaneInfoResponse
		if err := proto.Unmarshal(rec.Body.Bytes(), &infoResp); err != nil {
			t.Fatal(err)
		}
		if infoResp.GetSigningKeyId() != tier0ID {
			t.Fatalf("/info signing_key_id = 0x%08x, want 0x%08x", infoResp.GetSigningKeyId(), tier0ID)
		}
		if err := api.VerifyControlPlaneInfo(&infoResp, nil, trustedTier0, time.Now()); err != nil {
			t.Fatalf("VerifyControlPlaneInfo: %v", err)
		}

		revReq := httptest.NewRequest(http.MethodGet, "/revocations", nil)
		revTS := time.Now().UnixMilli()
		revSig, err := nodePriv.Sign(api.RevocationsChallenge(nodePID.String(), revTS))
		if err != nil {
			t.Fatal(err)
		}
		revReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(wlBiscuit))
		revReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(revTS, 10))
		revReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(revSig))
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, revReq)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /revocations = %d: %s", rec.Code, rec.Body.String())
		}
		var revResp api.RevocationsResponse
		if err := proto.Unmarshal(rec.Body.Bytes(), &revResp); err != nil {
			t.Fatal(err)
		}
		if revResp.GetSigningKeyId() != tier0ID {
			t.Fatalf("/revocations signing_key_id = 0x%08x, want 0x%08x", revResp.GetSigningKeyId(), tier0ID)
		}
		if err := api.VerifyRevocationsResponse(&revResp, nil, trustedTier0, time.Now()); err != nil {
			t.Fatalf("VerifyRevocationsResponse: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/policies", nil)
		ts := time.Now().UnixMilli()
		sig, err := nodePriv.Sign(api.PoliciesChallenge(nodePID.String(), ts))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(wlBiscuit))
		req.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /policies = %d: %s", rec.Code, rec.Body.String())
		}
		var polResp api.PolicyConfigGetResponse
		if err := proto.Unmarshal(rec.Body.Bytes(), &polResp); err != nil {
			t.Fatal(err)
		}
		if polResp.GetSigningKeyId() != tier0ID || polResp.GetPolicyEpoch() != 1 {
			t.Fatalf("/policies signing_key_id=0x%08x epoch=%d, want 0x%08x epoch=1", polResp.GetSigningKeyId(), polResp.GetPolicyEpoch(), tier0ID)
		}
		if err := api.VerifyPolicyResponse(&polResp, nil, trustedTier0, time.Now()); err != nil {
			t.Fatalf("VerifyPolicyResponse: %v", err)
		}
	})

	// 4. 2-of-3 WebAuthn P-256 UP+UV AdminApprovalBundle on POST /policies & unban.
	t.Run("2-of-3 webauthn admin quorum", func(t *testing.T) {
		policy := &api.PolicyConfig{
			Roles: []*api.PolicyRole{{Name: "worker", AllowedServices: []string{"mcp://alpha"}}},
		}
		canonicalPolicy, err := proto.MarshalOptions{Deterministic: true}.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		exp := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Millisecond)
		digest := AdminActionDigest(manifest.MeshID, AdminActionPolicyUpdate, 1, canonicalPolicy, exp)
		goodA := makeWebAuthnApproval(t, "admin-alice", adminKeys[0], rpID, digest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false)
		goodB := makeWebAuthnApproval(t, "admin-bob", adminKeys[1], rpID, digest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false)

		postPolicy := func(hdr string) int {
			r := httptest.NewRequest(http.MethodPost, "/policies", bytes.NewReader(canonicalPolicy))
			r.Header.Set("Content-Type", "application/x-protobuf")
			if hdr != "" {
				r.Header.Set(api.HeaderAdminApprovalBundle, hdr)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, r)
			return rec.Code
		}
		if code := postPolicy(""); code != http.StatusUnauthorized {
			t.Fatalf("missing approval header = %d, want 401", code)
		}
		// 1-of-3 rejected.
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA},
		})); code != http.StatusForbidden {
			t.Fatalf("1-of-3 approval = %d, want 403", code)
		}
		// Duplicate admin rejected.
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA, goodA},
		})); code != http.StatusForbidden {
			t.Fatalf("duplicate admin = %d, want 403", code)
		}
		// Missing UV rejected.
		noUV := makeWebAuthnApproval(t, "admin-bob", adminKeys[1], rpID, digest, fido2FlagUP, "webauthn.get", "https://mesh.example.com", false)
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA, noUV},
		})); code != http.StatusForbidden {
			t.Fatalf("missing UV = %d, want 403", code)
		}
		// High-S signature rejected.
		highS := makeWebAuthnApproval(t, "admin-bob", adminKeys[1], rpID, digest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", true)
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA, highS},
		})); code != http.StatusForbidden {
			t.Fatalf("high-S signature = %d, want 403", code)
		}
		// Wrong RP ID rejected.
		wrongRP := makeWebAuthnApproval(t, "admin-bob", adminKeys[1], "evil.example", digest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false)
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA, wrongRP},
		})); code != http.StatusForbidden {
			t.Fatalf("wrong rpIdHash = %d, want 403", code)
		}
		// TTL > 15m rejected.
		farExp := time.Now().Add(30 * time.Minute).UTC()
		farDigest := AdminActionDigest(manifest.MeshID, AdminActionPolicyUpdate, 1, canonicalPolicy, farExp)
		if code := postPolicy(encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: farDigest[:], ExpireTime: timestamppb.New(farExp),
			Approvals: []*api.WebAuthnAdminApproval{
				makeWebAuthnApproval(t, "admin-alice", adminKeys[0], rpID, farDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
				makeWebAuthnApproval(t, "admin-bob", adminKeys[1], rpID, farDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
			},
		})); code != http.StatusForbidden {
			t.Fatalf("TTL > 15m = %d, want 403", code)
		}
		// Valid 2-of-3 succeeds once and increments policy_epoch to 2.
		goodHdr := encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: digest[:], ExpireTime: timestamppb.New(exp), Approvals: []*api.WebAuthnAdminApproval{goodA, goodB},
		})
		if code := postPolicy(goodHdr); code != http.StatusOK {
			t.Fatalf("valid 2-of-3 POST /policies = %d, want 200", code)
		}
		if got, err := srv.currentPolicyEpoch(ctx); err != nil || got != 2 {
			t.Fatalf("policy_epoch = %d (err=%v), want 2", got, err)
		}
		// Replay of consumed bundle rejected.
		if code := postPolicy(goodHdr); code != http.StatusForbidden {
			t.Fatalf("replayed 2-of-3 POST /policies = %d, want 403", code)
		}

		// Ban then unban via 2-of-3 WebAuthn quorum.
		enrolled, err := st.GetNode(ctx, nodePID.String())
		if err != nil {
			t.Fatal(err)
		}
		if err := SetNodeBan(ctx, st, enrolled, true); err != nil {
			t.Fatal(err)
		}
		uExp := time.Now().Add(5 * time.Minute).UTC()
		uDigest := AdminActionDigest(manifest.MeshID, AdminActionNodeUnban, 0, []byte(nodePID.String()), uExp)
		uHdr := encodeBundleHeader(t, &api.AdminApprovalBundle{
			ActionDigest: uDigest[:], ExpireTime: timestamppb.New(uExp),
			Approvals: []*api.WebAuthnAdminApproval{
				makeWebAuthnApproval(t, "admin-alice", adminKeys[0], rpID, uDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
				makeWebAuthnApproval(t, "admin-carol", adminKeys[2], rpID, uDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
			},
		})
		uReq := httptest.NewRequest(http.MethodPost, "/admin/nodes/"+nodePID.String()+"/unban", nil)
		uRec := httptest.NewRecorder()
		mux.ServeHTTP(uRec, uReq)
		if uRec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated unban = %d, want 401", uRec.Code)
		}
		uReq = httptest.NewRequest(http.MethodPost, "/admin/nodes/"+nodePID.String()+"/unban", nil)
		uReq.Header.Set(api.HeaderAdminApprovalBundle, uHdr)
		uRec = httptest.NewRecorder()
		mux.ServeHTTP(uRec, uReq)
		if uRec.Code != http.StatusNoContent {
			t.Fatalf("valid 2-of-3 unban = %d, want 204: %s", uRec.Code, uRec.Body.String())
		}
		// Replay of unban rejected.
		uReq = httptest.NewRequest(http.MethodPost, "/admin/nodes/"+nodePID.String()+"/unban", nil)
		uReq.Header.Set(api.HeaderAdminApprovalBundle, uHdr)
		uRec = httptest.NewRecorder()
		mux.ServeHTTP(uRec, uReq)
		if uRec.Code != http.StatusForbidden {
			t.Fatalf("replayed unban = %d, want 403", uRec.Code)
		}
	})

	// 5. 4/4 rogue Tier-1 forgeries rejected offline (0 RPCs) + instant revocation.
	t.Run("rogue tier1 forgeries rejected offline and instant revocation", func(t *testing.T) {
		revokedMap := map[uint32]bool{}
		opts := identity.ScopedVerifyOptions{
			TrustedTier0:           trustedTier0,
			IntermediateCerts:      map[uint32]*api.IntermediateIssuerCert{tier1ID: tier1Cert},
			IsIntermediateRevoked:  func(id uint32) bool { return revokedMap[id] },
			RequireStrictRootKeyID: true,
			Now:                    now,
		}
		// Honest workload biscuit passes offline.
		if _, _, kid, _, err := identity.VerifyBiscuitWithScope(wlBiscuit, nodePID, time.Second, opts); err != nil || kid == nil || *kid != tier1ID {
			t.Fatalf("honest workload biscuit failed offline verify: kid=%v err=%v", kid, err)
		}

		// Forgery 1: mesh:role:router.
		forgedRouter, err := identity.MintBootstrapBiscuitTokenWithSigner(tier1Coord, &tier1ID, nodePID, api.RoleRouter, now.Add(5*time.Minute), nil, nil, nodeHW)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(forgedRouter, nodePID, time.Second, opts); !errors.Is(err, identity.ErrTier1CeilingViolation) {
			t.Fatalf("forgery 1 (router role) = %v, want ErrTier1CeilingViolation", err)
		}

		// Forgery 2: 24h TTL exceeding 15m scope max_token_ttl.
		forgedTTL, err := identity.MintBootstrapBiscuitTokenWithSigner(tier1Coord, &tier1ID, nodePID, api.RoleNode, now.Add(24*time.Hour), nil, nil, nodeHW)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(forgedTTL, nodePID, time.Second, opts); !errors.Is(err, identity.ErrTier1CeilingViolation) {
			t.Fatalf("forgery 2 (24h TTL) = %v, want ErrTier1CeilingViolation", err)
		}

		// Forgery 3: HARDWARE_TIER_0_SILICON_INTERLOCK exceeding Tier-2 ceiling.
		forgedHW := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_0_SILICON_INTERLOCK, Family: "caliptra", CapMask: 1 << 0, HWKeyHash: hwDigest[:], TupleDigest: tupleDigest[:], AttestedAt: now}
		forgedTier0Tok, err := identity.MintBootstrapBiscuitTokenWithSigner(tier1Coord, &tier1ID, nodePID, api.RoleNode, now.Add(5*time.Minute), nil, nil, forgedHW)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(forgedTier0Tok, nodePID, time.Second, opts); !errors.Is(err, identity.ErrTier1CeilingViolation) {
			t.Fatalf("forgery 3 (hw_tier 0) = %v, want ErrTier1CeilingViolation", err)
		}

		// Forgery 4: Control-plane artifact (/info, /keys, /policies, MeshEvent) signed by Tier-1.
		forgedInfo := &api.ControlPlaneInfoResponse{SigningKeyId: tier1ID, SignTime: timestamppb.New(now)}
		if err := api.SignControlPlaneInfo(forgedInfo, tier1ID, tier1Coord, now); err == nil {
			t.Fatal("SignControlPlaneInfo must refuse Tier-1 signing_key_id")
		}
		if err := api.VerifyControlPlaneInfo(forgedInfo, nil, trustedTier0, now); err == nil {
			t.Fatal("VerifyControlPlaneInfo must reject Tier-1 signing_key_id")
		}
		forgedPol := &api.PolicyConfigGetResponse{SigningKeyId: tier1ID, SignTime: timestamppb.New(now)}
		if err := api.SignPolicyResponse(forgedPol, 2, tier1ID, tier1Coord, now); err == nil {
			t.Fatal("SignPolicyResponse must refuse Tier-1 signing_key_id")
		}
		if err := api.VerifyPolicyResponse(forgedPol, nil, trustedTier0, now); err == nil {
			t.Fatal("VerifyPolicyResponse must reject Tier-1 signing_key_id")
		}
		forgedEvt := &api.MeshEvent{Type: api.MeshEvent_KEY_ROTATION, SigningKeyId: tier1ID, EventTime: timestamppb.New(now)}
		if err := api.VerifyMeshEvent(forgedEvt, nil, trustedTier0, now, time.Minute); err == nil {
			t.Fatal("VerifyMeshEvent must reject Tier-1 signing_key_id")
		}

		// Canary trap (0x3) rejected immediately.
		canaryID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1CanaryTrap, 1, 1)
		cb := biscuit.NewBuilderWithSigner(tier1Coord, biscuit.WithRootKeyID(canaryID))
		if err := cb.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(now.Add(5 * time.Minute))}}}); err != nil {
			t.Fatal(err)
		}
		ct, err := cb.Build()
		if err != nil {
			t.Fatal(err)
		}
		craw, _ := ct.Serialize()
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(craw, "", time.Second, opts); !errors.Is(err, identity.ErrCanaryTrapToken) {
			t.Fatalf("canary trap = %v, want ErrCanaryTrapToken", err)
		}

		// Instant intermediate revocation.
		if err := srv.RevokeIntermediateKey(ctx, tier1ID, now.Add(24*time.Hour)); err != nil {
			t.Fatalf("RevokeIntermediateKey: %v", err)
		}
		evts := meshCap.snapshot()
		foundRev := false
		for _, e := range evts {
			if e.eventType == api.MeshEvent_INTERMEDIATE_REVOKED && len(e.payload) == 4 && binary.BigEndian.Uint32(e.payload) == tier1ID {
				foundRev = true
			}
		}
		if !foundRev {
			t.Fatalf("expected INTERMEDIATE_REVOKED event for 0x%08x, got %+v", tier1ID, evts)
		}
		if _, _, err := bftSigner.SignerFor(ctx, PurposeWorkloadBiscuit); err == nil {
			t.Fatal("expected revoked Tier-1 SignerFor(PurposeWorkloadBiscuit) to fail closed")
		}
		// Previously-valid workload biscuit is rejected on GET /policies immediately.
		req := httptest.NewRequest(http.MethodGet, "/policies", nil)
		ts := time.Now().UnixMilli()
		sig, _ := nodePriv.Sign(api.PoliciesChallenge(nodePID.String(), ts))
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(wlBiscuit))
		req.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked Tier-1 biscuit on GET /policies = %d, want 401", rec.Code)
		}
		// Offline verifier applying revoked_intermediate_key_ids rejects immediately.
		revokedMap[tier1ID] = true
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(wlBiscuit, nodePID, time.Second, opts); !errors.Is(err, identity.ErrIntermediateKeyRevoked) {
			t.Fatalf("revoked Tier-1 offline verify = %v, want ErrIntermediateKeyRevoked", err)
		}
		// GET /keys omits revoked cert and publishes tier1ID in revoked_intermediate_key_ids.
		kRec := httptest.NewRecorder()
		mux.ServeHTTP(kRec, httptest.NewRequest(http.MethodGet, "/keys", nil))
		var kr api.KeysResponse
		if err := proto.Unmarshal(kRec.Body.Bytes(), &kr); err != nil {
			t.Fatal(err)
		}
		if len(kr.IntermediateCerts) != 0 || !slices.Contains(kr.RevokedIntermediateKeyIds, tier1ID) {
			t.Fatalf("unexpected /keys after revocation: certs=%d revoked=%v", len(kr.IntermediateCerts), kr.RevokedIntermediateKeyIds)
		}
	})

	// 6. Durability, immutability, strict WebAuthn, and admin quorum regressions.
	t.Run("durability and admin quorum regressions", func(t *testing.T) {
		// Fresh BFT threshold server booted on the same SQLite store keeps
		// tier1ID revoked AND policy_epoch == 2 across restart.
		freshBFT, err := NewBFTRootSigner(BFTRootSignerConfig{
			Tier0:          tier0Coord,
			Tier0KeyID:     tier0ID,
			Tier0NotBefore: now.Add(-time.Hour),
			Tier0ExpiresAt: now.Add(30 * 24 * time.Hour),
			Tier1:          tier1Coord,
			Tier1Cert:      tier1Cert,
			OIDCSigner:     oidcSigner,
			DomainAttest:   &api.MultiDomainAttestationProof{QuorumEpoch: 999}, // Stale epoch must be omitted
		})
		if err != nil {
			t.Fatal(err)
		}
		mutManifest := manifest.Clone()
		restarted, err := NewServer(Options{
			DriverName:          "sqlite",
			DataSourceName:      ":memory:",
			RequireBFTThreshold: true,
			RootSigner:          freshBFT,
			GenesisManifest:     mutManifest,
			QuorumEpoch:         1,
		}, st)
		if err != nil {
			t.Fatalf("restart NewServer: %v", err)
		}
		t.Cleanup(func() { _ = restarted.Close() })
		// Mutating caller's manifest after NewServer must not affect server.
		mutManifest.AdminThreshold = 0
		mutManifest.RequireBFTThreshold = false
		if err := restarted.Init(); err != nil {
			t.Fatalf("restart Init: %v", err)
		}
		if ep, err := restarted.currentPolicyEpoch(ctx); err != nil || ep != 2 {
			t.Fatalf("policy_epoch after restart = %d (err=%v), want 2", ep, err)
		}
		rMux := http.NewServeMux()
		restarted.RegisterRoutes(rMux)
		kRec := httptest.NewRecorder()
		rMux.ServeHTTP(kRec, httptest.NewRequest(http.MethodGet, "/keys", nil))
		var kr api.KeysResponse
		if err := proto.Unmarshal(kRec.Body.Bytes(), &kr); err != nil {
			t.Fatal(err)
		}
		if len(kr.IntermediateCerts) != 0 || !slices.Contains(kr.RevokedIntermediateKeyIds, tier1ID) {
			t.Fatalf("revoked Tier-1 cert reappeared after restart: certs=%d revoked=%v", len(kr.IntermediateCerts), kr.RevokedIntermediateKeyIds)
		}
		if kr.DomainAttestation != nil {
			t.Fatalf("stale-epoch DomainAttestation was re-stamped instead of omitted: %+v", kr.DomainAttestation)
		}
		// cross-mesh digest rejected; stale policy_epoch=1 rejected.
		policy := &api.PolicyConfig{Roles: []*api.PolicyRole{{Name: "worker"}}}
		canonPol, _ := proto.MarshalOptions{Deterministic: true}.Marshal(policy)
		exp := time.Now().Add(5 * time.Minute).UTC()
		wrongMeshDigest := AdminActionDigest("other-mesh", AdminActionPolicyUpdate, 2, canonPol, exp)
		if _, _, err := VerifyAdminApprovalBundle(&api.AdminApprovalBundle{
			ActionDigest: wrongMeshDigest[:], ExpireTime: timestamppb.New(exp),
			Approvals: []*api.WebAuthnAdminApproval{
				makeWebAuthnApproval(t, "admin-alice", adminKeys[0], rpID, wrongMeshDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
				makeWebAuthnApproval(t, "admin-bob", adminKeys[1], rpID, wrongMeshDigest, fido2FlagUP|fido2FlagUV, "webauthn.get", "https://mesh.example.com", false),
			},
		}, manifest, AdminActionPolicyUpdate, 2, canonPol, time.Now()); err == nil {
			t.Fatal("cross-mesh AdminApprovalBundle must fail")
		}
		// strict JSON rejects crossOrigin:true, duplicate keys, uppercase TYPE, and returns generic 403.
		for _, badCD := range []string{
			`{"type":"webauthn.get","challenge":"x","origin":"https://mesh.example.com","crossOrigin":true}`,
			`{"type":"webauthn.get","type":"webauthn.get","challenge":"x","origin":"https://mesh.example.com"}`,
			`{"TYPE":"webauthn.get","challenge":"x","origin":"https://mesh.example.com"}`,
			`{"type":"webauthn.get","challenge":"x","origin":"https://mesh.example.com"} trailing`,
		} {
			if _, _, _, err := parseStrictWebAuthnClientData([]byte(badCD)); err == nil {
				t.Fatalf("parseStrictWebAuthnClientData accepted %s", badCD)
			}
		}
		// invalid header rejected before reading policy body; generic 403 leaks no admin_id.
		badReq := httptest.NewRequest(http.MethodPost, "/policies", bytes.NewReader([]byte("not-valid-proto")))
		badReq.Header.Set("Content-Type", "application/x-protobuf")
		badReq.Header.Set(api.HeaderAdminApprovalBundle, encodeBundleHeader(t, &api.AdminApprovalBundle{ActionDigest: wrongMeshDigest[:], ExpireTime: timestamppb.New(exp)}))
		badRec := httptest.NewRecorder()
		rMux.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusForbidden || badRec.Body.String() != "Forbidden\n" {
			t.Fatalf("expected generic 403 Forbidden, got %d %q", badRec.Code, badRec.Body.String())
		}
		// POST /admin/bootstrap-tokens requires WebAuthn quorum in BFT threshold.
		btReq := httptest.NewRequest(http.MethodPost, "/admin/bootstrap-tokens", bytes.NewReader([]byte(`{"role":"mesh:role:router"}`)))
		btReq.Header.Set("Content-Type", "application/json")
		btRec := httptest.NewRecorder()
		rMux.ServeHTTP(btRec, btReq)
		if btRec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST /admin/bootstrap-tokens = %d, want 401", btRec.Code)
		}
		// Refresh with revoked Tier-1 token + req.PeerId must NOT enter recovering=true.
		if err := st.SetNodeAutonomousRecovery(ctx, nodePID.String(), true); err != nil {
			t.Fatal(err)
		}
		refBody, _ := proto.Marshal(&api.TokenRefreshRequest{PeerId: nodePID.String()})
		refReq := httptest.NewRequest(http.MethodPost, "/refresh", bytes.NewReader(refBody))
		refReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(wlBiscuit))
		refRec := httptest.NewRecorder()
		rMux.ServeHTTP(refRec, refReq)
		if refRec.Code != http.StatusUnauthorized {
			t.Fatalf("refresh with revoked Tier-1 biscuit = %d, want 401", refRec.Code)
		}
		// Nil manifest, AdminThreshold==1, duplicate admin key, LocalES256Signer, pre-existing SQL key.
		if _, err := NewServer(Options{DriverName: "sqlite", DataSourceName: ":memory:", RequireBFTThreshold: true, RootSigner: freshBFT, QuorumEpoch: 1}, newMemStore(t)); err == nil {
			t.Fatal("BFT threshold mode must reject nil GenesisManifest")
		}
		oneAdmin := manifest.Clone()
		oneAdmin.AdminThreshold = 1
		if err := oneAdmin.Validate(); err == nil {
			t.Fatal("BFT threshold mode must reject AdminThreshold == 1")
		}
		dupKey := manifest.Clone()
		dupKey.Admins[1].PublicKey = slices.Clone(dupKey.Admins[0].PublicKey)
		if err := dupKey.Validate(); err == nil {
			t.Fatal("GenesisManifest must reject duplicate admin PublicKey")
		}
		localOIDC, _ := NewLocalES256SignerWithStore(nil)
		if _, err := NewBFTRootSigner(BFTRootSignerConfig{Tier0: tier0Coord, Tier0KeyID: tier0ID, OIDCSigner: localOIDC}); err == nil {
			t.Fatal("BFT threshold mode must reject software LocalES256Signer")
		}
		dirtyStore := newMemStore(t)
		dp, dpriv, _ := ed25519.GenerateKey(rand.Reader)
		if err := dirtyStore.SaveInitialKey(ctx, dpriv, dp); err != nil {
			t.Fatal(err)
		}
		dirtySrv, err := NewServer(Options{DriverName: "sqlite", DataSourceName: ":memory:", RequireBFTThreshold: true, RootSigner: freshBFT, GenesisManifest: manifest, QuorumEpoch: 1}, dirtyStore)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dirtySrv.Close() })
		if err := dirtySrv.Init(); err == nil {
			t.Fatal("BFT threshold Init must refuse SQLStore containing plaintext Ed25519 key")
		}
		// ExternalRootSigner rejects rootKeyID == 0; P-256 works.
		p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if _, err := NewExternalRootSigner(p256Key, 0, time.Time{}, time.Time{}, oidcSigner); err == nil {
			t.Fatal("NewExternalRootSigner must reject rootKeyID == 0")
		}
		extP256, err := NewExternalRootSigner(p256Key, tier0ID, now.Add(-time.Minute), now.Add(time.Hour), oidcSigner)
		if err != nil {
			t.Fatalf("NewExternalRootSigner(P-256): %v", err)
		}
		if raw, err := extP256.CurrentPublicKey(ctx); err != nil || len(raw) != 33 {
			t.Fatalf("P-256 CurrentPublicKey len=%d err=%v", len(raw), err)
		} else if _, err := peerIDFromSigningPublicKey(raw); err != nil {
			t.Fatalf("peerIDFromSigningPublicKey(P-256): %v", err)
		}
		// SavePolicyConfigWithApproval enforces in-tx expectedEpoch CAS.
		casStore := newMemStore(t)
		ep1 := uint64(1)
		d1 := sha256.Sum256([]byte("cas-bundle-1"))
		if ok, nextEp, err := casStore.SavePolicyConfigWithApproval(ctx, &api.PolicyConfig{}, &ep1, &d1, now.Add(time.Minute), now, 100); err != nil || !ok || nextEp != 2 {
			t.Fatalf("first CAS save = (%v, %d, %v), want (true, 2, nil)", ok, nextEp, err)
		}
		d2 := sha256.Sum256([]byte("cas-bundle-2"))
		if _, _, err := casStore.SavePolicyConfigWithApproval(ctx, &api.PolicyConfig{}, &ep1, &d2, now.Add(time.Minute), now, 100); !errors.Is(err, storage.ErrPolicyEpochConflict) {
			t.Fatalf("stale expectedEpoch CAS = %v, want ErrPolicyEpochConflict", err)
		}
		if consumed, err := casStore.IsAdminApprovalDigestConsumed(ctx, d2, now); err != nil || consumed {
			t.Fatalf("stale CAS must not consume d2: consumed=%v err=%v", consumed, err)
		}
		// sub-millisecond expiration is not pruned in the same millisecond.
		baseT := time.UnixMilli(now.UnixMilli() + 1000)
		d3 := sha256.Sum256([]byte("cas-bundle-subms"))
		if ok, err := casStore.ConsumeAdminApprovalDigest(ctx, d3, baseT.Add(500*time.Microsecond), baseT, 100); err != nil || !ok {
			t.Fatalf("ConsumeAdminApprovalDigest sub-ms = (%v, %v)", ok, err)
		}
		if ok, err := casStore.ConsumeAdminApprovalDigest(ctx, d3, baseT.Add(500*time.Microsecond), baseT.Add(100*time.Microsecond), 100); err != nil || ok {
			t.Fatalf("sub-ms replay succeeded: (%v, %v)", ok, err)
		}
		// GetPolicySnapshot returns matching epoch.
		if _, _, _, _, snapEp, err := casStore.GetPolicySnapshot(ctx); err != nil || snapEp != 2 {
			t.Fatalf("GetPolicySnapshot epoch = %d (err=%v), want 2", snapEp, err)
		}
		// RevokeIntermediateKey floors expiresAt at cert.ExpireTime, and
		// zero-now ListRevokedIntermediateKeys retains expired revocations for allowExpired.
		t1FloorID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 9)
		_, t1FloorPub := makeFROSTCoordinator(t, 2, 3, 0, 0)
		floorCert := &api.IntermediateIssuerCert{
			KeyId:         t1FloorID,
			Algorithm:     "ed25519",
			PublicKey:     t1FloorPub.GroupPublicKey(),
			Scope:         &api.IssuerScopeConstraints{AllowedRoles: []string{api.RoleNode}, MaxTokenTtl: durationpb.New(5 * time.Minute), MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE},
			NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
			ExpireTime:    timestamppb.New(now.Add(12 * time.Hour)),
		}
		if err := api.SignIntermediateIssuerCert(floorCert, tier0ID, tier0Coord); err != nil {
			t.Fatal(err)
		}
		floorBFT, err := NewBFTRootSigner(BFTRootSignerConfig{Tier0: tier0Coord, Tier0KeyID: tier0ID, ExtraCerts: []*api.IntermediateIssuerCert{floorCert}, OIDCSigner: oidcSigner})
		if err != nil {
			t.Fatal(err)
		}
		floorSrv, err := NewServer(Options{DriverName: "sqlite", DataSourceName: ":memory:", RequireBFTThreshold: true, RootSigner: floorBFT, GenesisManifest: manifest, QuorumEpoch: 1}, casStore)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = floorSrv.Close() })
		if err := floorSrv.RevokeIntermediateKey(ctx, t1FloorID, now.Add(10*time.Second)); err != nil {
			t.Fatalf("RevokeIntermediateKey(short): %v", err)
		}
		if revAt1h, err := casStore.IsIntermediateKeyRevoked(ctx, t1FloorID, now.Add(time.Hour)); err != nil || !revAt1h {
			t.Fatalf("expected revocation floored to cert.ExpireTime: revAt1h=%v err=%v", revAt1h, err)
		}
		if allRev, err := casStore.ListRevokedIntermediateKeys(ctx, time.Time{}); err != nil || allRev[t1FloorID].IsZero() {
			t.Fatalf("zero-now ListRevokedIntermediateKeys missing 0x%08x (err=%v)", t1FloorID, err)
		}
		// CustomDatalog and attestedClaims iss conflicts route out of Tier-1.
		scope := &api.IssuerScopeConstraints{
			AllowedRoles:        []string{api.RoleNode},
			AllowedClaimIssuers: []string{"https://idp.example"},
			MaxAssuredHwTier:    api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		}
		if mintRequestFitsTier1Scope(scope, []string{api.RoleNode}, nodeHW, nil, nil, nil, nil, []*api.PolicyRole{{Name: api.RoleNode, CustomDatalog: []string{`flag("x")`}}}) {
			t.Fatal("mintRequestFitsTier1Scope must reject role with CustomDatalog")
		}
		if mintRequestFitsTier1Scope(scope, []string{api.RoleNode}, nodeHW, nil, nil, jwt.MapClaims{"iss": "https://idp.example"}, map[string][]string{"iss": {"https://idp.example"}}, nil) {
			t.Fatal("mintRequestFitsTier1Scope must reject duplicate iss across claims and attestedClaims")
		}
		if mintRequestFitsTier1Scope(scope, []string{api.RoleNode}, nodeHW, nil, nil, nil, map[string][]string{"team": {"core"}}, nil) {
			t.Fatal("mintRequestFitsTier1Scope must reject attestedClaims without allowed iss")
		}
		// validateRPID and AllowedOrigin host matching; expired SQL key rejected.
		if err := validateRPID("bad rpid"); err == nil {
			t.Fatal("validateRPID accepted whitespace")
		}
		if err := validateRPID("https://mesh.example.com"); err == nil {
			t.Fatal("validateRPID accepted scheme")
		}
		if err := validateRPID("mesh.example.com:8443"); err == nil {
			t.Fatal("validateRPID accepted port")
		}
		if err := validateOriginForRPID("https://evil.example", "mesh.example.com"); err == nil {
			t.Fatal("validateOriginForRPID accepted mismatched host")
		}
		expStore := newMemStore(t)
		ep, epriv, _ := ed25519.GenerateKey(rand.Reader)
		if err := expStore.SaveInitialKey(ctx, epriv, ep); err != nil {
			t.Fatal(err)
		}
		if edC, oidcC, err := expStore.HasAnyPlaintextSigningKeys(ctx); err != nil || edC != 1 || oidcC != 0 {
			t.Fatalf("HasAnyPlaintextSigningKeys = (%d, %d, %v), want (1, 0, nil)", edC, oidcC, err)
		}
		// Recursive hasUnknownProtoFields detects unknown fields in nested message.
		nested := &api.PolicyConfig{Roles: []*api.PolicyRole{{Name: "r"}}}
		nested.Roles[0].ProtoReflect().SetUnknown([]byte{0xf8, 0x03, 0x01})
		if !hasUnknownProtoFields(nested.ProtoReflect()) {
			t.Fatal("hasUnknownProtoFields missed nested unknown field")
		}
	})
}

// TestExternalRootSignerAndAdminQuorumUserRouteIsolation exercises
// ExternalRootSigner end-to-end through Server (compatible with both standard
// and FIPS 140-3 builds) and verifies that a single OIDC admin user cannot
// bypass a configured WebAuthn admin quorum via /user/bootstrap-tokens or
// /user/revoke.
func TestExternalRootSignerAndAdminQuorumUserRouteIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	const rpID = "mesh.example.com"

	p256Root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	oidcSigner := newMemOnlyOIDCSigner(t)
	extSigner, err := NewExternalRootSigner(p256Root, tier0ID, now.Add(-time.Minute), now.Add(time.Hour), oidcSigner)
	if err != nil {
		t.Fatalf("NewExternalRootSigner: %v", err)
	}

	admin1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	admin2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	manifest := &GenesisManifest{
		MeshID:         "ext-kms-mesh",
		RPID:           rpID,
		RootKeys:       []GenesisRootKey{{RootKeyID: tier0ID, Algorithm: "secp256r1", PublicKey: compressP256(t, &p256Root.PublicKey)}},
		AdminThreshold: 2,
		Admins: []GenesisAdmin{
			{AdminID: "a1", PublicKey: compressP256(t, &admin1.PublicKey), AllowedOrigin: "https://mesh.example.com"},
			{AdminID: "a2", PublicKey: compressP256(t, &admin2.PublicKey), AllowedOrigin: "https://mesh.example.com"},
		},
	}

	issuer, mintOIDC := startCustomMockOIDC(t)
	dbPath := filepath.Join(t.TempDir(), "ext.db")
	st, err := storage.NewSQLStore("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv, err := NewServer(Options{
		DriverName:       "sqlite",
		DataSourceName:   dbPath,
		OIDCIssuer:       issuer,
		AllowedAudiences: []string{"agentmesh-audience"},
		RootSigner:       extSigner,
		GenesisManifest:  manifest,
		QuorumEpoch:      1,
	}, st)
	if err != nil {
		t.Fatalf("NewServer(ExternalRootSigner): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if err := srv.Init(); err != nil {
		t.Fatalf("Server.Init(ExternalRootSigner): %v", err)
	}
	// Exercise ExternalRootSigner intermediate revocation & key-set endpoints.
	tier1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 5)
	if err := extSigner.RevokeIntermediate(ctx, tier1ID); err != nil {
		t.Fatalf("ExternalRootSigner.RevokeIntermediate: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	kRec := httptest.NewRecorder()
	mux.ServeHTTP(kRec, httptest.NewRequest(http.MethodGet, "/keys", nil))
	if kRec.Code != http.StatusOK {
		t.Fatalf("GET /keys = %d, want 200", kRec.Code)
	}
	var kr api.KeysResponse
	if err := proto.Unmarshal(kRec.Body.Bytes(), &kr); err != nil {
		t.Fatal(err)
	}
	trustedTier0 := map[uint32]stdcrypto.PublicKey{tier0ID: &p256Root.PublicKey}
	if err := api.VerifyKeysResponseV2(&kr, trustedTier0, time.Now()); err != nil {
		t.Fatalf("VerifyKeysResponseV2(ExternalRootSigner): %v", err)
	}
	if !slices.Contains(kr.RevokedIntermediateKeyIds, tier1ID) {
		t.Fatalf("expected revoked Tier-1 0x%08x in /keys, got %v", tier1ID, kr.RevokedIntermediateKeyIds)
	}
	// Verify /revocations signed by ExternalRootSigner and includes banned subject digests.
	if err := st.SetIdentityBanned(ctx, "https://idp.example|compromised-user", true); err != nil {
		t.Fatal(err)
	}
	callerPriv, callerPub, _ := crypto.GenerateEd25519Key(rand.Reader)
	callerPID, _ := peer.IDFromPublicKey(callerPub)
	callerPubRaw, _ := crypto.MarshalPublicKey(callerPub)
	callerBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(p256Root, &tier0ID, callerPID, api.RoleNode, now.Add(time.Hour), nil, nil, nil)
	if err != nil {
		t.Fatalf("mint caller biscuit: %v", err)
	}
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID: callerPID.String(), PublicKey: callerPubRaw, Biscuit: callerBiscuit,
		Role: api.RoleNode, EnrollmentType: "BOOTSTRAP", EnrolledAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	revReq := httptest.NewRequest(http.MethodGet, "/revocations", nil)
	revReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(callerBiscuit))
	ts := time.Now().UnixMilli()
	sig, err := callerPriv.Sign(api.RevocationsChallenge(callerPID.String(), ts))
	if err != nil {
		t.Fatalf("sign revocations challenge: %v", err)
	}
	revReq.Header.Set(api.HeaderChallengeTimestamp, strconv.FormatInt(ts, 10))
	revReq.Header.Set(api.HeaderChallengeSignature, base64.RawURLEncoding.EncodeToString(sig))
	revRec := httptest.NewRecorder()
	mux.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("GET /revocations = %d (%s), want 200", revRec.Code, revRec.Body.String())
	}
	var revResp api.RevocationsResponse
	if err := proto.Unmarshal(revRec.Body.Bytes(), &revResp); err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyRevocationsResponse(&revResp, nil, trustedTier0, time.Now()); err != nil {
		t.Fatalf("VerifyRevocationsResponse(ExternalRootSigner): %v", err)
	}
	wantSubjDigest, _ := api.SubjectRevocationDigest("https://idp.example", "compromised-user")
	foundSubj := false
	for _, d := range revResp.GetRevokedSubjectDigests() {
		if bytes.Equal(d, wantSubjDigest[:]) {
			foundSubj = true
		}
	}
	if !foundSubj {
		t.Fatalf("GET /revocations omitted RevokedSubjectDigests for banned identity")
	}

	// Provision an OIDC user with Role=="admin" and a victim user's enrolled node.
	if err := st.SaveUser(ctx, &storage.User{
		ID: "oidc-admin-1", Issuer: issuer, Email: "admin@example.com", Role: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUser(ctx, &storage.User{
		ID: "victim-user-1", Issuer: issuer, Email: "victim@example.com", Role: "user", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_, victimPub, _ := crypto.GenerateEd25519Key(rand.Reader)
	victimPID, _ := peer.IDFromPublicKey(victimPub)
	victimPubRaw, _ := crypto.MarshalPublicKey(victimPub)
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID: victimPID.String(), PublicKey: victimPubRaw, Biscuit: []byte("stub"),
		Role: api.RoleNode, OwnerID: "victim-user-1", EnrollmentType: "OIDC",
		EnrolledAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	adminJWT := mintOIDC(map[string]any{"sub": "oidc-admin-1", "email": "admin@example.com", "email_verified": true})

	// 1. OIDC admin MUST NOT mint mesh:role:router bootstrap token via /user/bootstrap-tokens when admin quorum is required.
	routerTokReq := httptest.NewRequest(http.MethodPost, "/user/bootstrap-tokens", bytes.NewReader([]byte(`{"role":"mesh:role:router"}`)))
	routerTokReq.Header.Set("Authorization", "Bearer "+adminJWT)
	routerTokReq.Header.Set("Content-Type", "application/json")
	routerTokRec := httptest.NewRecorder()
	mux.ServeHTTP(routerTokRec, routerTokReq)
	if routerTokRec.Code != http.StatusForbidden {
		t.Fatalf("OIDC admin POST /user/bootstrap-tokens(router) under admin quorum = %d (%s), want 403", routerTokRec.Code, routerTokRec.Body.String())
	}

	// 2. OIDC admin MUST NOT mint autonomous_recovery token via /user/bootstrap-tokens under admin quorum.
	recTokReq := httptest.NewRequest(http.MethodPost, "/user/bootstrap-tokens", bytes.NewReader([]byte(`{"role":"mesh:role:node","autonomous_recovery":true}`)))
	recTokReq.Header.Set("Authorization", "Bearer "+adminJWT)
	recTokReq.Header.Set("Content-Type", "application/json")
	recTokRec := httptest.NewRecorder()
	mux.ServeHTTP(recTokRec, recTokReq)
	if recTokRec.Code != http.StatusForbidden {
		t.Fatalf("OIDC admin POST /user/bootstrap-tokens(autonomous_recovery) under admin quorum = %d (%s), want 403", recTokRec.Code, recTokRec.Body.String())
	}

	// 3. OIDC admin MUST NOT ban another user's node via /user/revoke under admin quorum.
	revokeReq := httptest.NewRequest(http.MethodPost, "/user/revoke?id="+victimPID.String(), nil)
	revokeReq.Header.Set("Authorization", "Bearer "+adminJWT)
	revokeRec := httptest.NewRecorder()
	mux.ServeHTTP(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusForbidden {
		t.Fatalf("OIDC admin POST /user/revoke(victim) under admin quorum = %d (%s), want 403", revokeRec.Code, revokeRec.Body.String())
	}
	if n, err := st.GetNode(ctx, victimPID.String()); err != nil || n.Banned {
		t.Fatalf("victim node was banned despite admin quorum enforcement: node=%+v err=%v", n, err)
	}
}

func BenchmarkTier1CellBiscuitMintAndVerify(b *testing.B) {
	now := time.Now()
	tier0Coord, tier0Pub := makeFROSTCoordinator(b, 2, 3, 0, 0)
	tier0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	tier1Coord, tier1Pub := makeFROSTCoordinator(b, 2, 3, 0, 0)
	tier1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 2)
	cert := &api.IntermediateIssuerCert{
		KeyId:     tier1ID,
		Algorithm: "ed25519",
		PublicKey: tier1Pub.GroupPublicKey(),
		Scope: &api.IssuerScopeConstraints{
			AllowedRoles:     []string{api.RoleNode},
			MaxTokenTtl:      durationpb.New(15 * time.Minute),
			MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		},
		NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:    timestamppb.New(now.Add(24 * time.Hour)),
	}
	if err := api.SignIntermediateIssuerCert(cert, tier0ID, tier0Coord); err != nil {
		b.Fatal(err)
	}
	_, nodePub, _ := crypto.GenerateEd25519Key(rand.Reader)
	nodePID, _ := peer.IDFromPublicKey(nodePub)
	h := sha256.Sum256([]byte("hw"))
	hw := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE, Family: "sev-snp", HWKeyHash: h[:], TupleDigest: h[:], AttestedAt: now}
	exp := now.Add(10 * time.Minute)
	opts := identity.ScopedVerifyOptions{
		TrustedTier0:           map[uint32]stdcrypto.PublicKey{tier0ID: tier0Pub.GroupPublicKey()},
		IntermediateCerts:      map[uint32]*api.IntermediateIssuerCert{tier1ID: cert},
		RequireStrictRootKeyID: true,
		Now:                    now,
	}
	// Warm ROAST Round-1 commitment cache.
	if _, err := identity.MintBootstrapBiscuitTokenWithSigner(tier1Coord, &tier1ID, nodePID, api.RoleNode, exp, nil, nil, hw); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		tok, err := identity.MintBootstrapBiscuitTokenWithSigner(tier1Coord, &tier1ID, nodePID, api.RoleNode, exp, nil, nil, hw)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, _, _, err := identity.VerifyBiscuitWithScope(tok, nodePID, time.Second, opts); err != nil {
			b.Fatal(err)
		}
	}
	elapsed := time.Since(start).Seconds()
	if elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed, "req/s")
	}
}
