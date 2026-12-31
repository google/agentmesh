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

package storage

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// TestMeshPolicyRoundTripsEveryRoleField stores a role with every field on
// PolicyRole populated and reads it back.
//
// role_permissions rows are discriminated by a resource_type string, so a field
// added to PolicyRole without a matching case in saveMeshPolicyTx/GetMeshPolicy
// is written nowhere and read back empty. Walking the protobuf descriptor fails
// this test whenever a new field is left unset in want or dropped by the store.
func TestMeshPolicyRoundTripsEveryRoleField(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	want := &api.PolicyRole{
		Name:            "everything",
		AllowedTargets:  []string{"group:backend"},
		AllowedServices: []string{"mcp://tool"},
		CustomDatalog:   []string{`region("emea")`},
		AllowedLabels:   []string{"region=*"},
		// Sorted as the store reads them back: the order of a list has no
		// meaning in the policy, and a stable one is what tells a change.
		AllowedPublish:               []string{"inference://*", "mcp://tool"},
		Http:                         []*api.HTTPGrant{{Service: "mcp://tool", Methods: []string{"GET"}, Paths: []string{"/v1/*"}}},
		AllowedIngress:               []*api.IngressGrant{{Services: []string{"mcp://tool"}, AllowedAuthModes: []api.IngressAuthMode{api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE}}},
		AllowIngressDocuments:        true,
		MinHwTier:                    api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		MinActorHwTier:               api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		RequireHwPopOnHttps:          true,
		RequireFreshCheckTtl:         durationpb.New(5 * time.Minute),
		RequiredHwCaps:               api.HWCapHWKeyNonExportable,
		RequiredActorHwCaps:          api.HWCapHWKeyNonExportable,
		AllowedDeclassifierKeyHashes: [][]byte{make([]byte, 32)},
		PartitionReseedAllowed:       true,
	}

	// Ensure want populates every field on PolicyRole so any newly added proto
	// field must be added to both want and SQLStore persistence.
	wantRef := want.ProtoReflect()
	fields := wantRef.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if !wantRef.Has(fd) {
			t.Fatalf("test fixture want leaves PolicyRole field %q unset; populate it to cover round-trip persistence", fd.Name())
		}
	}

	if err := store.SaveMeshPolicy(ctx, []*api.PolicyRole{want}, nil); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	roles, _, err := store.GetMeshPolicy(ctx)
	if err != nil {
		t.Fatalf("GetMeshPolicy: %v", err)
	}
	if len(roles) != 1 {
		t.Fatalf("got %d roles, want 1", len(roles))
	}
	got := roles[0]

	if !proto.Equal(want, got) {
		t.Fatalf("PolicyRole round-trip mismatch:\ngot:  %v\nwant: %v", got, want)
	}
}

// TestGetMeshPolicySnapshotConsistency ensures concurrent SavePolicyConfig
// writes never produce torn GetMeshPolicy reads combining permissions of P1
// with bindings of P2 (R3-C02-01 / R3-S04-01).
func TestGetMeshPolicySnapshotConsistency(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "policy-wal.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	store, err := NewSQLStore("sqlite", dsn)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	p1 := &api.PolicyConfig{
		Roles: []*api.PolicyRole{
			{Name: "ops", AllowedServices: []string{"egress://prod-db"}, AllowIngressDocuments: true},
		},
		Bindings: []*api.PolicyBinding{
			{Role: "ops", Members: []string{"user:alice"}},
		},
	}
	p2 := &api.PolicyConfig{
		Roles: []*api.PolicyRole{
			{Name: "ops", AllowedServices: []string{"egress://staging"}, AllowIngressDocuments: false},
		},
		Bindings: []*api.PolicyBinding{
			{Role: "ops", Members: []string{api.SystemAuthenticated}},
		},
	}
	if err := store.SavePolicyConfig(ctx, p1); err != nil {
		t.Fatalf("seed P1: %v", err)
	}

	matches := func(roles []*api.PolicyRole, bindings []*api.PolicyBinding, want *api.PolicyConfig) bool {
		if len(roles) != len(want.Roles) || len(bindings) != len(want.Bindings) {
			return false
		}
		for i := range roles {
			if !proto.Equal(roles[i], want.Roles[i]) {
				return false
			}
		}
		for i := range bindings {
			if !proto.Equal(bindings[i], want.Bindings[i]) {
				return false
			}
		}
		return true
	}

	var stop atomic.Bool
	var torn atomic.Int64
	var readErrs atomic.Int64
	var wg sync.WaitGroup

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				roles, bindings, err := store.GetMeshPolicy(ctx)
				if err != nil {
					readErrs.Add(1)
					continue
				}
				if !matches(roles, bindings, p1) && !matches(roles, bindings, p2) {
					torn.Add(1)
					t.Errorf("torn GetMeshPolicy read: roles=%v bindings=%v", roles, bindings)
					return
				}
			}
		}()
	}

	for i := 0; i < 40; i++ {
		cfg := p1
		if i%2 == 1 {
			cfg = p2
		}
		if err := store.SavePolicyConfig(ctx, cfg); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("SavePolicyConfig iteration %d: %v", i, err)
		}
	}
	stop.Store(true)
	wg.Wait()

	if n := readErrs.Load(); n > 0 {
		t.Fatalf("GetMeshPolicy returned %d errors under concurrent writes", n)
	}
	if n := torn.Load(); n > 0 {
		t.Fatalf("observed %d torn GetMeshPolicy reads", n)
	}
}

// TestRotateKeysExpiresOperatorVerifyingKeys ensures operator-listed verifying
// keys (stored with year-9999 expiry) receive the grace period and expire once
// automatic rotation resumes, for both Ed25519 and ES256 keyrings (R3-S04-07).
func TestRotateKeysExpiresOperatorVerifyingKeys(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	genEd := func() KeyPair {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		return KeyPair{Private: priv, Public: pub}
	}

	k1, k2, k3, k4 := genEd(), genEd(), genEd(), genEd()
	if err := store.SetKeyring(ctx, k2, []KeyPair{k1}, time.Hour); err != nil {
		t.Fatalf("SetKeyring: %v", err)
	}
	// Automatic rotation resumes with a short grace period.
	if err := store.RotateKeys(ctx, k3.Private, k3.Public, 15*time.Millisecond); err != nil {
		t.Fatalf("RotateKeys 1: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if err := store.RotateKeys(ctx, k4.Private, k4.Public, time.Hour); err != nil {
		t.Fatalf("RotateKeys 2: %v", err)
	}
	pubs, err := store.GetAllValidPublicKeys(ctx)
	if err != nil {
		t.Fatalf("GetAllValidPublicKeys: %v", err)
	}
	for _, pub := range pubs {
		if pub.Equal(k1.Public) {
			t.Fatalf("operator verifying Ed25519 key k1 remained valid after automatic rotation grace period")
		}
	}

	// Same check for ES256 OIDC keyring.
	ok1 := OIDCKeyPair{Kid: "kid-1", PrivateKey: []byte("priv1"), PublicKey: []byte("pub1")}
	ok2 := OIDCKeyPair{Kid: "kid-2", PrivateKey: []byte("priv2"), PublicKey: []byte("pub2")}
	if err := store.SetOIDCKeyring(ctx, ok2, []OIDCKeyPair{ok1}, time.Hour); err != nil {
		t.Fatalf("SetOIDCKeyring: %v", err)
	}
	if err := store.RotateOIDCKeys(ctx, "kid-3", []byte("priv3"), []byte("pub3"), 15*time.Millisecond); err != nil {
		t.Fatalf("RotateOIDCKeys 1: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if err := store.RotateOIDCKeys(ctx, "kid-4", []byte("priv4"), []byte("pub4"), time.Hour); err != nil {
		t.Fatalf("RotateOIDCKeys 2: %v", err)
	}
	validOIDC, err := store.GetAllValidOIDCKeys(ctx)
	if err != nil {
		t.Fatalf("GetAllValidOIDCKeys: %v", err)
	}
	for _, k := range validOIDC {
		if k.Kid == "kid-1" {
			t.Fatalf("operator verifying OIDC key kid-1 remained valid after automatic rotation grace period")
		}
	}
}

// TestBanEvictsRouterLeaseAndFiltersGetActiveRouters verifies R3-S03-08:
// banning a router immediately deletes its active lease and GetActiveRouters
// defensively omits any banned peer even if a stale lease row exists.
func TestBanEvictsRouterLeaseAndFiltersGetActiveRouters(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "routers.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	const routerPeer = "12D3KooWRouterBanTest"
	if err := store.EnrollNode(ctx, &EnrolledNode{
		PeerID:         routerPeer,
		PublicKey:      []byte("pk"),
		Biscuit:        []byte("biscuit"),
		Role:           api.RoleRouter,
		EnrollmentType: "BOOTSTRAP",
	}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	lease := &RouterLease{
		PeerID:      routerPeer,
		Addresses:   []string{"/ip4/127.0.0.1/tcp/4001/p2p/" + routerPeer},
		LastRenewal: time.Now(),
		ExpiresAt:   time.Now().Add(15 * time.Minute),
	}
	if err := store.UpsertRouterLease(ctx, lease); err != nil {
		t.Fatalf("UpsertRouterLease: %v", err)
	}
	active, err := store.GetActiveRouters(ctx)
	if err != nil || len(active) != 1 {
		t.Fatalf("GetActiveRouters before ban = (%d, %v), want (1, nil)", len(active), err)
	}

	if err := store.SetNodeAndIdentityBanned(ctx, routerPeer, "", true); err != nil {
		t.Fatalf("SetNodeAndIdentityBanned: %v", err)
	}
	active, err = store.GetActiveRouters(ctx)
	if err != nil || len(active) != 0 {
		t.Fatalf("GetActiveRouters after ban = (%d, %v), want (0, nil)", len(active), err)
	}

	// Even if a stale lease row were re-inserted for the banned peer,
	// GetActiveRouters must still exclude it.
	if err := store.UpsertRouterLease(ctx, lease); err != nil {
		t.Fatalf("UpsertRouterLease (stale): %v", err)
	}
	active, err = store.GetActiveRouters(ctx)
	if err != nil || len(active) != 0 {
		t.Fatalf("GetActiveRouters with stale lease for banned peer = (%d, %v), want (0, nil)", len(active), err)
	}
}

// TestApproveEnrollmentRequestRejectsBannedPeerPreservingClaims verifies R3-S03-05:
// approving a queued enrollment for a peer banned after queueing fails closed
// with ErrNodeBanned, leaves the request PENDING, spends zero token usages,
// and preserves the existing node's ClaimsJSON.
func TestApproveEnrollmentRequestRejectsBannedPeerPreservingClaims(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "approve-ban.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	const peerID = "12D3KooWBannedPeer"
	const wantClaims = `{"iss":"https://idp.example","sub":"dave"}`
	if err := store.EnrollNode(ctx, &EnrolledNode{
		PeerID:         peerID,
		PublicKey:      []byte("pk"),
		Biscuit:        []byte("old-biscuit"),
		Role:           api.RoleNode,
		EnrollmentType: "OIDC",
		ClaimsJSON:     wantClaims,
	}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	tok := &BootstrapToken{
		ID:        "tok-1",
		TokenHash: "tok-1",
		Role:      api.RoleNode,
		MaxUsages: 5,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.SaveBootstrapToken(ctx, tok); err != nil {
		t.Fatalf("SaveBootstrapToken: %v", err)
	}
	if err := store.CreateEnrollmentRequest(ctx, &EnrollmentRequest{
		ID:        "req-1",
		PeerID:    peerID,
		PublicKey: []byte("pk"),
		TokenID:   tok.ID,
		Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
		CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateEnrollmentRequest: %v", err)
	}
	if err := store.SetNodeAndIdentityBanned(ctx, peerID, "https://idp.example|dave", true); err != nil {
		t.Fatalf("SetNodeAndIdentityBanned: %v", err)
	}

	err = store.ApproveEnrollmentRequest(ctx, "req-1", tok.ID, time.Now(), &EnrolledNode{
		PeerID:         peerID,
		PublicKey:      []byte("pk"),
		Biscuit:        []byte("new-biscuit"),
		Role:           api.RoleNode,
		EnrollmentType: "BOOTSTRAP",
	}, "admin")
	if !errors.Is(err, ErrNodeBanned) {
		t.Fatalf("ApproveEnrollmentRequest on banned peer: got %v, want ErrNodeBanned", err)
	}

	reqAfter, err := store.GetEnrollmentRequestByID(ctx, "req-1")
	if err != nil {
		t.Fatalf("GetEnrollmentRequestByID: %v", err)
	}
	if reqAfter.Status != api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
		t.Errorf("request status = %v, want PENDING", reqAfter.Status)
	}
	tokAfter, err := store.GetBootstrapToken(ctx, tok.ID)
	if err != nil {
		t.Fatalf("GetBootstrapToken: %v", err)
	}
	if tokAfter.UsagesCount != 0 {
		t.Errorf("token usages = %d, want 0", tokAfter.UsagesCount)
	}
	nodeAfter, err := store.GetNode(ctx, peerID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if nodeAfter.ClaimsJSON != wantClaims {
		t.Errorf("node ClaimsJSON = %q, want %q", nodeAfter.ClaimsJSON, wantClaims)
	}
	if string(nodeAfter.Biscuit) != "old-biscuit" {
		t.Errorf("node Biscuit = %q, want old-biscuit", string(nodeAfter.Biscuit))
	}
}

// TestSavePolicyDocumentIsAtomic: a document is applied whole or not at all.
// The control plane validates before saving, so the failing row here is one
// validation would have refused; what matters is that the roles written in
// the same call are rolled back with it.
func TestSavePolicyDocumentIsAtomic(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	first := []*api.PolicyRole{{Name: "first"}}
	egress := []*api.EgressDestination{{Name: "api.github.com", Credential: "gh", ServedBy: []string{"first"}}}
	if err := store.SavePolicyDocument(ctx, first, nil, egress); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}
	got, err := store.GetEgressDestinations(ctx)
	if err != nil || len(got) != 1 || !proto.Equal(got[0], egress[0]) {
		t.Fatalf("GetEgressDestinations = %v, %v", got, err)
	}

	// Two rows with the same name violate the primary key after the roles
	// were already replaced inside the transaction.
	bad := []*api.EgressDestination{{Name: "dup.example", ServedBy: []string{"second"}}, {Name: "dup.example", ServedBy: []string{"second"}}}
	if err := store.SavePolicyDocument(ctx, []*api.PolicyRole{{Name: "second"}}, nil, bad); err == nil {
		t.Fatal("SavePolicyDocument accepted a duplicate destination")
	}
	roles, _, err := store.GetMeshPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 1 || roles[0].Name != "first" {
		t.Errorf("roles after a failed document = %v, want the previous document's", roles)
	}
	got, err = store.GetEgressDestinations(ctx)
	if err != nil || len(got) != 1 || got[0].Name != "api.github.com" {
		t.Errorf("egress after a failed document = %v, %v, want the previous document's", got, err)
	}
}
