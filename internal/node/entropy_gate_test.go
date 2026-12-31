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

package node

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

func newSnapshotNode(t *testing.T, prk [sha256.Size]byte, vmgenid []byte, epoch uint64, tier0ID uint32, tier0Pub ed25519.PublicKey, withStore bool) *AgentMeshNode {
	t.Helper()
	var st *Store
	if withStore {
		var err error
		st, err = NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
	}
	n := &AgentMeshNode{
		Store:                 st,
		authenticatedRouters:  make(map[peer.ID]bool),
		entropyPRK:            prk,
		entropyPRKInitialized: true,
		lastVMGenID:           slices.Clone(vmgenid),
	}
	n.entropyEpoch.Store(epoch)
	n.SetTrustedTier0Keys(map[uint32]stdcrypto.PublicKey{tier0ID: tier0Pub})
	return n
}

type mockReseedQuorum struct {
	mu      sync.Mutex
	seen    map[string]bool
	tier0ID uint32
	priv    ed25519.PrivateKey
	epoch   uint64
}

func (m *mockReseedQuorum) fetch(ctx context.Context, req *api.RestoreReseedRequest) (*api.RestoreReseedResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entropy := make([]byte, api.RestoreReseedEntropyBytes)
	if _, err := io.ReadFull(rand.Reader, entropy); err != nil {
		return nil, err
	}
	key := req.GetOldPeerId() + ":" + strconv.FormatUint(req.GetEntropyEpoch(), 10)
	m.mu.Lock()
	cloned := m.seen[key]
	m.seen[key] = true
	ep := m.epoch
	m.mu.Unlock()
	resp := &api.RestoreReseedResponse{
		QuorumEntropy:  entropy,
		QuorumMinEpoch: ep,
		CloneDetected:  cloned,
	}
	if err := api.SignRestoreReseedResponse(resp, req.GetCloneNonceHw(), req.GetOldPeerId(), m.tier0ID, m.priv); err != nil {
		return nil, err
	}
	return resp, nil
}

func TestEntropyGateTwinCloneDivergenceAndFailClosed(t *testing.T) {
	t0Pub, t0Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	snapPRK := sha256.Sum256([]byte("frozen-snapshot-prk"))
	snapVMGen := bytes.Repeat([]byte{0x5a}, 16)
	const pairs = 50

	// 1. Baseline (without gate): 50/50 (100%) twin pairs collide identically.
	ungatedCollisions := 0
	for range pairs {
		a := newSnapshotNode(t, snapPRK, snapVMGen, 3, tier0ID, t0Pub, false)
		b := newSnapshotNode(t, snapPRK, snapVMGen, 3, tier0ID, t0Pub, false)
		var outA, outB [32]byte
		if _, err := a.EntropyRead(outA[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := b.EntropyRead(outB[:]); err != nil {
			t.Fatal(err)
		}
		if outA == outB {
			ungatedCollisions++
		}
	}
	if ungatedCollisions != pairs {
		t.Fatalf("ungated collisions = %d/%d, want 100%%", ungatedCollisions, pairs)
	}

	// 2. Gated (with fresh localSeed AND with frozen identical localSeed): 0/50 collisions.
	for _, frozenSeed := range []bool{false, true} {
		quorum := &mockReseedQuorum{
			seen:    make(map[string]bool),
			tier0ID: tier0ID,
			priv:    t0Priv,
			epoch:   10,
		}
		uniqueOutputs := make(map[string]bool, pairs*2)
		uniquePeers := make(map[peer.ID]bool, pairs*2)
		pairCollisions := 0
		var seed []byte
		if frozenSeed {
			seed = bytes.Repeat([]byte{0x99}, 64)
		}
		for range pairs {
			_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			oldPID, err := peer.IDFromPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			a := newSnapshotNode(t, snapPRK, snapVMGen, 3, tier0ID, t0Pub, false)
			b := newSnapshotNode(t, snapPRK, snapVMGen, 3, tier0ID, t0Pub, false)
			var injA, injB []byte
			a.SetEntropyInjector(func(s []byte) error { injA = slices.Clone(s); return nil })
			b.SetEntropyInjector(func(s []byte) error { injB = slices.Clone(s); return nil })

			reqA, err := a.BeginRestoreFreeze(snapVMGen, seed, oldPID, false)
			if err != nil {
				t.Fatal(err)
			}
			reqB, err := b.BeginRestoreFreeze(snapVMGen, seed, oldPID, false)
			if err != nil {
				t.Fatal(err)
			}
			resA, err := a.ExecuteRestoreReseed(context.Background(), reqA, quorum.fetch)
			if err != nil {
				t.Fatal(err)
			}
			resB, err := b.ExecuteRestoreReseed(context.Background(), reqB, quorum.fetch)
			if err != nil {
				t.Fatal(err)
			}
			if resA.CloneDetected || !resB.CloneDetected || resA.CloneReenrollRequired || !resB.CloneReenrollRequired {
				t.Fatalf("frozenSeed=%v: clone=(%v,%v) reenroll=(%v,%v)", frozenSeed, resA.CloneDetected, resB.CloneDetected, resA.CloneReenrollRequired, resB.CloneReenrollRequired)
			}
			if a.IsRestoreFrozen() || !b.IsRestoreFrozen() {
				t.Fatalf("frozenSeed=%v: frozen=(%v,%v), want (false,true until host adoption)", frozenSeed, a.IsRestoreFrozen(), b.IsRestoreFrozen())
			}
			if resB.NewPeerID == "" || resB.NewPeerID == oldPID || resB.NewIdentityKey == nil {
				t.Fatalf("frozenSeed=%v: twin B did not derive divergent peer ID", frozenSeed)
			}
			if rawKey, rErr := resB.NewIdentityKey.Raw(); rErr != nil || len(rawKey) != ed25519.PrivateKeySize || bytes.Equal(rawKey, make([]byte, ed25519.PrivateKeySize)) {
				t.Fatalf("frozenSeed=%v: twin B derived invalid/zero private key (err=%v)", frozenSeed, rErr)
			}
			if sig, sErr := resB.NewIdentityKey.Sign([]byte("probe")); sErr != nil {
				t.Fatalf("frozenSeed=%v: twin B sign failed: %v", frozenSeed, sErr)
			} else if ok, vErr := resB.NewIdentityKey.GetPublic().Verify([]byte("probe"), sig); vErr != nil || !ok {
				t.Fatalf("frozenSeed=%v: twin B verify failed: ok=%v err=%v", frozenSeed, ok, vErr)
			}
			if len(injA) != restoreKernelSeedBytes || len(injB) != restoreKernelSeedBytes || bytes.Equal(injA, injB) {
				t.Fatalf("frozenSeed=%v: kernel RNG seeds missing or collided", frozenSeed)
			}
			if resA.CloneGeneration != 1 || resB.CloneGeneration != 1 || a.EntropyEpoch() != 4 || b.EntropyEpoch() != 4 {
				t.Fatalf("unexpected generation/epoch after restore")
			}
			var outA, outB [32]byte
			if _, err := a.EntropyRead(outA[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := b.EntropyRead(outB[:]); err != nil {
				t.Fatal(err)
			}
			if outA == outB {
				pairCollisions++
			}
			uniqueOutputs[hex.EncodeToString(outA[:])] = true
			uniqueOutputs[hex.EncodeToString(outB[:])] = true
			uniquePeers[oldPID] = true
			uniquePeers[resB.NewPeerID] = true
		}
		if pairCollisions != 0 || len(uniqueOutputs) != pairs*2 || len(uniquePeers) != pairs*2 {
			t.Fatalf("frozenSeed=%v: collisions=%d uniqueOut=%d/%d uniquePeers=%d/%d",
				frozenSeed, pairCollisions, len(uniqueOutputs), pairs*2, len(uniquePeers), pairs*2)
		}
	}

	// 3. Fail-closed on CP outage, injector error, cross-clone swap, stale epoch, identity clear.
	origPriv, pub, _ := crypto.GenerateEd25519Key(rand.Reader)
	oldPID, _ := peer.IDFromPublicKey(pub)
	origHost, err := libp2p.New(libp2p.Identity(origPriv), libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = origHost.Close() }()
	n := newSnapshotNode(t, snapPRK, snapVMGen, 1, tier0ID, t0Pub, true)
	n.Host = origHost
	n.config.RequiredRole = api.RoleNode
	const cpURL = "https://cp.example.com:8443"
	if err := n.Store.SaveControlPlaneURL(cpURL); err != nil {
		t.Fatal(err)
	}
	n.SetIdentityCache([]byte("old-twin-biscuit"))
	if err := n.Store.SaveIdentity([]byte("old-twin-biscuit")); err != nil {
		t.Fatal(err)
	}
	// prior admitted peers are purged on BeginRestoreFreeze and nodeConnGate fails closed.
	n.admitPeer(oldPID, time.Now().Add(time.Hour), true)
	var closedStream atomic.Bool
	n.activeStreams.Register(tokenCacheTags{}, func() { closedStream.Store(true) })

	req, err := n.BeginRestoreFreeze(snapVMGen, nil, oldPID, false)
	if err != nil {
		t.Fatal(err)
	}
	if !closedStream.Load() {
		t.Fatal("BeginRestoreFreeze did not close active streams")
	}
	if n.isAdmitted(oldPID) || n.isAdmittedRouter(oldPID) {
		t.Fatal("BeginRestoreFreeze did not purge admitted peers")
	}
	gater := &nodeConnGate{node: n}
	upgradedAllowed, _ := gater.InterceptUpgraded(nil)
	if gater.InterceptPeerDial(oldPID) || gater.InterceptAddrDial(oldPID, nil) || gater.InterceptAccept(nil) || gater.InterceptSecured(network.DirInbound, oldPID, nil) || upgradedAllowed {
		t.Fatal("nodeConnGate allowed connection while frozen")
	}
	if res := evaluateExtAuthz(context.Background(), n, extAuthzCheckInput{}); res.Allowed || res.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("evaluateExtAuthz while frozen = %+v, want 503", res)
	}
	if !n.IsRestoreFrozen() || n.IsConnected() {
		t.Fatal("node must be frozen and disconnected after BeginRestoreFreeze")
	}
	// /readyz, withMeshConnection, and withNotRestoreFrozen return 503 while frozen.
	rec := httptest.NewRecorder()
	handleReadyzFor(n)(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz = %d while frozen, want 503", rec.Code)
	}
	recMW := httptest.NewRecorder()
	withMeshConnection(n, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).
		ServeHTTP(recMW, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if recMW.Code != http.StatusServiceUnavailable {
		t.Fatalf("withMeshConnection = %d while frozen, want 503", recMW.Code)
	}
	recFrz := httptest.NewRecorder()
	withNotRestoreFrozen(n, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).
		ServeHTTP(recFrz, httptest.NewRequest(http.MethodPost, "/egress/foo", nil))
	if recFrz.Code != http.StatusServiceUnavailable {
		t.Fatalf("withNotRestoreFrozen = %d while frozen, want 503", recFrz.Code)
	}
	var tmp [16]byte
	if _, err := n.EntropyRead(tmp[:]); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("EntropyRead while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	// CheckOutboundAllowed binds both origin and exact path.
	if err := n.CheckOutboundAllowed(cpURL + api.RestoreReseedPath); err != nil {
		t.Fatalf("CheckOutboundAllowed(cp+RestoreReseedPath) = %v, want nil", err)
	}
	if err := n.CheckOutboundAllowed("https://evil.example" + api.RestoreReseedPath); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("untrusted origin allowed: %v", err)
	}
	if err := n.CheckOutboundAllowed(api.RestoreReseedPath); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("bare path without origin allowed: %v", err)
	}
	if err := n.CheckOutboundAllowed(cpURL + api.PartitionReseedPath); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("CheckOutboundAllowed(PartitionReseedPath) with partitionAllowed=false = %v, want ErrRestoreGateFrozen", err)
	}
	if err := n.CheckOutboundAllowed(cpURL + "/mesh/mcp"); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("CheckOutboundAllowed(/mesh/mcp) = %v, want ErrRestoreGateFrozen", err)
	}
	if err := n.CheckOutboundAllowed(cpURL + api.RestoreReseedPath + "?x=1"); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("CheckOutboundAllowed with query = %v, want ErrRestoreGateFrozen", err)
	}
	// cpHTTPClient blocks disallowed URLs, non-POST methods, and Host overrides while frozen.
	if _, err := n.cpHTTPClient(time.Second).Get("https://evil.example" + api.RestoreReseedPath); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("cpHTTPClient did not block untrusted URL while frozen: %v", err)
	}
	if _, err := n.cpHTTPClient(time.Second).Get(cpURL + api.RestoreReseedPath); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("cpHTTPClient did not block GET on reseed path while frozen: %v", err)
	}
	hostOverrideReq, err := http.NewRequest(http.MethodPost, cpURL+api.RestoreReseedPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostOverrideReq.Host = "evil.example:8443"
	if _, err := n.cpHTTPClient(time.Second).Do(hostOverrideReq); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("cpHTTPClient did not block req.Host override while frozen: %v", err)
	}
	// RefreshEnrollment and saveIdentityIfUnfrozen fail closed while frozen.
	if err := n.RefreshEnrollment(context.Background()); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("RefreshEnrollment while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	if err := n.saveIdentityIfUnfrozen([]byte("stale-refresh"), time.Now().Add(time.Hour).Unix()); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("saveIdentityIfUnfrozen while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	// CP outage keeps gate frozen.
	if _, err := n.ExecuteRestoreReseed(context.Background(), req, func(context.Context, *api.RestoreReseedRequest) (*api.RestoreReseedResponse, error) {
		return nil, errors.New("connection refused")
	}); err == nil || !n.IsRestoreFrozen() {
		t.Fatalf("expected fail-closed on CP outage: err=%v frozen=%v", err, n.IsRestoreFrozen())
	}
	// nil entropyInjector fails closed with ErrEntropyInjectorMissing.
	n.SetEntropyInjector(nil)
	validResp := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x66}, 32), QuorumMinEpoch: 11, CloneDetected: true}
	if err := api.SignRestoreReseedResponse(validResp, req.CloneNonceHw, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(validResp, req.CloneNonceHw); !errors.Is(err, ErrEntropyInjectorMissing) || !n.IsRestoreFrozen() {
		t.Fatalf("nil injector = %v (frozen=%v), want ErrEntropyInjectorMissing", err, n.IsRestoreFrozen())
	}
	// Cross-clone response swap (signed for wrong nonce) rejected.
	n.SetEntropyInjector(func([]byte) error { return nil })
	otherNonce := bytes.Repeat([]byte{0x77}, 32)
	swapped := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x88}, 32), QuorumMinEpoch: 5}
	if err := api.SignRestoreReseedResponse(swapped, otherNonce, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(swapped, req.CloneNonceHw); err == nil || !n.IsRestoreFrozen() {
		t.Fatal("accepted swapped cross-clone response")
	}
	// Stale quorum_min_epoch rejected.
	n.AdvanceQuorumMinEpoch(10)
	stale := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x88}, 32), QuorumMinEpoch: 9}
	if err := api.SignRestoreReseedResponse(stale, req.CloneNonceHw, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(stale, req.CloneNonceHw); !errors.Is(err, ErrStaleQuorumEpoch) || !n.IsRestoreFrozen() {
		t.Fatalf("stale epoch = %v (frozen=%v), want ErrStaleQuorumEpoch", err, n.IsRestoreFrozen())
	}
	// cloned response carrying oldPeerID-bound fresh_biscuit is rejected.
	oldBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(t0Priv, &tier0ID, oldPID, api.RoleNode, time.Now().Add(time.Hour), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	badFresh := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x66}, 32), QuorumMinEpoch: 11, CloneDetected: true, FreshBiscuit: oldBiscuit}
	if err := api.SignRestoreReseedResponse(badFresh, req.CloneNonceHw, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(badFresh, req.CloneNonceHw); err == nil || !n.IsRestoreFrozen() {
		t.Fatal("accepted cloned response with oldPeerID-bound fresh_biscuit")
	}
	// fresh_biscuit with wrong role or revoked block ID is rejected.
	wrongRoleBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(t0Priv, &tier0ID, oldPID, api.RoleRouter, time.Now().Add(time.Hour), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongRoleResp := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x66}, 32), QuorumMinEpoch: 11, FreshBiscuit: wrongRoleBiscuit}
	if err := api.SignRestoreReseedResponse(wrongRoleResp, req.CloneNonceHw, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(wrongRoleResp, req.CloneNonceHw); err == nil || !n.IsRestoreFrozen() {
		t.Fatal("accepted fresh_biscuit lacking RequiredRole")
	}
	parsedOld, _, err := identity.UnmarshalInbound(oldBiscuit)
	if err != nil {
		t.Fatal(err)
	}
	n.revocations.RevokeBiscuitDigest(parsedOld.RevocationIds()[0], time.Now().Add(time.Hour), time.Now())
	revokedResp := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x66}, 32), QuorumMinEpoch: 11, FreshBiscuit: oldBiscuit}
	if err := api.SignRestoreReseedResponse(revokedResp, req.CloneNonceHw, oldPID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CompleteRestoreReseed(revokedResp, req.CloneNonceHw); err == nil || !n.IsRestoreFrozen() {
		t.Fatal("accepted revoked fresh_biscuit")
	}
	// Injector error keeps gate frozen and does not increment cloneGen.
	n.SetEntropyInjector(func([]byte) error { return errors.New("EPERM") })
	if _, err := n.CompleteRestoreReseed(validResp, req.CloneNonceHw); err == nil || !n.IsRestoreFrozen() || n.CloneGeneration() != 0 {
		t.Fatalf("injector error did not keep gate frozen: err=%v frozen=%v gen=%d", err, n.IsRestoreFrozen(), n.CloneGeneration())
	}
	// Succeeding injector completes Stage 2, clears old twin biscuit, persists
	// divergent key + restore state, and keeps restoreFrozen=true until process restart/re-enrollment.
	n.SetEntropyInjector(func([]byte) error { return nil })
	res, err := n.CompleteRestoreReseed(validResp, req.CloneNonceHw)
	if err != nil {
		t.Fatalf("CompleteRestoreReseed: %v", err)
	}
	if !n.IsRestoreFrozen() || !res.CloneReenrollRequired || res.CloneGeneration != 1 || n.QuorumMinEpoch() != 11 {
		t.Fatalf("unexpected post-clone state: frozen=%v reenroll=%v gen=%d ep=%d", n.IsRestoreFrozen(), res.CloneReenrollRequired, res.CloneGeneration, n.QuorumMinEpoch())
	}
	if got := n.GetIdentity(); len(got) != 0 {
		t.Fatalf("expected old twin biscuit cleared on clone without fresh_biscuit, got %q", string(got))
	}
	if savedKey, kErr := n.Store.LoadKey(); kErr != nil || len(savedKey) == 0 {
		t.Fatalf("divergent key not persisted in store: len=%d err=%v", len(savedKey), kErr)
	}
	if qm, ee, cg, _, ok, rErr := n.Store.LoadRestoreState(); rErr != nil || !ok || qm != 11 || ee != 2 || cg != 1 {
		t.Fatalf("restore state not persisted: qm=%d ee=%d cg=%d ok=%v err=%v", qm, ee, cg, ok, rErr)
	}
	if n.DerivedPeerID() == "" || n.DerivedPeerID() == oldPID {
		t.Fatalf("expected divergent DerivedPeerID, got %s", n.DerivedPeerID())
	}
	if lp, lErr := n.localPeerID(); lErr != nil || lp != res.NewPeerID {
		t.Fatalf("localPeerID() = %s (err=%v), want %s", lp, lErr, res.NewPeerID)
	}
	// SaveRestoreState preserves prior vmgenid when entropyEpoch regresses.
	staleVMGen := bytes.Repeat([]byte{0xcc}, 16)
	if err := n.Store.SaveRestoreState(1, 1, 0, staleVMGen); err != nil {
		t.Fatal(err)
	}
	if qm, ee, cg, gotVM, ok, rErr := n.Store.LoadRestoreState(); rErr != nil || !ok || qm != 11 || ee != 2 || cg != 1 || !bytes.Equal(gotVM, snapVMGen) {
		t.Fatalf("stale SaveRestoreState overwrote state: qm=%d ee=%d cg=%d vm=%x ok=%v err=%v", qm, ee, cg, gotVM, ok, rErr)
	}
	// running node does not hot-swap n.Host; restarting a fresh
	// AgentMeshNode against the same Store recovers the persisted divergent key
	// and monotonic restore state (with cleared twin identity awaiting re-enroll).
	loadedPriv, err := LoadOrGenerateKey(n.Store)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey after clone rotate: %v", err)
	}
	loadedPID, err := peer.IDFromPrivateKey(loadedPriv)
	if err != nil || loadedPID != res.NewPeerID {
		t.Fatalf("loaded peer ID = %s (err=%v), want %s", loadedPID, err, res.NewPeerID)
	}
	restarted, err := NewAgentMeshNode(Options{
		Store:        n.Store,
		PrivKey:      loadedPriv,
		RequiredRole: api.RoleNode,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode after clone rotate: %v", err)
	}
	if restarted.QuorumMinEpoch() != 11 || restarted.EntropyEpoch() != 2 || restarted.CloneGeneration() != 1 || len(restarted.GetIdentity()) != 0 || restarted.IsRestoreFrozen() || restarted.IsCloneReenrollRequired() || !bytes.Equal(restarted.lastVMGenID, snapVMGen) {
		t.Fatalf("restarted node state mismatch: qm=%d ee=%d cg=%d idLen=%d frozen=%v reenroll=%v vm=%x",
			restarted.QuorumMinEpoch(), restarted.EntropyEpoch(), restarted.CloneGeneration(), len(restarted.GetIdentity()), restarted.IsRestoreFrozen(), restarted.IsCloneReenrollRequired(), restarted.lastVMGenID)
	}
	// second restore while cloneReenrollRequired == true:
	// 1) EntropyRead works right after Stage 2 #1 (fresh PRK_1 for current freezeSeq).
	if _, err := n.EntropyRead(tmp[:]); err != nil {
		t.Fatalf("EntropyRead after post-clone Stage 2 = %v, want nil", err)
	}
	// 2) Failed BeginRestoreFreeze advances freezeSeq and blocks EntropyRead permanently until a new Stage 2 completes.
	if _, err := n.BeginRestoreFreeze([]byte("bad"), nil, "", false); err == nil {
		t.Fatal("expected error for invalid vmgenid")
	}
	if _, err := n.EntropyRead(tmp[:]); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("EntropyRead after failed second BeginRestoreFreeze = %v, want ErrRestoreGateFrozen", err)
	}
	// 3) BeginRestoreFreeze with empty oldPeerID prefers DerivedPeerID over n.Host.ID().
	req2, err := n.BeginRestoreFreeze(snapVMGen, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if req2.GetOldPeerId() != res.NewPeerID.String() {
		t.Fatalf("BeginRestoreFreeze old_peer_id = %s, want derived %s", req2.GetOldPeerId(), res.NewPeerID)
	}
	if _, err := n.EntropyRead(tmp[:]); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("EntropyRead while second restore pending = %v, want ErrRestoreGateFrozen", err)
	}
	// 4) Non-cloned Stage 2 #2 while cloneReenrollRequired == true keeps restoreFrozen=true (and CloneReenrollRequired=true),
	// and persists a valid fresh_biscuit matching RequiredRole along with its expiration.
	wantExp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	freshBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(t0Priv, &tier0ID, res.NewPeerID, api.RoleNode, wantExp, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2 := &api.RestoreReseedResponse{QuorumEntropy: bytes.Repeat([]byte{0x7a}, 32), QuorumMinEpoch: 12, CloneDetected: false, FreshBiscuit: freshBiscuit}
	if err := api.SignRestoreReseedResponse(resp2, req2.CloneNonceHw, res.NewPeerID.String(), tier0ID, t0Priv); err != nil {
		t.Fatal(err)
	}
	res2, err := n.CompleteRestoreReseed(resp2, req2.CloneNonceHw)
	if err != nil {
		t.Fatalf("CompleteRestoreReseed(#2): %v", err)
	}
	if !bytes.Equal(n.GetIdentity(), freshBiscuit) {
		t.Fatal("valid fresh_biscuit was not cached after CompleteRestoreReseed")
	}
	if storedID, sErr := n.Store.LoadIdentity(); sErr != nil || !bytes.Equal(storedID, freshBiscuit) {
		t.Fatalf("valid fresh_biscuit not persisted (err=%v len=%d)", sErr, len(storedID))
	}
	if gotExp, eErr := n.Store.LoadIdentityExpiration(); eErr != nil || gotExp != wantExp.Unix() {
		t.Fatalf("stored fresh_biscuit expiration = %d (err=%v), want %d", gotExp, eErr, wantExp.Unix())
	}
	if !n.IsRestoreFrozen() || !n.IsCloneReenrollRequired() || !res2.CloneReenrollRequired {
		t.Fatalf("second non-cloned restore cleared freeze while cloneReenrollRequired: frozen=%v reenroll=%v res.reenroll=%v",
			n.IsRestoreFrozen(), n.IsCloneReenrollRequired(), res2.CloneReenrollRequired)
	}
	if _, err := n.EntropyRead(tmp[:]); err != nil {
		t.Fatalf("EntropyRead after second Stage 2 = %v, want nil", err)
	}
	// failed third BeginRestoreFreeze clears prior pendingRestore so prior response cannot unfreeze.
	req3, err := n.BeginRestoreFreeze(snapVMGen, nil, res.NewPeerID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.BeginRestoreFreeze([]byte("bad"), nil, res.NewPeerID, false); err == nil {
		t.Fatal("expected error for invalid vmgenid")
	}
	if _, err := n.CompleteRestoreReseed(validResp, req3.CloneNonceHw); err == nil || !n.IsRestoreFrozen() {
		t.Fatal("prior pendingRestore survived failed BeginRestoreFreeze")
	}
}

func TestAuthHandshakeQuorumMinEpochAndFrozen(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hServer, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hServer.Close() }()
	hClient, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hClient.Close() }()
	if err := hClient.Connect(context.Background(), peer.AddrInfo{ID: hServer.ID(), Addrs: hServer.Addrs()}); err != nil {
		t.Fatal(err)
	}

	clientTok, err := identity.MintBootstrapBiscuitToken(cpPriv, hClient.ID(), api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverTok, err := identity.MintBootstrapBiscuitToken(cpPriv, hServer.ID(), api.RoleRouter, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	rl, err := ratelimit.NewPeerRateLimiterWithRate(1024, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	srvNode := &AgentMeshNode{
		Host:                 hServer,
		authenticatedRouters: make(map[peer.ID]bool),
		trustedKeys:          []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}},
		BiscuitTimeout:       time.Second,
		rateLimiter:          rl,
	}
	srvNode.SetIdentityCache(serverTok)
	srvNode.AdvanceQuorumMinEpoch(7)
	hServer.SetStreamHandler("/test/auth", srvNode.HandleAuthHandshake)
	hServer.SetStreamHandler("/test/mw", srvNode.WithBiscuitAuth(func(s network.Stream, _ RequestContext) {
		_ = s.Close()
	}))

	sendFrame := func(ep uint64) (*api.AuthResponse, error) {
		s, err := hClient.NewStream(context.Background(), hServer.ID(), "/test/auth")
		if err != nil {
			return nil, err
		}
		defer func() { _ = s.Close() }()
		_ = s.SetDeadline(time.Now().Add(2 * time.Second))
		raw, _ := proto.Marshal(&api.AuthFrame{Biscuit: clientTok, QuorumMinEpoch: ep})
		if err := msgio.NewVarintWriter(s).WriteMsg(raw); err != nil {
			return nil, err
		}
		msg, err := msgio.NewVarintReaderSize(s, 64*1024).ReadMsg()
		if err != nil {
			return nil, err
		}
		var resp api.AuthResponse
		if err := proto.Unmarshal(msg, &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}

	// Stale AuthFrame quorum_min_epoch (6 < 7) rejected (stream closed without ACK).
	if resp, err := sendFrame(6); err == nil && resp.Success {
		t.Fatal("accepted stale AuthFrame quorum_min_epoch 6 < 7")
	}
	// Matching quorum_min_epoch (7) accepted and stamps 7 on AuthResponse.
	resp, err := sendFrame(7)
	if err != nil || !resp.Success || resp.GetQuorumMinEpoch() != 7 {
		t.Fatalf("epoch 7 handshake: resp=%+v err=%v", resp, err)
	}
	// Frozen server rejects even matching quorum_min_epoch.
	srvNode.restoreFrozen.Store(true)
	if resp, err := sendFrame(7); err == nil && resp.Success {
		t.Fatal("frozen server accepted AuthFrame")
	}
	srvNode.restoreFrozen.Store(false)

	// Outgoing performRouterAuthHandshakeWithTags rejects stale AuthResponse (7 < 9).
	cliNode := &AgentMeshNode{
		Host:                 hClient,
		authenticatedRouters: make(map[peer.ID]bool),
		trustedKeys:          []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}},
		BiscuitTimeout:       time.Second,
	}
	cliNode.AdvanceQuorumMinEpoch(9)
	s, err := hClient.NewStream(context.Background(), hServer.ID(), "/test/auth")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, _, err := cliNode.performRouterAuthHandshakeWithTags(s, clientTok, hServer.ID()); !errors.Is(err, ErrFatalAuth) {
		t.Fatalf("expected ErrFatalAuth on stale AuthResponse (7 < 9), got %v", err)
	}
	// AuthMiddleware also rejects stale AuthFrame quorum_min_epoch (6 < 7).
	smw, err := hClient.NewStream(context.Background(), hServer.ID(), "/test/mw")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = smw.Close() }()
	_ = smw.SetDeadline(time.Now().Add(2 * time.Second))
	rawMW, _ := proto.Marshal(&api.AuthFrame{Biscuit: clientTok, QuorumMinEpoch: 6})
	_ = msgio.NewVarintWriter(smw).WriteMsg(rawMW)
	if msg, rErr := msgio.NewVarintReaderSize(smw, 64*1024).ReadMsg(); rErr == nil {
		var r api.AuthResponse
		_ = proto.Unmarshal(msg, &r)
		if r.Success {
			t.Fatal("AuthMiddleware accepted stale AuthFrame quorum_min_epoch 6 < 7")
		}
		if r.GetQuorumMinEpoch() != 0 {
			t.Fatalf("AuthMiddleware leaked QuorumMinEpoch=%d on failure response", r.GetQuorumMinEpoch())
		}
		if r.GetError() != ErrStaleQuorumEpoch.Error() || strings.Contains(r.GetError(), "7") {
			t.Fatalf("AuthMiddleware leaked numeric floor in Error=%q, want %q", r.GetError(), ErrStaleQuorumEpoch.Error())
		}
	}
}
