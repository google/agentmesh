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

package router

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
)

func TestStratifiedDirectorySignedDocumentsAndUnsealedRejection(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	r := newDirectoryRouter(t)
	r.keysMu.Lock()
	r.trustedPublicKeys = []ed25519.PublicKey{cpPub}
	r.keysMu.Unlock()
	r.rosterMu.Lock()
	r.directory = api.DirectorySettings{
		Replication: 3,
		Reprovide:   time.Minute,
		RecordTTL:   10 * time.Minute,
		QuorumW:     1,
		QuorumR:     1,
	}
	r.quorumEpoch = 5
	r.rosterMu.Unlock()
	r.records = newRecordStore(10 * time.Minute)
	policyRules, _ := api.BuildPolicyRules([]*api.PolicyRole{{
		Name:                  api.RoleNode,
		AllowIngressDocuments: true,
	}}, []*api.PolicyBinding{{
		Role:    api.RoleNode,
		Members: []string{api.SystemAuthenticated},
	}})
	rules := api.PolicyRuleTexts(policyRules)
	parsedRules, err := api.ParseDatalogRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	r.policy.Store(&meshPolicy{rules: parsedRules, texts: rules, epoch: 1})

	provider, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	provPriv := provider.Peerstore().PrivKey(provider.ID())
	provSigner, err := api.SignerFromLibp2pPrivKey(provPriv)
	if err != nil {
		t.Fatal(err)
	}
	rawBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, provider.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealedBiscuit, err := identity.SealBiscuitForWire(rawBiscuit)
	if err != nil {
		t.Fatal(err)
	}
	addrStr := provider.Addrs()[0].String() + "/p2p/" + provider.ID().String()
	peerKey := api.PeerKey(provider.ID())

	// 1. Unsealed ProviderBiscuit MUST be rejected on directoryProvide.
	unsealedSR := &api.SignedProviderRecord{
		Key:             peerKey,
		ProviderPeerId:  provider.ID().String(),
		Addrs:           []string{addrStr},
		ProviderBiscuit: rawBiscuit,
		SeqNo:           1,
		Epoch:           5,
		ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
	}
	if err := api.SignProviderRecord(unsealedSR, provSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := r.directoryProvide(t.Context(), provider.ID(), &api.DirectoryProvide{
		Key:          peerKey,
		Addrs:        []string{addrStr},
		SignedRecord: unsealedSR,
	}); err == nil {
		t.Fatal("directoryProvide accepted unsealed ProviderBiscuit")
	}

	// 2. Stratified Provide with SignedRecord + SignedIngressDocuments succeeds and returns Documents on FindPeer.
	docsV2, err := api.SignIngressDocuments(provPriv, provider.ID(), []*api.IngressDocument{{
		Path:        "jwks.json",
		ContentType: "application/json",
		Body:        []byte(`{"keys":[]}`),
	}}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sealedSR := &api.SignedProviderRecord{
		Key:             peerKey,
		ProviderPeerId:  provider.ID().String(),
		Addrs:           []string{addrStr},
		ProviderBiscuit: sealedBiscuit,
		SeqNo:           1,
		Epoch:           5,
		ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
	}
	if err := api.SignProviderRecord(sealedSR, provSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := r.directoryProvide(t.Context(), provider.ID(), &api.DirectoryProvide{
		Key:          peerKey,
		Addrs:        []string{addrStr},
		Documents:    docsV2,
		SignedRecord: sealedSR,
	}); err != nil {
		t.Fatalf("stratified directoryProvide with signed documents: %v", err)
	}

	entries := r.records.providerEntries(peerKey, now)
	recs := r.freshRecords(entries, 10)
	if len(recs) != 1 || recs[0].GetDocuments() == nil {
		t.Fatalf("freshRecords omitted Documents on signed record: %+v", recs)
	}

	// 3. Anti-rollback: older signed documents on seq=2 MUST be rejected.
	docsV1, err := api.SignIngressDocuments(provPriv, provider.ID(), []*api.IngressDocument{{
		Path:        "jwks.json",
		ContentType: "application/json",
		Body:        []byte(`{"keys":["old"]}`),
	}}, now.Add(-2*time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sealedSR2 := &api.SignedProviderRecord{
		Key:             peerKey,
		ProviderPeerId:  provider.ID().String(),
		Addrs:           []string{addrStr},
		ProviderBiscuit: sealedBiscuit,
		SeqNo:           2,
		Epoch:           5,
		ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
	}
	if err := api.SignProviderRecord(sealedSR2, provSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := r.directoryProvide(t.Context(), provider.ID(), &api.DirectoryProvide{
		Key:          peerKey,
		Addrs:        []string{addrStr},
		Documents:    docsV1,
		SignedRecord: sealedSR2,
	}); err == nil {
		t.Fatal("stratified directoryProvide accepted rolled-back ingress documents")
	}
}

func TestRouterHWTierDowngradeClosesPeerAndSaltInstallAndWALDefense(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := newDirectoryRouter(t)
	r.keysMu.Lock()
	r.trustedPublicKeys = []ed25519.PublicKey{cpPub}
	r.keysMu.Unlock()

	peerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peerHost.Close() })
	if err := r.Host.Connect(t.Context(), peer.AddrInfo{ID: peerHost.ID(), Addrs: peerHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	r.peerRouters.Store(peerHost.ID(), true)
	r.authenticatedPeers.Store(peerHost.ID(), now.Add(time.Hour))

	ev := &api.MeshEvent{
		Type:             api.MeshEvent_HW_TIER_DOWNGRADED,
		PeerId:           peerHost.ID().String(),
		DowngradedHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
		EventTime:        timestamppb.New(now),
	}
	if err := api.SignMeshEvent(ev, 0, cpPriv, now); err != nil {
		t.Fatal(err)
	}
	if applied, err := r.applyVerifiedRevocationEvent(ev); err != nil || !applied {
		t.Fatalf("applyVerifiedRevocationEvent(HW_TIER_DOWNGRADED): applied=%v err=%v", applied, err)
	}
	if _, ok := r.peerRouters.Load(peerHost.ID()); ok {
		t.Fatal("HW_TIER_DOWNGRADED failed to remove peer from peerRouters")
	}
	if r.Host.Network().Connectedness(peerHost.ID()) == network.Connected {
		t.Fatal("HW_TIER_DOWNGRADED failed to close libp2p connection to downgraded peer")
	}

	// Verify applyControlPlaneInfo installs 32-byte salt on default UNSPECIFIED-stratum router
	// with empty routers list without wiping an existing roster.
	existingRoster := []*api.RouterInfo{{
		PeerId:  peerHost.ID().String(),
		Stratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE,
	}}
	r.rosterMu.Lock()
	r.stratum0Roster = existingRoster
	r.rosterMu.Unlock()

	salt := bytes.Repeat([]byte{0xab}, api.KademliaEpochSaltBytes)
	info := &api.ControlPlaneInfoResponse{
		QuorumEpoch:       9,
		KademliaEpochSalt: salt,
	}
	if err := api.SignControlPlaneInfo(info, 0, cpPriv, now); err != nil {
		t.Fatal(err)
	}
	if err := r.applyControlPlaneInfo(info, now); err != nil {
		t.Fatalf("applyControlPlaneInfo(salt-only): %v", err)
	}
	r.rosterMu.RLock()
	gotSalt := r.kademliaEpochSalt
	gotRosterLen := len(r.stratum0Roster)
	r.rosterMu.RUnlock()
	if !bytes.Equal(gotSalt, salt) {
		t.Fatalf("applyControlPlaneInfo did not install epoch salt on default-stratum router: got %x", gotSalt)
	}
	if gotRosterLen != 1 {
		t.Fatalf("applyControlPlaneInfo with empty routers wiped existing roster (len=%d)", gotRosterLen)
	}

	// Verify persistAndApplyDefenseBatchLocked does not mutate in-memory defense maps on WAL failure.
	walPath := filepath.Join(t.TempDir(), "dir.db")
	rs, _, err := newRecordStoreWithWAL(5*time.Minute, walPath, now)
	if err != nil {
		t.Fatal(err)
	}
	// Close underlying bbolt DB directly (while leaving rs.closed == false) to force db.Update error.
	if err := rs.db.Close(); err != nil {
		t.Fatal(err)
	}
	prep, err := prepareDefenseBlob(&SuppressionDefenseRecord{Event: ev})
	if err != nil {
		t.Fatal(err)
	}
	rs.mu.Lock()
	walErr := rs.persistAndApplyDefenseBatchLocked(
		nil,
		[]struct {
			keyStr string
			dirKey []byte
			p      peer.ID
			prep   *preparedDefense
			exp    time.Time
		}{{keyStr: "k", dirKey: []byte("k"), p: peerHost.ID(), prep: prep, exp: now.Add(time.Minute)}},
		nil, nil,
		map[[sha256.Size]byte]*defenseBlobWrite{prep.digest: {prep: prep, maxExpiry: now.Add(time.Minute)}},
		nil,
	)
	blobCount := len(rs.defenseBlobs)
	defCount := rs.totalDefenses
	rs.mu.Unlock()
	if walErr == nil {
		t.Fatal("expected WAL error from closed bbolt DB")
	}
	if blobCount != 0 || defCount != 0 {
		t.Fatalf("in-memory defense maps mutated despite WAL failure: blobs=%d defs=%d", blobCount, defCount)
	}
}

func TestIngressForgedTokenFloodRateLimitedBeforeCrypto(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := newDirectoryRouter(t)
	r.config.ControlPlaneURL = "https://hub.example.com"
	r.config.BiscuitTimeout = 2 * time.Second
	limiter, err := ratelimit.NewPeerRateLimiterWithRate(128, 0.01, 2)
	if err != nil {
		t.Fatal(err)
	}
	r.ingressLimiter = limiter
	r.isReady.Store(true)
	r.keysMu.Lock()
	r.trustedPublicKeys = []ed25519.PublicKey{cpPub}
	r.keysMu.Unlock()

	provider, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })

	// Mint a syntactically valid Biscuit signed by an untrusted key to simulate a forged Bearer token.
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forgedRaw, err := identity.MintDelegatedBiscuitToken(attackerPriv, jwt.MapClaims{"sub": "attacker"}, provider.ID(), time.Now().Add(time.Hour), []string{"caller"}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	forgedHdr := "Bearer " + base64.StdEncoding.EncodeToString(forgedRaw)

	h := r.IngressHandler()
	targetPath := "/ingress/" + provider.ID().String() + "/a2a/echo"

	// First 2 requests exhaust the unauth IP burst; subsequent requests MUST return 429 before Biscuit verification.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, targetPath, strings.NewReader(`{}`))
		req.RemoteAddr = "198.51.100.99:12345"
		req.Header.Set("Authorization", forgedHdr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("forged req %d unexpectedly rate limited before burst exhausted", i+1)
		}
	}
	if refund, ok := r.ingressLimiter.TryReserve("unauth:198.51.100.99"); ok {
		refund()
		t.Fatal("expected unauth:198.51.100.99 bucket to be exhausted after burst")
	}
	// Even a valid-looking Bearer token from the flooded IP is short-circuited to 429 pre-crypto.
	validRaw, err := identity.MintDelegatedBiscuitToken(cpPriv, jwt.MapClaims{"sub": "victim"}, provider.ID(), time.Now().Add(time.Hour), []string{"caller"}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	floodReq := httptest.NewRequest(http.MethodPost, targetPath, strings.NewReader(`{}`))
	floodReq.RemoteAddr = "198.51.100.99:12346"
	floodReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(validRaw))
	floodRec := httptest.NewRecorder()
	h.ServeHTTP(floodRec, floodReq)
	if floodRec.Code != http.StatusTooManyRequests {
		t.Fatalf("request from exhausted unauth IP = %d, want 429", floodRec.Code)
	}

	// Concurrent forged-token wave from a fresh IP MUST stay within burst (2) before crypto.
	t.Run("concurrent forged token wave stays within burst", func(t *testing.T) {
		const workers = 20
		start := make(chan struct{})
		var wg sync.WaitGroup
		var rateLimited atomic.Int32
		var passedPreAuth atomic.Int32
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req := httptest.NewRequest(http.MethodPost, targetPath, strings.NewReader(`{}`))
				req.RemoteAddr = "198.51.100.120:20000"
				req.Header.Set("Authorization", forgedHdr)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code == http.StatusTooManyRequests {
					rateLimited.Add(1)
				} else {
					passedPreAuth.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if passedPreAuth.Load() > 2 {
			t.Fatalf("concurrent forged wave let %d requests past burst=2 (429=%d)", passedPreAuth.Load(), rateLimited.Load())
		}
		if rateLimited.Load() < workers-2 {
			t.Fatalf("concurrent forged wave rate limited %d/%d requests, want >= %d", rateLimited.Load(), workers, workers-2)
		}
	})

	// Valid Bearer tokens from a shared NAT IP refund the unauth IP bucket and use their own Biscuit bucket.
	t.Run("valid bearer refunds unauth IP bucket for shared NAT callers", func(t *testing.T) {
		for i := 0; i < 4; i++ {
			tok, err := identity.MintDelegatedBiscuitToken(cpPriv, jwt.MapClaims{"sub": "nat-user"}, provider.ID(), time.Now().Add(time.Hour), []string{"caller"}, nil, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, targetPath, strings.NewReader(`{}`))
			req.RemoteAddr = "198.51.100.130:21000"
			req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(tok))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				t.Fatalf("valid caller %d behind shared NAT unexpectedly got 429", i)
			}
		}
	})
}

func TestStratum1RemoteIngressDocumentsHonorsPolicyRevocation(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := newDirectoryRouter(t)
	r.config.Stratum = api.NetworkStratum_NETWORK_STRATUM_1_EDGE
	r.isReady.Store(true)
	r.keysMu.Lock()
	r.trustedPublicKeys = []ed25519.PublicKey{cpPub}
	r.keysMu.Unlock()
	r.rosterMu.Lock()
	r.directory = api.DirectorySettings{
		Replication: 3,
		Reprovide:   time.Minute,
		RecordTTL:   10 * time.Minute,
		QuorumW:     1,
		QuorumR:     1,
	}
	r.quorumEpoch = 5
	r.rosterMu.Unlock()
	r.records = newRecordStore(10 * time.Minute)

	setPolicy := func(allowDocs bool) {
		t.Helper()
		policyRules, _ := api.BuildPolicyRules([]*api.PolicyRole{{
			Name:                  api.RoleNode,
			AllowIngressDocuments: allowDocs,
		}}, []*api.PolicyBinding{{
			Role:    api.RoleNode,
			Members: []string{api.SystemAuthenticated},
		}})
		texts := api.PolicyRuleTexts(policyRules)
		parsed, err := api.ParseDatalogRules(texts)
		if err != nil {
			t.Fatal(err)
		}
		r.policy.Store(&meshPolicy{rules: parsed, texts: texts, epoch: 1})
	}
	setPolicy(true)

	provider, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	provPriv := provider.Peerstore().PrivKey(provider.ID())
	provSigner, err := api.SignerFromLibp2pPrivKey(provPriv)
	if err != nil {
		t.Fatal(err)
	}
	rawBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, provider.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealedBiscuit, err := identity.SealBiscuitForWire(rawBiscuit)
	if err != nil {
		t.Fatal(err)
	}
	addrStr := provider.Addrs()[0].String() + "/p2p/" + provider.ID().String()
	peerKey := api.PeerKey(provider.ID())
	docs, err := api.SignIngressDocuments(provPriv, provider.ID(), []*api.IngressDocument{{
		Path:        "jwks.json",
		ContentType: "application/json",
		Body:        []byte(`{"keys":[]}`),
	}}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sr := &api.SignedProviderRecord{
		Key:             peerKey,
		ProviderPeerId:  provider.ID().String(),
		Addrs:           []string{addrStr},
		ProviderBiscuit: sealedBiscuit,
		SeqNo:           1,
		Epoch:           5,
		ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
	}
	if err := api.SignProviderRecord(sr, provSigner); err != nil {
		t.Fatal(err)
	}
	// Provide record WITHOUT holding provider in r.credentials (remote Stratum-1 member).
	if _, err := r.directoryProvide(t.Context(), provider.ID(), &api.DirectoryProvide{
		Key:          peerKey,
		Addrs:        []string{addrStr},
		Documents:    docs,
		SignedRecord: sr,
	}); err != nil {
		t.Fatalf("directoryProvide: %v", err)
	}
	if _, hasCred := r.credentials.Load(provider.ID()); hasCred {
		t.Fatal("expected remote provider to have no live credential on Stratum-1 edge router")
	}

	h := r.IngressHandler()
	docPath := "/ingress/" + provider.ID().String() + "/jwks.json"

	// Allowed policy serves document cleanly.
	recAllow := httptest.NewRecorder()
	h.ServeHTTP(recAllow, httptest.NewRequest(http.MethodGet, docPath, nil))
	if recAllow.Code != http.StatusOK {
		t.Fatalf("GET %s with allowed policy = %d (%s), want 200", docPath, recAllow.Code, recAllow.Body.String())
	}

	// Revoke AllowIngressDocuments in mesh policy: direct document fetch MUST fail closed immediately
	// even before sweepRevokedIngressDocuments runs.
	setPolicy(false)
	recDeny := httptest.NewRecorder()
	h.ServeHTTP(recDeny, httptest.NewRequest(http.MethodGet, docPath, nil))
	if recDeny.Code != http.StatusNotFound {
		t.Fatalf("GET %s after policy revocation = %d, want 404", docPath, recDeny.Code)
	}

	// Lookup and sweep MUST strip Documents while preserving the signed provider record itself.
	r.sweepRevokedIngressDocuments()
	recs, _, err := r.lookupProvidersWithOpts(t.Context(), "", peerKey, directoryMaxLimit, false)
	if err != nil {
		t.Fatalf("lookupProvidersWithOpts after policy revocation: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("lookupProvidersWithOpts returned %d records, want 1", len(recs))
	}
	if recs[0].GetDocuments() != nil {
		t.Fatalf("lookupProvidersWithOpts leaked Documents after policy revocation")
	}
	if recs[0].GetSignedRecord() == nil {
		t.Fatalf("sweepRevokedIngressDocuments dropped SignedRecord in stratified mode")
	}
}

func TestRouterIsStratifiedMode(t *testing.T) {
	salt := bytes.Repeat([]byte{0x42}, api.KademliaEpochSaltBytes)
	tests := []struct {
		name  string
		setup func(r *Router)
		want  bool
	}{
		{
			name:  "default legacy router with epoch salt only stays non-stratified",
			setup: func(r *Router) { r.kademliaEpochSalt = salt },
			want:  false,
		},
		{
			name: "quorum settings enable stratified mode",
			setup: func(r *Router) {
				r.directory.QuorumW = 2
				r.directory.QuorumR = 2
			},
			want: true,
		},
		{
			name: "stratum-0 config enables stratified mode",
			setup: func(r *Router) {
				r.config.Stratum = api.NetworkStratum_NETWORK_STRATUM_0_CORE
			},
			want: true,
		},
		{
			name: "stratum-1 edge config enables stratified mode",
			setup: func(r *Router) {
				r.config.Stratum = api.NetworkStratum_NETWORK_STRATUM_1_EDGE
			},
			want: true,
		},
		{
			name: "stratum-0 roster enables stratified mode",
			setup: func(r *Router) {
				r.stratum0Roster = []*api.RouterInfo{{PeerId: "p1", Stratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE}}
			},
			want: true,
		},
		{
			name: "active partition cert enables stratified mode",
			setup: func(r *Router) {
				r.activePartitionCert = &api.PartitionSubEpochCert{SubEpoch: 1}
			},
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Router{}
			tc.setup(r)
			if got := r.isStratifiedMode(); got != tc.want {
				t.Fatalf("isStratifiedMode() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRouterStratifiedRejectsNonEd25519AndFIPSPartitionAdoption(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPriv, _, err := libp2pcrypto.GenerateECDSAKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	info := &api.ControlPlaneInfoResponse{
		QuorumEpoch:       2,
		KademliaEpochSalt: bytes.Repeat([]byte{0x55}, api.KademliaEpochSaltBytes),
		Directory: &api.DirectoryParameters{
			QuorumW: 2,
			QuorumR: 2,
		},
	}
	if err := api.SignControlPlaneInfo(info, 0, cpPriv, now); err != nil {
		t.Fatal(err)
	}

	r := &Router{
		privKey:           ecdsaPriv,
		trustedPublicKeys: []ed25519.PublicKey{cpPub},
	}
	if err := r.applyControlPlaneInfo(info, now); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("applyControlPlaneInfo with ECDSA key in stratified mode = %v, want Ed25519 error", err)
	}

	fipsRouter := &Router{config: Options{FIPS: true}}
	if err := fipsRouter.AdoptPartitionSubEpochCert(&api.PartitionSubEpochCert{BaseQuorumEpoch: 1, SubEpoch: 1}, now); !errors.Is(err, api.ErrECVRFDisabledInFIPS) {
		t.Fatalf("AdoptPartitionSubEpochCert with FIPS=true = %v, want ErrECVRFDisabledInFIPS", err)
	}
}
