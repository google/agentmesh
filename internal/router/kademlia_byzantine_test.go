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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	kb "github.com/libp2p/go-libp2p-kbucket"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	bbolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
)

type stratifiedTestRouter struct {
	r       *Router
	vrfPriv *ecdsa.PrivateKey
	info    *api.RouterInfo
}

func newStratifiedTestRouter(t *testing.T, cpPub ed25519.PublicKey, stratum api.NetworkStratum, hwFamily, opDomain, walPath string) stratifiedTestRouter {
	t.Helper()
	r := newDirectoryRouter(t)
	r.config.Stratum = stratum
	r.directory = api.DirectorySettings{
		Replication:          7,
		Reprovide:            5 * time.Minute,
		RecordTTL:            15 * time.Minute,
		QuorumW:              5,
		QuorumR:              5,
		MaxPerHWFamily:       3,
		MaxPerOperator:       3,
		MinDomains:           3,
		MaxPartitionHorizon:  30 * time.Minute,
		MinPartitionStratum0: 5,
		MinPartitionDomains:  3,
	}
	r.keysMu.Lock()
	r.trustedPublicKeys = []ed25519.PublicKey{cpPub}
	r.keysMu.Unlock()
	r.privKey = r.Host.Peerstore().PrivKey(r.Host.ID())
	if walPath != "" {
		rs, _, err := newRecordStoreWithWAL(r.directory.RecordTTL, walPath, time.Now())
		if err != nil {
			t.Fatalf("newRecordStoreWithWAL: %v", err)
		}
		t.Cleanup(func() { _ = rs.close() })
		r.records = rs
	}
	vrfPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vrfPub, err := api.ECVRFEncodePublicKey(&vrfPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := r.privKey.GetPublic().Raw()
	if err != nil {
		t.Fatal(err)
	}
	hwHash := sha256.Sum256(append([]byte("stratified-hw:"), pubBytes...))
	ingressURL := ""
	if stratum == api.NetworkStratum_NETWORK_STRATUM_1_EDGE {
		ingressURL = "https://edge.example.invalid/ingress"
	}
	return stratifiedTestRouter{
		r:       r,
		vrfPriv: vrfPriv,
		info: &api.RouterInfo{
			PeerId:           r.Host.ID().String(),
			Stratum:          stratum,
			HwTier:           api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			HwFamily:         hwFamily,
			OperatorDomain:   opDomain,
			HwKeyHash:        hwHash[:],
			IngressUrl:       ingressURL,
			VrfPublicKeyP256: vrfPub,
		},
	}
}

func attachWithCPBiscuit(t *testing.T, cpPriv ed25519.PrivateKey, routers []*Router, publish ...string) (host.Host, []byte) {
	t.Helper()
	m := newClient(t, routers[0])
	pub := cpPriv.Public().(ed25519.PublicKey)
	role := &api.PolicyRole{Name: "member", AllowedPublish: publish}
	tok, _, err := identity.MintBiscuitToken(cpPriv, jwt.MapClaims{"sub": "member"}, nil, m.ID(), time.Now().Add(time.Hour), []string{"member"}, []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := biscuit.Unmarshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range routers {
		if i > 0 {
			if err := m.Connect(t.Context(), peer.AddrInfo{ID: r.Host.ID(), Addrs: r.Host.Addrs()}); err != nil {
				t.Fatal(err)
			}
		}
		r.authenticatedPeers.Store(m.ID(), time.Now().Add(time.Hour))
		r.credentials.Store(m.ID(), memberCredential{biscuit: b, key: pub})
	}
	return m, tok
}

func makeSignedRecord(t *testing.T, m host.Host, biscuitBytes, key []byte, service string, addrs []string, seq, epoch uint64, exp time.Time) *api.SignedProviderRecord {
	t.Helper()
	signer, err := api.SignerFromLibp2pPrivKey(m.Peerstore().PrivKey(m.ID()))
	if err != nil {
		t.Fatal(err)
	}
	sealedBiscuit, err := identity.SealBiscuitForWire(biscuitBytes)
	if err != nil {
		t.Fatal(err)
	}
	sr := &api.SignedProviderRecord{
		Key:             key,
		ProviderPeerId:  m.ID().String(),
		Service:         service,
		Addrs:           addrs,
		ProviderBiscuit: sealedBiscuit,
		SeqNo:           seq,
		Epoch:           epoch,
		ExpireTime:      timestamppb.New(exp),
	}
	if err := api.SignProviderRecord(sr, signer); err != nil {
		t.Fatal(err)
	}
	return sr
}

// TestStratifiedKademliaByzantineDefense validates stratified directory end-to-end on
// a 7-router Stratum-0 core across 3 silicon domains (K=7, W=R=5, f=2) plus 1
// excluded Stratum-1 edge router.
func TestStratifiedKademliaByzantineDefense(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const epoch uint64 = 12
	epochSalt := make([]byte, api.KademliaEpochSaltBytes)
	if _, err := rand.Read(epochSalt); err != nil {
		t.Fatal(err)
	}

	families := []string{"amd-sev-snp", "intel-tdx", "arm-cca", "amd-sev-snp", "intel-tdx", "arm-cca", "amd-sev-snp"}
	ops := []string{"op-a", "op-b", "op-c", "op-d", "op-e", "op-f", "op-g"}
	core := make([]stratifiedTestRouter, 7)
	coreRouters := make([]*Router, 7)
	roster := make([]*api.RouterInfo, 0, 8)
	walDir := t.TempDir()
	wal0 := filepath.Join(walDir, "r0.wal")
	for i := 0; i < 7; i++ {
		wp := filepath.Join(walDir, fmt.Sprintf("r%d.wal", i))
		core[i] = newStratifiedTestRouter(t, cpPub, api.NetworkStratum_NETWORK_STRATUM_0_CORE, families[i], ops[i], wp)
		coreRouters[i] = core[i].r
		roster = append(roster, core[i].info)
	}
	edge := newStratifiedTestRouter(t, cpPub, api.NetworkStratum_NETWORK_STRATUM_1_EDGE, "amd-sev-snp", "op-edge", "")
	roster = append(roster, edge.info)

	// Install roster before federation so DHT routing table filters exclude edge.
	for _, c := range core {
		if err := c.r.SetDirectoryRoster(epoch, epochSalt, roster); err != nil {
			t.Fatal(err)
		}
	}
	if err := edge.r.SetDirectoryRoster(epoch, epochSalt, roster); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		for j := i + 1; j < 7; j++ {
			federate(t, core[i].r, core[j].r)
		}
		federate(t, core[i].r, edge.r)
	}

	svcKey, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "ledger")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("Stratum0RefusesIngressAndExcludesStratum1Edge", func(t *testing.T) {
		badCfg := Options{
			Stratum:     api.NetworkStratum_NETWORK_STRATUM_0_CORE,
			IngressAddr: "127.0.0.1:0",
		}
		badCfg.Default()
		if err := badCfg.Validate(); err == nil {
			t.Fatal("expected Stratum-0 config with IngressAddr to fail validation")
		}
		badFallback := Options{
			Stratum:             api.NetworkStratum_NETWORK_STRATUM_0_CORE,
			HTTPFallbackHandler: http.NotFoundHandler(),
		}
		badFallback.Default()
		if err := badFallback.Validate(); err == nil {
			t.Fatal("expected Stratum-0 config with HTTPFallbackHandler to fail validation")
		}
		recBare := httptest.NewRecorder()
		core[0].r.IngressHandler().ServeHTTP(recBare, httptest.NewRequest(http.MethodGet, "/ingress", nil))
		if recBare.Code != http.StatusForbidden {
			t.Fatalf("Stratum-0 /ingress status = %d, want 403 (no redirect)", recBare.Code)
		}
		rec := httptest.NewRecorder()
		core[0].r.IngressHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ingress/mcp/ledger", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Stratum-0 /ingress/ status = %d, want 403", rec.Code)
		}
		for i, c := range core {
			if c.r.DHT.RoutingTable().Find(edge.r.Host.ID()) != "" {
				t.Fatalf("Stratum-0 router %d admitted Stratum-1 edge into DHT routing table", i)
			}
			if c.r.isStratum0PeerRouter(edge.r.Host.ID()) {
				t.Fatalf("Stratum-0 router %d treats Stratum-1 edge as Stratum-0", i)
			}
		}
		// Stratum-1 edge cannot perform placed=true writes on a Stratum-0 router.
		member, tok := attachWithCPBiscuit(t, cpPriv, coreRouters[:1], "mcp://ledger")
		addr := member.Addrs()[0].String() + "/p2p/" + member.ID().String()
		sr := makeSignedRecord(t, member, tok, svcKey, "mcp://ledger", []string{addr}, 1, epoch, time.Now().Add(15*time.Minute))
		resp := ask(t, edge.r.Host, core[0].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          svcKey,
				Provider:     member.ID().String(),
				Service:      "mcp://ledger",
				Addrs:        []string{addr},
				SignedRecord: sr,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected Stratum-1 edge placed=true provide to be refused")
		}
	})

	t.Run("PeerIDGrindingDefeatedByEpochSalt", func(t *testing.T) {
		xorID := func(a, b kb.ID) []byte {
			out := make([]byte, len(a))
			for i := range out {
				out[i] = a[i] ^ b[i]
			}
			return out
		}
		targetLegacy := kb.ConvertKey(string(svcKey))
		// Grind 50k candidate IDs offline against static legacy ServiceKey.
		type grindCand struct {
			pid  peer.ID
			dist []byte
		}
		best := make([]grindCand, 0, 3)
		const trials = 50000
		var seed [32]byte
		for i := 0; i < trials; i++ {
			seed[0] = byte(i)
			seed[1] = byte(i >> 8)
			seed[2] = byte(i >> 16)
			pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
			lp, err := crypto.UnmarshalEd25519PublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			pid, err := peer.IDFromPublicKey(lp)
			if err != nil {
				t.Fatal(err)
			}
			d := xorID(kb.ConvertPeerID(pid), targetLegacy)
			if len(best) < 3 {
				best = append(best, grindCand{pid: pid, dist: d})
				slices.SortFunc(best, func(a, b grindCand) int { return bytes.Compare(a.dist, b.dist) })
			} else if bytes.Compare(d, best[2].dist) < 0 {
				best[2] = grindCand{pid: pid, dist: d}
				slices.SortFunc(best, func(a, b grindCand) int { return bytes.Compare(a.dist, b.dist) })
			}
		}
		// Under legacy XOR (no epoch salt), verify all 3 ground peers beat at least
		// 6 of 7 honest core routers (near-certain with 50k offline trials).
		honestBeaten := 0
		for _, c := range core {
			hd := xorID(kb.ConvertPeerID(c.r.Host.ID()), targetLegacy)
			if bytes.Compare(best[2].dist, hd) < 0 {
				honestBeaten++
			}
		}
		if honestBeaten < 5 {
			t.Fatalf("expected 50k offline grinding to dominate legacy XOR, beat only %d/7 honest routers", honestBeaten)
		}

		// Under fresh unpredictable epoch salt + hw_family diversity, the 3 ground
		// peers (same attacker hw_family cap=3, even if registered) are rejected
		// from capturing a 3-domain committee of size 7 with minDomains=3.
		augmented := slices.Clone(roster[:7])
		for idx, g := range best {
			hw := sha256.Sum256([]byte(fmt.Sprintf("attacker-hw-%d", idx)))
			augmented = append(augmented, &api.RouterInfo{
				PeerId:         g.pid.String(),
				Stratum:        api.NetworkStratum_NETWORK_STRATUM_0_CORE,
				HwTier:         api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
				HwFamily:       "attacker-emu",
				OperatorDomain: "op-attacker",
				HwKeyHash:      hw[:],
			})
		}
		// Cap attacker operator to 1: at most 1 ground peer can enter any committee!
		committee, err := api.SelectCommittee(augmented, epochSalt, svcKey, 7, 3, 1, 3)
		if err != nil {
			t.Fatalf("SelectCommittee: %v", err)
		}
		attackerSeats := 0
		for _, ri := range committee {
			if ri.GetOperatorDomain() == "op-attacker" {
				attackerSeats++
			}
		}
		if attackerSeats > 1 {
			t.Fatalf("attacker captured %d seats under epoch salt + operator cap 1", attackerSeats)
		}
		// Verify epoch-salt rotation actually re-randomizes distance rank
		// across 32 distinct deterministic salts (probability of rank 0 on all
		// 32 is 8^-32 = 2^-96).
		rankZeroCount := 0
		seenRanks := map[int]bool{}
		for s := 0; s < 32; s++ {
			salted := sha256.Sum256([]byte(fmt.Sprintf("stratified-salt-%d", s)))
			kid, err := api.KeyID(salted[:], svcKey)
			if err != nil {
				t.Fatal(err)
			}
			attOID, err := api.OverlayID(salted[:], best[0].pid, augmented[7].GetHwKeyHash())
			if err != nil {
				t.Fatal(err)
			}
			var attDist [32]byte
			for i := range attDist {
				attDist[i] = attOID[i] ^ kid[i]
			}
			rank := 0
			for _, c := range core {
				hOID, err := api.OverlayID(salted[:], c.r.Host.ID(), c.info.GetHwKeyHash())
				if err != nil {
					t.Fatal(err)
				}
				var hDist [32]byte
				for i := range hDist {
					hDist[i] = hOID[i] ^ kid[i]
				}
				if bytes.Compare(hDist[:], attDist[:]) < 0 {
					rank++
				}
			}
			seenRanks[rank] = true
			if rank == 0 {
				rankZeroCount++
			}
		}
		if rankZeroCount == 32 || len(seenRanks) < 2 {
			t.Fatalf("epoch salt failed to re-randomize attacker rank: rankZeroCount=%d distinctRanks=%d", rankZeroCount, len(seenRanks))
		}
	})

	t.Run("ForgedPlacedAndAddrStrippingDropped", func(t *testing.T) {
		unauth, unauthTok := attachWithCPBiscuit(t, cpPriv, coreRouters[:2], "mcp://other-service")
		addr := unauth.Addrs()[0].String() + "/p2p/" + unauth.ID().String()
		srUnauth := makeSignedRecord(t, unauth, unauthTok, svcKey, "mcp://ledger", []string{addr}, 1, epoch, time.Now().Add(15*time.Minute))
		// Even when core[0] (a real Stratum-0 peer router!) forwards placed=true,
		// core[1] MUST verify embedded provider_biscuit publish grant and reject.
		resp := ask(t, core[0].r.Host, core[1].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          svcKey,
				Provider:     unauth.ID().String(),
				Service:      "mcp://ledger",
				Addrs:        []string{addr},
				SignedRecord: srUnauth,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected core[1] to reject unauthorized placed=true SignedProviderRecord")
		}
		// Address stripping: honest provider signs 2 addrs, rogue router drops 1.
		auth, authTok := attachWithCPBiscuit(t, cpPriv, coreRouters[:2], "mcp://ledger")
		a1 := auth.Addrs()[0].String() + "/p2p/" + auth.ID().String()
		a2 := "/ip4/10.0.0.2/tcp/4002/p2p/" + auth.ID().String()
		srAuth := makeSignedRecord(t, auth, authTok, svcKey, "mcp://ledger", []string{a1, a2}, 1, epoch, time.Now().Add(15*time.Minute))
		stripResp := ask(t, core[0].r.Host, core[1].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          svcKey,
				Provider:     auth.ID().String(),
				Service:      "mcp://ledger",
				Addrs:        []string{a1}, // stripped a2!
				SignedRecord: srAuth,
			}},
		})
		if stripResp.GetError() == "" {
			t.Fatal("expected core[1] to reject addr-stripped placed=true provide")
		}
	})

	t.Run("OmissionProofWithdrawalZeroFPAndWALPersistence", func(t *testing.T) {
		key, _ := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "payments")
		prov, provTok := attachWithCPBiscuit(t, cpPriv, coreRouters, "mcp://payments")
		querier, _ := attachWithCPBiscuit(t, cpPriv, coreRouters[:2])
		_, _, biscuitExp, err := identity.VerifyBiscuitAdmission(provTok, prov.ID(), []ed25519.PublicKey{cpPub}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		addr := prov.Addrs()[0].String() + "/p2p/" + prov.ID().String()
		sr := makeSignedRecord(t, prov, provTok, key, "mcp://payments", []string{addr}, 1, epoch, time.Now().Add(15*time.Minute))

		// While catching up, core[0] suppresses signing DirectoryPlacementReceipts.
		core[0].r.SetCatchingUp(true)
		cuResp := ask(t, prov, core[0].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          key,
				Service:      "mcp://payments",
				Addrs:        []string{addr},
				SignedRecord: sr,
			}},
		})
		if cuResp.GetPlacementReceipt() != nil {
			t.Fatal("expected CATCHING_UP router not to sign placement receipt")
		}
		core[0].r.SetCatchingUp(false)

		// Provide to core[0] (WAL-backed) and obtain signed placement receipt.
		pResp := ask(t, prov, core[0].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          key,
				Service:      "mcp://payments",
				Addrs:        []string{addr},
				SignedRecord: sr,
			}},
		})
		if pResp.GetError() != "" {
			t.Fatalf("provide failed: %s", pResp.GetError())
		}
		rcpt := pResp.GetPlacementReceipt()
		if rcpt == nil {
			t.Fatal("expected non-nil DirectoryPlacementReceipt")
		}
		if err := api.VerifyDirectoryPlacementReceipt(rcpt, core[0].r.Host.ID(), nil, time.Now()); err != nil {
			t.Fatalf("VerifyDirectoryPlacementReceipt: %v", err)
		}

		// Identical replay preserves original accept_time (prevents TTL-extension FP).
		time.Sleep(5 * time.Millisecond)
		replayResp := ask(t, prov, core[0].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          key,
				Service:      "mcp://payments",
				Addrs:        []string{addr},
				SignedRecord: sr,
			}},
		})
		if replayResp.GetError() != "" || replayResp.GetPlacementReceipt() == nil {
			t.Fatalf("replay provide failed: err=%q rcpt=%v", replayResp.GetError(), replayResp.GetPlacementReceipt())
		}
		if !replayResp.GetPlacementReceipt().GetAcceptTime().AsTime().Equal(rcpt.GetAcceptTime().AsTime()) {
			t.Fatalf("replay altered accept_time: first=%v replay=%v", rcpt.GetAcceptTime().AsTime(), replayResp.GetPlacementReceipt().GetAcceptTime().AsTime())
		}

		// Close and reopen core[0]'s WAL to confirm durable survival across restart.
		if err := core[0].r.records.close(); err != nil {
			t.Fatal(err)
		}
		reopened, existed, err := newRecordStoreWithWAL(core[0].r.directory.RecordTTL, wal0, time.Now())
		if err != nil {
			t.Fatalf("reopen WAL: %v", err)
		}
		t.Cleanup(func() { _ = reopened.close() })
		if !existed || len(reopened.providers(key, time.Now())) != 1 {
			t.Fatalf("expected persisted record after WAL reopen (existed=%v, len=%d)", existed, len(reopened.providers(key, time.Now())))
		}
		core[0].r.records = reopened

		// Simulate Byzantine omission on core[0] (silently drop record locally).
		core[0].r.records.removePeer(prov.ID())
		time.Sleep(2 * time.Millisecond)

		nonce := bytes.Repeat([]byte{0x33}, 32)
		qResp := ask(t, querier, core[0].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_FindProviders{FindProviders: &api.DirectoryFindProviders{
				Key:         key,
				Limit:       20,
				CallerNonce: nonce,
				Epoch:       epoch,
			}},
		})
		if qResp.GetError() != "" {
			t.Fatalf("find_providers failed: %s", qResp.GetError())
		}
		if qResp.GetSignedAnswer() == nil {
			t.Fatal("expected SignedDirectoryAnswer")
		}
		ev := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_RECORD_OMISSION,
			AccusedRouterPeerId: core[0].r.Host.ID().String(),
			PlacementReceipt:    rcpt,
			AnswerA:             qResp.GetSignedAnswer(),
		}
		if err := api.VerifySuppressionEvidence(ev, api.SuppressionVerifyOptions{
			RecordTTL:             core[0].r.directory.RecordTTL,
			ReceiptedRecord:       sr,
			ProviderBiscuitExpiry: biscuitExp,
		}); err != nil {
			t.Fatalf("expected valid RECORD_OMISSION proof: %v", err)
		}

		// Now perform an honest SignedWithdrawal (seq 2 > 1) on core[2].
		provSigner, err := api.SignerFromLibp2pPrivKey(prov.Peerstore().PrivKey(prov.ID()))
		if err != nil {
			t.Fatal(err)
		}
		sw := &api.SignedWithdrawal{
			Key:            key,
			ProviderPeerId: prov.ID().String(),
			SeqNo:          2,
			Epoch:          epoch,
			WithdrawTime:   timestamppb.Now(),
		}
		if err := api.SignWithdrawal(sw, provSigner); err != nil {
			t.Fatal(err)
		}
		wResp := ask(t, prov, core[2].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{
				Key:              key,
				SignedWithdrawal: sw,
			}},
		})
		if wResp.GetError() != "" {
			t.Fatalf("signed withdraw failed: %s", wResp.GetError())
		}
		// Re-inserting stale seq 1 on core[2] must be blocked by tombstone.
		staleResp := ask(t, prov, core[2].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:          key,
				Service:      "mcp://payments",
				Addrs:        []string{addr},
				SignedRecord: sr,
			}},
		})
		if staleResp.GetError() == "" {
			t.Fatal("expected stale seq 1 provide to be blocked by SignedWithdrawal tombstone")
		}
		// Accusation against core[0] with active SignedWithdrawal has 0% FP.
		if err := api.VerifySuppressionEvidence(ev, api.SuppressionVerifyOptions{
			RecordTTL:             core[0].r.directory.RecordTTL,
			ReceiptedRecord:       sr,
			ProviderBiscuitExpiry: biscuitExp,
			ActiveWithdrawals:     []*api.SignedWithdrawal{sw},
		}); !errors.Is(err, api.ErrNoSuppressionViolation) {
			t.Fatalf("expected ErrNoSuppressionViolation with valid withdrawal, got %v", err)
		}
	})

	t.Run("RevocationSuppressionAndEquivocationProofs", func(t *testing.T) {
		querier, _ := attachWithCPBiscuit(t, cpPriv, coreRouters[1:2])
		evBan := &api.MeshEvent{
			Type:        api.MeshEvent_BANNED,
			PeerId:      edge.r.Host.ID().String(),
			QuorumEpoch: epoch,
			SeqNo:       42,
			EventTime:   timestamppb.Now(),
		}
		if err := api.SignMeshEvent(evBan, 0, cpPriv, evBan.EventTime.AsTime()); err != nil {
			t.Fatal(err)
		}
		evHash, err := api.MeshEventHash(evBan)
		if err != nil {
			t.Fatal(err)
		}
		// core[1] signs an EventWatermarkReceipt for seq 42, then suppresses it
		// (answers without applying seq 42, so revocation_head_seq == 0 < 42).
		wm, err := core[1].r.SignEventWatermarkReceipt(epoch, 42, evHash[:], time.Now())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		nonce := bytes.Repeat([]byte{0x55}, 32)
		ansResp := ask(t, querier, core[1].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_FindProviders{FindProviders: &api.DirectoryFindProviders{
				Key:         svcKey,
				Limit:       20,
				CallerNonce: nonce,
				Epoch:       epoch,
			}},
		})
		if ansResp.GetError() != "" || ansResp.GetSignedAnswer() == nil {
			t.Fatalf("unexpected find_providers response: err=%q ans=%v", ansResp.GetError(), ansResp.GetSignedAnswer())
		}
		evSup := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_REVOCATION_SUPPRESSION,
			AccusedRouterPeerId: core[1].r.Host.ID().String(),
			PriorWatermark:      wm,
			AnswerA:             ansResp.GetSignedAnswer(),
		}
		if err := api.VerifySuppressionEvidence(evSup, api.SuppressionVerifyOptions{}); err != nil {
			t.Fatalf("expected valid REVOCATION_SUPPRESSION: %v", err)
		}

		// Apply seq 42 via applyVerifiedRevocationEvent and verify durable
		// watermark receipt caching.
		if _, err := core[1].r.applyVerifiedRevocationEvent(evBan); err != nil {
			t.Fatal(err)
		}
		if cachedWM := core[1].r.LatestWatermarkReceipt(epoch); cachedWM == nil || cachedWM.GetSeqNo() != 42 {
			t.Fatalf("expected cached watermark receipt seq 42, got %v", cachedWM)
		}
		// Honest router MUST reject reused caller_nonce so an attacker cannot
		// frame it for EQUIVOCATION across an intervening state update.
		reuseResp := ask(t, querier, core[1].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_FindProviders{FindProviders: &api.DirectoryFindProviders{
				Key:         svcKey,
				Limit:       20,
				CallerNonce: nonce,
				Epoch:       epoch,
			}},
		})
		if reuseResp.GetError() == "" || reuseResp.GetSignedAnswer() != nil {
			t.Fatalf("expected honest router to reject reused caller_nonce, got err=%q ans=%v", reuseResp.GetError(), reuseResp.GetSignedAnswer())
		}
		// Fresh nonce returns seq 42 and is NOT flagged as REVOCATION_SUPPRESSION.
		freshNonce := bytes.Repeat([]byte{0x56}, 32)
		ansResp2 := ask(t, querier, core[1].r.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_FindProviders{FindProviders: &api.DirectoryFindProviders{
				Key:         svcKey,
				Limit:       20,
				CallerNonce: freshNonce,
				Epoch:       epoch,
			}},
		})
		if ansResp2.GetError() != "" || ansResp2.GetSignedAnswer() == nil {
			t.Fatalf("fresh nonce find_providers failed: err=%q ans=%v", ansResp2.GetError(), ansResp2.GetSignedAnswer())
		}
		evHonest := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_REVOCATION_SUPPRESSION,
			AccusedRouterPeerId: core[1].r.Host.ID().String(),
			PriorWatermark:      wm,
			AnswerA:             ansResp2.GetSignedAnswer(),
		}
		if err := api.VerifySuppressionEvidence(evHonest, api.SuppressionVerifyOptions{}); !errors.Is(err, api.ErrNoSuppressionViolation) {
			t.Fatalf("expected ErrNoSuppressionViolation for honest seq 42 answer, got %v", err)
		}

		// Construct genuine Byzantine EQUIVOCATION directly with core[1]'s key
		// (two conflicting answers for the same (key, caller_nonce, epoch)).
		core1Signer, err := api.SignerFromLibp2pPrivKey(core[1].r.privKey)
		if err != nil {
			t.Fatal(err)
		}
		byzNonce := bytes.Repeat([]byte{0x57}, 32)
		emptyDig, _ := api.ComputeRecordSetDigest(nil)
		byzA := &api.SignedDirectoryAnswer{
			RouterPeerId:       core[1].r.Host.ID().String(),
			Key:                svcKey,
			CallerNonce:        byzNonce,
			Epoch:              epoch,
			RecordSetDigest:    emptyDig[:],
			RevocationHeadSeq:  41,
			RevocationHeadHash: bytes.Repeat([]byte{0x41}, 32),
			AnswerTime:         timestamppb.Now(),
		}
		byzB := &api.SignedDirectoryAnswer{
			RouterPeerId:       core[1].r.Host.ID().String(),
			Key:                svcKey,
			CallerNonce:        byzNonce,
			Epoch:              epoch,
			RecordSetDigest:    emptyDig[:],
			RevocationHeadSeq:  42,
			RevocationHeadHash: evHash[:],
			AnswerTime:         timestamppb.Now(),
		}
		if err := api.SignDirectoryAnswer(byzA, core1Signer); err != nil {
			t.Fatal(err)
		}
		if err := api.SignDirectoryAnswer(byzB, core1Signer); err != nil {
			t.Fatal(err)
		}
		evEq := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_EQUIVOCATION,
			AccusedRouterPeerId: core[1].r.Host.ID().String(),
			AnswerA:             byzA,
			AnswerB:             byzB,
		}
		if err := api.VerifySuppressionEvidence(evEq, api.SuppressionVerifyOptions{}); err != nil {
			t.Fatalf("expected valid EQUIVOCATION proof: %v", err)
		}
	})

	t.Run("PartitionSurvivalAndHorizonFailClosed", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		settings := core[0].r.directory
		alpha, err := api.PartitionVRFAlpha(epoch, 1, epochSalt)
		if err != nil {
			t.Fatal(err)
		}
		if fips140.Enabled() {
			if _, _, err := api.ECVRFProveP256(core[0].vrfPriv, alpha); !errors.Is(err, api.ErrECVRFDisabledInFIPS) {
				t.Fatalf("ECVRFProveP256 in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
			}
			stubCert := &api.PartitionSubEpochCert{
				BaseQuorumEpoch:    epoch,
				SubEpoch:           1,
				SubEpochSalt:       epochSalt,
				VrfOutput:          make([]byte, 32),
				VrfProof:           make([]byte, 80),
				LeaderPeerId:       core[0].r.Host.ID().String(),
				PartitionStartTime: timestamppb.New(start),
				ExpireTime:         timestamppb.New(start.Add(30 * time.Minute)),
			}
			if err := api.VerifyPartitionSubEpochCert(stubCert, roster, epochSalt, settings, start, start.Add(time.Minute)); !errors.Is(err, api.ErrECVRFDisabledInFIPS) {
				t.Fatalf("VerifyPartitionSubEpochCert in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
			}
			return
		}
		cands := make([]*api.PartitionSubEpochCert, 0, 5)
		for i := 0; i < 5; i++ {
			proof, beta, err := api.ECVRFProveP256(core[i].vrfPriv, alpha)
			if err != nil {
				t.Fatal(err)
			}
			nextSalt, err := api.DerivePartitionSubEpochSalt(epoch, 1, epochSalt, beta[:])
			if err != nil {
				t.Fatal(err)
			}
			cands = append(cands, &api.PartitionSubEpochCert{
				BaseQuorumEpoch:    epoch,
				SubEpoch:           1,
				SubEpochSalt:       nextSalt[:],
				VrfOutput:          beta[:],
				VrfProof:           proof,
				LeaderPeerId:       core[i].r.Host.ID().String(),
				PartitionStartTime: timestamppb.New(start),
				ExpireTime:         timestamppb.New(start.Add(30 * time.Minute)),
			})
		}
		winner := api.SelectPartitionLeader(cands)
		for i := 0; i < 5; i++ {
			sg, err := api.SignerFromLibp2pPrivKey(core[i].r.privKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := api.CosignPartitionSubEpochCert(winner, core[i].r.Host.ID(), sg); err != nil {
				t.Fatal(err)
			}
		}
		if err := api.VerifyPartitionSubEpochCert(winner, roster, epochSalt, settings, start, start.Add(10*time.Minute)); err != nil {
			t.Fatalf("VerifyPartitionSubEpochCert: %v", err)
		}
		if err := api.VerifyPartitionSubEpochCert(winner, roster, epochSalt, settings, start, start.Add(31*time.Minute)); err == nil {
			t.Fatal("expected partition cert to fail closed past 30m horizon")
		}
		// Anchor lastInfoSignTime via a real signed /info and exercise router
		// AdoptPartitionSubEpochCert + ApplyPartitionQuarantineNotice wiring.
		signedInfo := &api.ControlPlaneInfoResponse{
			QuorumEpoch:       epoch,
			KademliaEpochSalt: slices.Clone(epochSalt),
			Routers:           roster,
		}
		if err := api.SignControlPlaneInfo(signedInfo, 0, cpPriv, start); err != nil {
			t.Fatal(err)
		}
		if err := core[0].r.applyControlPlaneInfo(signedInfo, start); err != nil {
			t.Fatalf("applyControlPlaneInfo: %v", err)
		}
		if err := core[0].r.AdoptPartitionSubEpochCert(winner, start.Add(10*time.Minute)); err != nil {
			t.Fatalf("AdoptPartitionSubEpochCert: %v", err)
		}
		// Replaying the equal-sign_time pre-partition /info must NOT wipe activePartitionCert.
		if err := core[0].r.applyControlPlaneInfo(signedInfo, start); err != nil {
			t.Fatalf("replay applyControlPlaneInfo: %v", err)
		}
		_, curSalt, _, _ := core[0].r.directoryRosterSnapshot()
		if !bytes.Equal(curSalt, winner.GetSubEpochSalt()) {
			t.Fatal("equal-sign_time /info replay wiped active partition sub-epoch salt")
		}
		qn := &api.PartitionQuarantineNotice{
			TargetPeerId:    core[6].r.Host.ID().String(),
			BaseQuorumEpoch: epoch,
			SubEpoch:        1,
			SubEpochSalt:    winner.GetSubEpochSalt(),
			NoticeTime:      timestamppb.New(start.Add(10 * time.Minute)),
		}
		for i := 0; i < 5; i++ {
			sg, err := api.SignerFromLibp2pPrivKey(core[i].r.privKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := api.CosignPartitionQuarantineNotice(qn, core[i].r.Host.ID(), sg); err != nil {
				t.Fatal(err)
			}
		}
		if err := core[0].r.ApplyPartitionQuarantineNotice(qn, start.Add(10*time.Minute)); err != nil {
			t.Fatalf("ApplyPartitionQuarantineNotice: %v", err)
		}
		if !core[0].r.IsPeerBanned(core[6].r.Host.ID()) {
			t.Fatal("expected core[6] to be banned after ApplyPartitionQuarantineNotice")
		}
		// Once activePartitionCert expires, router must fail closed (cannot sign artifacts or expose salt).
		core[0].r.rosterMu.Lock()
		core[0].r.activePartitionCert.ExpireTime = timestamppb.New(time.Now().Add(-time.Second))
		core[0].r.rosterMu.Unlock()
		if core[0].r.canSignDirectoryArtifacts() {
			t.Fatal("expected expired partition cert to disable directory artifact signing")
		}
		if _, saltAfter, rosterAfter, stratAfter := core[0].r.directoryRosterSnapshot(); !stratAfter || saltAfter != nil || rosterAfter != nil {
			t.Fatalf("expected expired partition cert roster snapshot to fail closed, got strat=%v salt=%v roster=%d", stratAfter, saltAfter != nil, len(rosterAfter))
		}
	})
}

func TestDirectoryStoreAndRouterHardeningRegressions(t *testing.T) {
	t.Run("nonce_batch_preserves_newer_expiry", func(t *testing.T) {
		now := time.Now().Truncate(time.Millisecond)
		walPath := filepath.Join(t.TempDir(), "dir.wal")
		rs, _, err := newRecordStoreWithWAL(5*time.Minute, walPath, now)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rs.close() }()
		_, peerPub, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := peer.IDFromPublicKey(peerPub)
		if err != nil {
			t.Fatal(err)
		}
		key := []byte("k-nonce")
		nonce := bytes.Repeat([]byte{0x11}, 16)
		h := computeAnswerNonceHash(1, key, nonce)
		newerExp := now.Add(time.Hour)
		// Seed WAL with a newer expiry for h while memory has no entry (simulating
		// a stalled older batch executing after another goroutine persisted newerExp).
		if err := rs.db.Update(func(tx *bbolt.Tx) error {
			var buf [walExpiryHeaderBytes]byte
			binary.BigEndian.PutUint64(buf[:], uint64(newerExp.UnixNano()))
			return tx.Bucket(walNoncesBucket).Put(h[:], buf[:])
		}); err != nil {
			t.Fatal(err)
		}
		if err := rs.recordAnswerNonce(pid, 1, key, nonce, time.Minute, now); err != nil {
			t.Fatal(err)
		}
		var gotExp time.Time
		if err := rs.db.View(func(tx *bbolt.Tx) error {
			v := tx.Bucket(walNoncesBucket).Get(h[:])
			gotExp = time.Unix(0, int64(binary.BigEndian.Uint64(v[:walExpiryHeaderBytes])))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !gotExp.Equal(newerExp) {
			t.Fatalf("stale recordAnswerNonce overwrote newer WAL expiry: got %s want %s", gotExp, newerExp)
		}
	})

	t.Run("content_addressed_defenses_and_wal_failure_eviction", func(t *testing.T) {
		now := time.Now().Truncate(time.Millisecond)
		walPath := filepath.Join(t.TempDir(), "def.wal")
		rs, _, err := newRecordStoreWithWAL(5*time.Minute, walPath, now)
		if err != nil {
			t.Fatal(err)
		}
		pPub, pPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		lpPub, err := crypto.UnmarshalEd25519PublicKey(pPub)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := peer.IDFromPublicKey(lpPub)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			name := fmt.Sprintf("svc-%d", i)
			k, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, name)
			if err != nil {
				t.Fatal(err)
			}
			sr := &api.SignedProviderRecord{
				Key:             k,
				ProviderPeerId:  pid.String(),
				Service:         "mcp://" + name,
				Addrs:           []string{"/ip4/127.0.0.1/tcp/4001"},
				ProviderBiscuit: []byte("dummy"),
				Epoch:           1,
				SeqNo:           1,
				ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
			}
			if err := api.SignProviderRecord(sr, pPriv); err != nil {
				t.Fatal(err)
			}
			addrs, err := recordAddrs(pid, sr.GetAddrs())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := rs.putSigned(sr, pid, addrs, now.Add(5*time.Minute), now); err != nil {
				t.Fatal(err)
			}
		}
		// removePeerUnsigned drops unsigned record without touching signed records.
		rs.put([]byte("unsigned-only"), pid, nil, now)
		rs.removePeerUnsigned(pid)
		if rs.size() != 5 {
			t.Fatalf("removePeerUnsigned changed signed record count: got %d want 5", rs.size())
		}

		def := &SuppressionDefenseRecord{
			Event: &api.MeshEvent{
				Type:      api.MeshEvent_BANNED,
				PeerId:    pid.String(),
				EventTime: timestamppb.New(now),
			},
		}
		if err := rs.removePeerWithDefense(pid, def, now); err != nil {
			t.Fatal(err)
		}
		rs.mu.Lock()
		blobCount := len(rs.defenseBlobs)
		rs.mu.Unlock()
		if blobCount != 1 {
			t.Fatalf("expected 1 content-addressed defense blob for 5 evicted records, got %d", blobCount)
		}
		if err := rs.close(); err != nil {
			t.Fatal(err)
		}
		rs2, hadState, err := newRecordStoreWithWAL(5*time.Minute, walPath, now.Add(time.Second))
		if err != nil || !hadState {
			t.Fatalf("reopen WAL: hadState=%v err=%v", hadState, err)
		}
		defer func() { _ = rs2.close() }()
		rs2.mu.Lock()
		reopenedBlobs := len(rs2.defenseBlobs)
		reopenedDefs := rs2.totalDefenses
		rs2.mu.Unlock()
		if reopenedBlobs != 1 || reopenedDefs != 5 {
			t.Fatalf("after reopen: blobs=%d defs=%d, want 1/5", reopenedBlobs, reopenedDefs)
		}
		// Overwriting one record via putSigned leaves the shared blob intact for the other 4.
		k0, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "svc-0")
		if err != nil {
			t.Fatal(err)
		}
		sr0 := &api.SignedProviderRecord{
			Key:             k0,
			ProviderPeerId:  pid.String(),
			Service:         "mcp://svc-0",
			Addrs:           []string{"/ip4/127.0.0.1/tcp/4001"},
			ProviderBiscuit: []byte("dummy"),
			Epoch:           1,
			SeqNo:           2,
			ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
		}
		if err := api.SignProviderRecord(sr0, pPriv); err != nil {
			t.Fatal(err)
		}
		addrs0, _ := recordAddrs(pid, sr0.GetAddrs())
		if _, _, err := rs2.putSigned(sr0, pid, addrs0, now.Add(5*time.Minute), now.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		rs2.mu.Lock()
		if len(rs2.defenseBlobs) != 1 || rs2.totalDefenses != 4 {
			t.Fatalf("after replacing 1 ref: blobs=%d defs=%d", len(rs2.defenseBlobs), rs2.totalDefenses)
		}
		rs2.mu.Unlock()
		// WAL failure during removePeerWithDefense must still evict in-memory record and return error.
		if err := rs2.db.Close(); err != nil {
			t.Fatal(err)
		}
		if err := rs2.removePeerWithDefense(pid, def, now.Add(3*time.Second)); err == nil {
			t.Fatal("expected error from removePeerWithDefense on closed WAL")
		}
		if rs2.size() != 0 {
			t.Fatalf("expected in-memory eviction even when WAL write fails, got size %d", rs2.size())
		}
		// Sweeping past expiry drops the last blob reference.
		rs2.mu.Lock()
		rs2.db = nil
		rs2.mu.Unlock()
		rs2.sweep(now.Add(10 * time.Minute))
		rs2.mu.Lock()
		if len(rs2.defenseBlobs) != 0 || rs2.totalDefenses != 0 {
			t.Fatalf("expected 0 blobs/defs after sweep, got %d/%d", len(rs2.defenseBlobs), rs2.totalDefenses)
		}
		rs2.mu.Unlock()
	})

	t.Run("info_hydration_and_partition_defense_chain", func(t *testing.T) {
		cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now().Truncate(time.Second)
		baseSalt := bytes.Repeat([]byte{0x5a}, api.KademliaEpochSaltBytes)
		type rID struct {
			priv    ed25519.PrivateKey
			vrfPriv *ecdsa.PrivateKey
			pid     peer.ID
			info    *api.RouterInfo
		}
		makeID := func(hw, op string) rID {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			lp, _ := crypto.UnmarshalEd25519PublicKey(pub)
			pid, _ := peer.IDFromPublicKey(lp)
			vp, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			vpb, err := api.ECVRFEncodePublicKey(&vp.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			hk := sha256.Sum256(pub)
			return rID{
				priv: priv, vrfPriv: vp, pid: pid,
				info: &api.RouterInfo{
					PeerId:           pid.String(),
					Stratum:          api.NetworkStratum_NETWORK_STRATUM_0_CORE,
					HwTier:           api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
					HwFamily:         hw,
					OperatorDomain:   op,
					HwKeyHash:        hk[:],
					VrfPublicKeyP256: vpb,
				},
			}
		}
		ids := []rID{
			makeID("amd-sev-snp", "op-a"),
			makeID("intel-tdx", "op-b"),
			makeID("arm-cca", "op-c"),
			makeID("amd-sev-snp", "op-d"),
		}
		roster := []*api.RouterInfo{ids[0].info, ids[1].info, ids[2].info, ids[3].info}
		settings := api.DirectorySettings{
			Replication:          3,
			Reprovide:            time.Minute,
			RecordTTL:            5 * time.Minute,
			MaxPartitionHorizon:  time.Hour,
			MinPartitionStratum0: 3,
			MinPartitionDomains:  3,
		}
		walPath := filepath.Join(t.TempDir(), "partition.wal")
		rs, _, err := newRecordStoreWithWAL(5*time.Minute, walPath, start)
		if err != nil {
			t.Fatal(err)
		}
		lpPriv, err := crypto.UnmarshalEd25519PrivateKey(ids[0].priv)
		if err != nil {
			t.Fatal(err)
		}
		r := &Router{
			config:            Options{Stratum: api.NetworkStratum_NETWORK_STRATUM_0_CORE},
			privKey:           lpPriv,
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			directory:         settings,
			records:           rs,
			seenSignedInfo:    true, // simulate WAL-restored watermark without hydrated roster
			lastInfoSignTime:  start,
			quorumEpoch:       7,
		}
		info := &api.ControlPlaneInfoResponse{
			QuorumEpoch:       7,
			KademliaEpochSalt: baseSalt,
			Routers:           roster,
		}
		if err := api.SignControlPlaneInfo(info, 0, cpPriv, start); err != nil {
			t.Fatal(err)
		}
		if err := r.applyControlPlaneInfo(info, start); err != nil {
			t.Fatalf("hydration applyControlPlaneInfo: %v", err)
		}
		_, curSalt, curRoster, _ := r.directoryRosterSnapshot()
		if !bytes.Equal(curSalt, baseSalt) || len(curRoster) != 4 {
			t.Fatalf("equal watermark did not hydrate roster/salt: salt=%x roster=%d", curSalt, len(curRoster))
		}
		if fips140.Enabled() {
			alpha, err := api.PartitionVRFAlpha(7, 1, baseSalt)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := api.ECVRFProveP256(ids[0].vrfPriv, alpha); !errors.Is(err, api.ErrECVRFDisabledInFIPS) {
				t.Fatalf("ECVRFProveP256 in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
			}
			if err := r.AdoptPartitionSubEpochCert(&api.PartitionSubEpochCert{BaseQuorumEpoch: 7, SubEpoch: maxPartitionDefenseCerts + 1}, start); err == nil {
				t.Fatal("expected AdoptPartitionSubEpochCert to reject sub_epoch > maxPartitionDefenseCerts")
			}
			return
		}
		buildCert := func(sub uint32, prev []byte, leader rID, exp time.Time) *api.PartitionSubEpochCert {
			alpha, err := api.PartitionVRFAlpha(7, sub, prev)
			if err != nil {
				t.Fatal(err)
			}
			proof, beta, err := api.ECVRFProveP256(leader.vrfPriv, alpha)
			if err != nil {
				t.Fatal(err)
			}
			next, err := api.DerivePartitionSubEpochSalt(7, sub, prev, beta[:])
			if err != nil {
				t.Fatal(err)
			}
			c := &api.PartitionSubEpochCert{
				BaseQuorumEpoch:    7,
				SubEpoch:           sub,
				SubEpochSalt:       next[:],
				VrfOutput:          beta[:],
				VrfProof:           proof,
				LeaderPeerId:       leader.pid.String(),
				PartitionStartTime: timestamppb.New(start),
				ExpireTime:         timestamppb.New(exp),
			}
			for _, sg := range ids[:3] {
				if err := api.CosignPartitionSubEpochCert(c, sg.pid, sg.priv); err != nil {
					t.Fatal(err)
				}
			}
			return c
		}
		c1 := buildCert(1, baseSalt, ids[0], start.Add(20*time.Minute))
		// pad c1 with 100 trailing bogus cosignatures; router must strip them before storing.
		for range 100 {
			c1.Cosignatures = append(c1.Cosignatures, &api.Cosignature{PeerId: ids[3].pid.String(), Signature: []byte("trailing-junk")})
		}
		c2 := buildCert(2, c1.SubEpochSalt, ids[1], start.Add(40*time.Minute))
		if err := r.AdoptPartitionSubEpochCert(&api.PartitionSubEpochCert{BaseQuorumEpoch: 7, SubEpoch: maxPartitionDefenseCerts + 1}, start); err == nil {
			t.Fatal("expected AdoptPartitionSubEpochCert to reject sub_epoch > maxPartitionDefenseCerts")
		}
		if err := r.AdoptPartitionSubEpochCert(c1, start.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := r.AdoptPartitionSubEpochCert(c2, start.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Place a signed record for ids[3] and issue a receipt before partition quarantine.
		key := api.PeerKey(ids[3].pid)
		acceptAt := start.Add(3 * time.Minute)
		rec := &api.SignedProviderRecord{
			Key:             key,
			ProviderPeerId:  ids[3].pid.String(),
			Addrs:           []string{"/ip4/127.0.0.1/tcp/4002"},
			ProviderBiscuit: []byte("dummy"),
			Epoch:           7,
			SeqNo:           1,
			ExpireTime:      timestamppb.New(start.Add(30 * time.Minute)),
		}
		if err := api.SignProviderRecord(rec, ids[3].priv); err != nil {
			t.Fatal(err)
		}
		addrs, _ := recordAddrs(ids[3].pid, rec.GetAddrs())
		if _, _, err := rs.putSigned(rec, ids[3].pid, addrs, start.Add(30*time.Minute), acceptAt); err != nil {
			t.Fatal(err)
		}
		digest, err := api.SignedProviderRecordDigest(rec)
		if err != nil {
			t.Fatal(err)
		}
		rcpt := &api.DirectoryPlacementReceipt{
			Key:                 key,
			ProviderPeerId:      ids[3].pid.String(),
			RouterPeerId:        ids[0].pid.String(),
			RecordSeqNo:         1,
			Epoch:               7,
			AcceptTime:          timestamppb.New(acceptAt),
			RecordDigest:        digest[:],
			EffectiveExpireTime: timestamppb.New(acceptAt.Add(5 * time.Minute)),
		}
		if err := api.SignDirectoryPlacementReceipt(rcpt, ids[0].priv); err != nil {
			t.Fatal(err)
		}
		qn := &api.PartitionQuarantineNotice{
			TargetPeerId:    ids[3].pid.String(),
			BaseQuorumEpoch: 7,
			SubEpoch:        2,
			SubEpochSalt:    c2.GetSubEpochSalt(),
			NoticeTime:      timestamppb.New(start.Add(4 * time.Minute)),
		}
		for _, sg := range ids[:3] {
			if err := api.CosignPartitionQuarantineNotice(qn, sg.pid, sg.priv); err != nil {
				t.Fatal(err)
			}
		}
		for range 100 {
			qn.Cosignatures = append(qn.Cosignatures, &api.Cosignature{PeerId: ids[3].pid.String(), Signature: []byte("trailing-junk")})
		}
		if err := r.ApplyPartitionQuarantineNotice(qn, start.Add(4*time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Heal partition with a newer /info carrying no salt on the same epoch -> restores baseSalt.
		heal := &api.ControlPlaneInfoResponse{
			QuorumEpoch: 7,
			Routers:     roster,
		}
		if err := api.SignControlPlaneInfo(heal, 0, cpPriv, start.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := r.applyControlPlaneInfo(heal, start.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
		_, healedSalt, _, _ := r.directoryRosterSnapshot()
		if !bytes.Equal(healedSalt, baseSalt) {
			t.Fatalf("expected restored baseSalt after partition heal without salt, got %x", healedSalt)
		}
		// Reopen WAL and verify persisted partition defense refutes RECORD_OMISSION.
		if err := rs.close(); err != nil {
			t.Fatal(err)
		}
		rsRe, _, err := newRecordStoreWithWAL(5*time.Minute, walPath, start.Add(5*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rsRe.close() }()
		persisted := rsRe.defense(key, ids[3].pid, start.Add(5*time.Minute))
		if persisted == nil || len(persisted.PartitionCertChain) != 2 || !bytes.Equal(persisted.PartitionBaseSalt, baseSalt) || !persisted.PartitionAnchorTime.Equal(start) {
			t.Fatalf("Partition defense chain did not persist across WAL reopen: %+v", persisted)
		}
		if len(persisted.PartitionCertChain[0].GetCosignatures()) != 3 || len(persisted.PartitionQuarantine.GetCosignatures()) != 3 {
			t.Fatalf("expected stripped cosignatures len 3/3, got %d/%d", len(persisted.PartitionCertChain[0].GetCosignatures()), len(persisted.PartitionQuarantine.GetCosignatures()))
		}
		emptyDigest, _ := api.ComputeRecordSetDigest(nil)
		ans := &api.SignedDirectoryAnswer{
			Key:             key,
			RouterPeerId:    ids[0].pid.String(),
			CallerNonce:     bytes.Repeat([]byte{0x99}, 16),
			Epoch:           7,
			RecordSetDigest: emptyDigest[:],
			AnswerTime:      timestamppb.New(start.Add(5 * time.Minute)),
		}
		if err := api.SignDirectoryAnswer(ans, ids[0].priv); err != nil {
			t.Fatal(err)
		}
		ev := &api.SuppressionEvidence{
			Kind:                api.SuppressionEvidence_RECORD_OMISSION,
			AccusedRouterPeerId: ids[0].pid.String(),
			PlacementReceipt:    rcpt,
			AnswerA:             ans,
		}
		if err := api.VerifySuppressionEvidence(ev, api.SuppressionVerifyOptions{
			RecordTTL:                    5 * time.Minute,
			ReceiptedRecord:              rec,
			ProviderBiscuitExpiry:        start.Add(time.Hour),
			DefensePartitionQuarantines:  []*api.PartitionQuarantineNotice{persisted.PartitionQuarantine},
			DefensePartitionCertChain:    persisted.PartitionCertChain,
			DefensePartitionBaseSalt:     persisted.PartitionBaseSalt,
			DefensePartitionLastInfoTime: persisted.PartitionAnchorTime,
			DefensePartitionRoster:       roster,
			DefensePartitionSettings:     settings,
		}); !errors.Is(err, api.ErrNoSuppressionViolation) {
			t.Fatalf("persisted partition defense did not refute RECORD_OMISSION: %v", err)
		}
	})

	t.Run("wal_catchup_cap_and_3p_recovery", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rs := newRecordStore(5 * time.Minute)
		r := &Router{
			Host:              struct{ host.Host }{},
			config:            Options{BiscuitTimeout: time.Second},
			privKey:           rPriv,
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			directory:         api.DirectorySettings{Replication: 3, Reprovide: time.Minute, RecordTTL: 5 * time.Minute},
			records:           rs,
		}
		r.revocationsSynced.Store(true)
		r.catchUpUntil.Store(0)
		if r.IsCatchingUp() || !r.canSignDirectoryArtifacts() {
			t.Fatal("expected synced router to be able to sign initially")
		}
		// handleDirectoryWALErr clears revocationsSynced and advances catchUpUntil
		// so IsCatchingUp stays true even after a subsequent sync marks revocationsSynced=true.
		r.handleDirectoryWALErr("test-wal", errors.New("disk full"))
		if !r.IsCatchingUp() || r.canSignDirectoryArtifacts() {
			t.Fatal("expected router to stay in CATCHING_UP after handleDirectoryWALErr")
		}
		r.revocationsSynced.Store(true)
		if !r.IsCatchingUp() || r.canSignDirectoryArtifacts() {
			t.Fatal("expected catchUpUntil to hold CATCHING_UP even after revocationsSynced=true")
		}

		// pruneRevokedDirectoryRecords recovers 3P block signer key hash on RevokedHWKeys rejection.
		pPub, pPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		lpPub, _ := crypto.UnmarshalEd25519PublicKey(pPub)
		pid, _ := peer.IDFromPublicKey(lpPub)
		declPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		declHash, declAlg, declPubBytes, err := api.ComputeHardwareKeyHashFromPublicKey(&declPriv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		r.trustedThirdPartyKeys = []*api.ThirdPartyVerifierKey{{
			KeyId:          "decl-1",
			Algorithm:      declAlg,
			PublicKey:      declPubBytes,
			Purpose:        "declassify",
			ApproverHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
			NotBeforeTime:  timestamppb.New(now.Add(-time.Minute)),
			ExpireTime:     timestamppb.New(now.Add(time.Hour)),
		}}
		roles := []*api.PolicyRole{{
			Name:                         api.RoleNode,
			AllowedDeclassifierKeyHashes: [][]byte{declHash[:]},
		}}
		rawBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, pid, api.RoleNode, now.Add(time.Hour), roles, nil)
		if err != nil {
			t.Fatal(err)
		}
		with3P, err := identity.AppendDeclassifyBlock(rawBiscuit, declPriv, "admin-1", "egress://example.com", bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 16), now.Add(time.Minute), []identity.DeclassifyClear{{Kind: "taint_label", Value: "pii"}})
		if err != nil {
			t.Fatal(err)
		}
		sealedWith3P, err := identity.SealBiscuitForWire(with3P)
		if err != nil {
			t.Fatal(err)
		}
		peerKey := api.PeerKey(pid)
		sr := &api.SignedProviderRecord{
			Key:             peerKey,
			ProviderPeerId:  pid.String(),
			Addrs:           []string{"/ip4/127.0.0.1/tcp/4001"},
			ProviderBiscuit: sealedWith3P,
			Epoch:           0,
			SeqNo:           1,
			ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
		}
		if err := api.SignProviderRecord(sr, pPriv); err != nil {
			t.Fatal(err)
		}
		addrs, _ := recordAddrs(pid, sr.GetAddrs())
		if _, _, err := rs.putSigned(sr, pid, addrs, now.Add(5*time.Minute), now); err != nil {
			t.Fatal(err)
		}
		r.revocations.RevokeHWKeyHash(declHash, now.Add(time.Hour), now)
		evDef := &SuppressionDefenseRecord{
			Event: &api.MeshEvent{
				Type:             api.MeshEvent_HW_KEY_REVOKED,
				RevokedHwKeyHash: declHash[:],
				EventTime:        timestamppb.New(now),
			},
		}
		if err := r.pruneRevokedDirectoryRecords(evDef); err != nil {
			t.Fatalf("pruneRevokedDirectoryRecords: %v", err)
		}
		if rs.size() != 0 {
			t.Fatalf("expected revoked 3P record to be pruned, size=%d", rs.size())
		}
		if gotDef := rs.defense(peerKey, pid, now); gotDef == nil || gotDef.Event == nil {
			t.Fatal("expected HW_KEY_REVOKED defense persisted for revoked 3P signer key")
		}

		// removePeerWithDefense propagates encode errors and cap exhaustion while still evicting.
		if _, _, err := rs.putSigned(sr, pid, addrs, now.Add(5*time.Minute), now); err != nil {
			t.Fatal(err)
		}
		oversizedChain := make([]*api.PartitionSubEpochCert, maxPartitionDefenseCerts+1)
		for i := range oversizedChain {
			oversizedChain[i] = &api.PartitionSubEpochCert{SubEpoch: uint32(i + 1)}
		}
		oversized := &SuppressionDefenseRecord{
			PartitionQuarantine: &api.PartitionQuarantineNotice{TargetPeerId: pid.String(), BaseQuorumEpoch: 1, SubEpoch: 1},
			PartitionCertChain:  oversizedChain,
		}
		if err := rs.removePeerWithDefense(pid, oversized, now); err == nil {
			t.Fatal("expected removePeerWithDefense to return encode error for oversized PartitionCertChain")
		}
		if rs.size() != 0 {
			t.Fatalf("expected record evicted even on defense encode error, size=%d", rs.size())
		}
		if _, _, err := rs.putSigned(sr, pid, addrs, now.Add(5*time.Minute), now); err != nil {
			t.Fatal(err)
		}
		rs.mu.Lock()
		for i := range maxDefenseBlobs {
			var d [sha256.Size]byte
			binary.BigEndian.PutUint32(d[:4], uint32(i+1))
			rs.defenseBlobs[d] = &defenseBlobEntry{record: evDef, maxExpiry: now.Add(time.Hour), refs: 1}
		}
		rs.mu.Unlock()
		if err := rs.removePeerWithDefense(pid, &SuppressionDefenseRecord{Event: &api.MeshEvent{Type: api.MeshEvent_BANNED, PeerId: pid.String()}}, now); !errors.Is(err, errDefenseCapReached) {
			t.Fatalf("expected errDefenseCapReached, got %v", err)
		}
		if rs.size() != 0 {
			t.Fatalf("expected record evicted even on defense cap exhaustion, size=%d", rs.size())
		}
	})
}
