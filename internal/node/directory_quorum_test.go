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
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
)

type mockQuorumRouter struct {
	h               host.Host
	mu              sync.Mutex
	records         map[string]*api.SignedProviderRecord
	dropWrites      bool
	dropWithdraws   bool
	omitReads       bool
	stripAddr       bool
	badSig          bool
	backdateReceipt time.Duration
	backdateAnswer  time.Duration
	overrideEpoch   *uint64
}

func newMockQuorumRouter(t *testing.T) *mockQuorumRouter {
	t.Helper()
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	m := &mockQuorumRouter{h: h, records: map[string]*api.SignedProviderRecord{}}
	h.SetStreamHandler(api.DirectoryProtocolID, m.handle)
	return m
}

func (m *mockQuorumRouter) handle(s network.Stream) {
	defer func() { _ = s.Close() }()
	frame, err := msgio.NewVarintReaderSize(s, directoryMaxMessage).ReadMsg()
	if err != nil {
		return
	}
	var req api.DirectoryRequest
	if err := proto.Unmarshal(frame, &req); err != nil {
		return
	}
	signer, err := api.SignerFromLibp2pPrivKey(m.h.Peerstore().PrivKey(m.h.ID()))
	if err != nil {
		return
	}
	var resp api.DirectoryResponse
	m.mu.Lock()
	switch q := req.GetRequest().(type) {
	case *api.DirectoryRequest_Provide:
		if m.dropWrites {
			resp.Error = "offline"
			break
		}
		sr := q.Provide.GetSignedRecord()
		m.records[string(sr.GetKey())] = proto.Clone(sr).(*api.SignedProviderRecord)
		recDigest, _ := api.SignedProviderRecordDigest(sr)
		acceptAt := time.Now().Add(-m.backdateReceipt)
		effExp := acceptAt.Add(15 * time.Minute)
		if sr.GetExpireTime().AsTime().Before(effExp) {
			effExp = sr.GetExpireTime().AsTime()
		}
		rcpt := &api.DirectoryPlacementReceipt{
			RouterPeerId:        m.h.ID().String(),
			Key:                 slices.Clone(sr.GetKey()),
			ProviderPeerId:      sr.GetProviderPeerId(),
			RecordSeqNo:         sr.GetSeqNo(),
			Epoch:               sr.GetEpoch(),
			AcceptTime:          timestamppb.New(acceptAt),
			RecordDigest:        recDigest[:],
			EffectiveExpireTime: timestamppb.New(effExp),
		}
		_ = api.SignDirectoryPlacementReceipt(rcpt, signer)
		resp.PlacementReceipt = rcpt
	case *api.DirectoryRequest_Withdraw:
		if m.dropWithdraws {
			resp.Error = "offline"
			break
		}
		delete(m.records, string(q.Withdraw.GetKey()))
	case *api.DirectoryRequest_FindProviders:
		var raw []*api.SignedProviderRecord
		if sr, ok := m.records[string(q.FindProviders.GetKey())]; ok && !m.omitReads {
			cloned := proto.Clone(sr).(*api.SignedProviderRecord)
			addrs := slices.Clone(cloned.GetAddrs())
			if m.stripAddr && len(addrs) > 0 {
				addrs = addrs[:len(addrs)-1]
			}
			resp.Providers = append(resp.Providers, &api.PeerRecord{
				PeerId:       cloned.GetProviderPeerId(),
				Addrs:        addrs,
				SignedRecord: cloned,
			})
			raw = append(raw, cloned)
		}
		digest, _ := api.ComputeRecordSetDigest(raw)
		ansEpoch := q.FindProviders.GetEpoch()
		if m.overrideEpoch != nil {
			ansEpoch = *m.overrideEpoch
		}
		ans := &api.SignedDirectoryAnswer{
			RouterPeerId:    m.h.ID().String(),
			Key:             slices.Clone(q.FindProviders.GetKey()),
			CallerNonce:     slices.Clone(q.FindProviders.GetCallerNonce()),
			Epoch:           ansEpoch,
			RecordSetDigest: digest[:],
			AnswerTime:      timestamppb.New(time.Now().Add(-m.backdateAnswer)),
		}
		_ = api.SignDirectoryAnswer(ans, signer)
		if m.badSig {
			ans.Signature[0] ^= 0xff
		}
		resp.SignedAnswer = ans
	}
	m.mu.Unlock()
	out, _ := proto.Marshal(&resp)
	_ = msgio.NewVarintWriter(s).WriteMsg(out)
}

func TestRouterDirectoryQuorumReadWriteAndEvidence(t *testing.T) {
	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })

	routers := make([]*mockQuorumRouter, 7)
	pids := make([]peer.ID, 7)
	ctx := context.Background()
	for i := range routers {
		routers[i] = newMockQuorumRouter(t)
		pids[i] = routers[i].h.ID()
		if err := clientHost.Connect(ctx, peer.AddrInfo{ID: pids[i], Addrs: routers[i].h.Addrs()}); err != nil {
			t.Fatal(err)
		}
	}

	salt := make([]byte, api.KademliaEpochSaltBytes)
	_, _ = rand.Read(salt)
	var evMu sync.Mutex
	var evidence []*api.SuppressionEvidence

	_, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, clientHost.ID(), api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	dir := &routerDirectory{
		host:    clientHost,
		routers: func() []peer.ID { return pids },
		addrs:   clientHost.Addrs,
		settings: func() api.DirectorySettings {
			return api.DirectorySettings{
				Replication: 7,
				RecordTTL:   15 * time.Minute,
				QuorumW:     5,
				QuorumR:     5,
			}
		},
		epoch: func() (uint64, []byte) { return 4, salt },
		signer: func() (peer.ID, stdcrypto.Signer, []byte, time.Time, error) {
			sg, err := api.SignerFromLibp2pPrivKey(clientHost.Peerstore().PrivKey(clientHost.ID()))
			return clientHost.ID(), sg, clientBiscuit, time.Now().Add(time.Hour), err
		},
		onEvidence: func(ev *api.SuppressionEvidence, _ []*api.SignedProviderRecord) {
			evMu.Lock()
			evidence = append(evidence, ev)
			evMu.Unlock()
		},
	}

	key, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "quorum-svc")
	if err != nil {
		t.Fatal(err)
	}
	// 7/7 honest write succeeds and MUST wire-seal ProviderBiscuit.
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err != nil {
		t.Fatalf("quorum Provide: %v", err)
	}
	routers[0].mu.Lock()
	storedSR := routers[0].records[string(key)]
	routers[0].mu.Unlock()
	if storedSR == nil {
		t.Fatal("expected stored signed record on router 0")
	}
	if sealed, sErr := identity.IsBiscuitSealed(storedSR.GetProviderBiscuit()); sErr != nil || !sealed {
		t.Fatalf("stored SignedProviderRecord.ProviderBiscuit must be wire-sealed (sealed=%v err=%v)", sealed, sErr)
	}
	time.Sleep(2 * time.Millisecond)

	// Make router 0 omit (still valid signature, triggers RECORD_OMISSION),
	// router 1 strip an address (disqualified from quorum),
	// router 2 return bad signature (disqualified from quorum).
	// Remaining valid signed answers: 5/7 >= QuorumR=5.
	routers[0].mu.Lock()
	routers[0].omitReads = true
	routers[0].mu.Unlock()
	routers[1].mu.Lock()
	routers[1].stripAddr = true
	routers[1].mu.Unlock()
	routers[2].mu.Lock()
	routers[2].badSig = true
	routers[2].mu.Unlock()

	found, err := dir.FindProviders(ctx, key, 10)
	if err != nil {
		t.Fatalf("quorum FindProviders with 2 disqualified + 1 omitting: %v", err)
	}
	if len(found) != 1 || found[0].ID != clientHost.ID() {
		t.Fatalf("unexpected found providers: %v", found)
	}
	if len(found[0].Addrs) != len(clientHost.Addrs()) {
		t.Fatalf("got %d addrs, want intact %d", len(found[0].Addrs), len(clientHost.Addrs()))
	}
	evMu.Lock()
	if len(evidence) != 1 || evidence[0].GetAccusedRouterPeerId() != pids[0].String() {
		t.Fatalf("expected 1 RECORD_OMISSION evidence against router 0, got %d", len(evidence))
	}
	evMu.Unlock()

	// Disqualify a 3rd router -> only 4/7 valid answers < QuorumR=5 -> fail closed.
	routers[3].mu.Lock()
	routers[3].badSig = true
	routers[3].mu.Unlock()
	if _, err := dir.FindProviders(ctx, key, 10); err == nil {
		t.Fatal("expected quorum FindProviders to fail closed with only 4/7 valid answers")
	}

	// Write fails closed when 3 routers drop writes (4/7 < QuorumW=5).
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].dropWrites = true
		routers[i].mu.Unlock()
	}
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err == nil {
		t.Fatal("expected quorum Provide to fail closed with only 4/7 receipts")
	}

	// Stratified committee failure must fail closed (never fall back to d.routers()).
	for i := range routers {
		routers[i].mu.Lock()
		routers[i].dropWrites = false
		routers[i].dropWithdraws = false
		routers[i].omitReads = false
		routers[i].stripAddr = false
		routers[i].badSig = false
		routers[i].mu.Unlock()
	}
	dir.committee = func([]byte) ([]peer.ID, bool, error) {
		return nil, true, errors.New("insufficient diverse Stratum-0 domains")
	}
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err == nil {
		t.Fatal("expected Provide to fail closed when stratified committee fails")
	}
	if _, err := dir.FindProviders(ctx, key, 10); err == nil {
		t.Fatal("expected FindProviders to fail closed when stratified committee fails")
	}
	dir.committee = nil

	// Backdated placement receipt (> DirectoryTimestampMaxSkew) is rejected.
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].backdateReceipt = 2 * api.DirectoryTimestampMaxSkew
		routers[i].mu.Unlock()
	}
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err == nil {
		t.Fatal("expected Provide to reject backdated placement receipts")
	}
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].backdateReceipt = 0
		routers[i].mu.Unlock()
	}
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err != nil {
		t.Fatalf("clean Provide: %v", err)
	}

	// Backdated signed answer is rejected.
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].backdateAnswer = 2 * api.DirectoryTimestampMaxSkew
		routers[i].mu.Unlock()
	}
	if _, err := dir.FindProviders(ctx, key, 10); err == nil {
		t.Fatal("expected FindProviders to reject backdated signed answers")
	}
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].backdateAnswer = 0
		routers[i].mu.Unlock()
	}

	// Partial Withdraw (2/7 acks < QuorumW=5) returns error AND clears cached
	// receipts for the 2 acking routers so subsequent reads emit 0 FP evidence.
	for i := 2; i < 7; i++ {
		routers[i].mu.Lock()
		routers[i].dropWithdraws = true
		routers[i].mu.Unlock()
	}
	if err := dir.Withdraw(ctx, key); err == nil {
		t.Fatal("expected partial Withdraw to return error")
	}
	evMu.Lock()
	evidence = nil
	evMu.Unlock()
	time.Sleep(2 * time.Millisecond)
	if _, err := dir.FindProviders(ctx, key, 10); err != nil {
		t.Fatalf("FindProviders after partial Withdraw: %v", err)
	}
	evMu.Lock()
	if len(evidence) != 0 {
		t.Fatalf("expected 0 omission evidence after partial Withdraw on acking routers, got %d", len(evidence))
	}
	evMu.Unlock()

	// Epoch == 0 mismatch is rejected unconditionally.
	dir.epoch = func() (uint64, []byte) { return 0, salt }
	if err := dir.Provide(ctx, key, "mcp://quorum-svc"); err != nil {
		t.Fatalf("Provide at epoch 0: %v", err)
	}
	wrongEp := uint64(1)
	for i := 0; i < 3; i++ {
		routers[i].mu.Lock()
		routers[i].overrideEpoch = &wrongEp
		routers[i].mu.Unlock()
	}
	if _, err := dir.FindProviders(ctx, key, 10); err == nil {
		t.Fatal("expected epoch 0 read to reject epoch 1 answers")
	}
}

func TestNodeParseStratum0RosterRejectsNonCanonicalPeerID(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lp, err := crypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPublicKey(lp)
	if err != nil {
		t.Fatal(err)
	}
	hk := bytes.Repeat([]byte{0x33}, 32)
	got := parseStratum0Roster([]*api.RouterInfo{
		{
			PeerId:    peer.ToCid(pid).String(),
			Stratum:   api.NetworkStratum_NETWORK_STRATUM_0_CORE,
			HwTier:    api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			HwFamily:  "amd-sev-snp",
			HwKeyHash: hk,
		},
	})
	if len(got) != 0 {
		t.Fatalf("expected non-canonical CID peer_id to be rejected, got %d", len(got))
	}
}

func TestNodeInfoHydrationAndSyncAfterRefreshCatalog(t *testing.T) {
	// node restored from watermark (seenSignedInfo=true, infoHydrated=false)
	// still hydrates salt on equal (sign_time, epoch), and syncMeshInfo still runs
	// reconcileBannedPeers after refreshRouterCatalog applied the same (sign_time, epoch).
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, bannedPub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bannedPID, err := peer.IDFromPublicKey(bannedPub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	salt := bytes.Repeat([]byte{0x77}, api.KademliaEpochSaltBytes)
	info := &api.ControlPlaneInfoResponse{
		QuorumEpoch:       4,
		KademliaEpochSalt: salt,
		BannedPeerIds:     []string{bannedPID.String()},
	}
	if err := api.SignControlPlaneInfo(info, 0, cpPriv, now); err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveControlPlaneURL(srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveInfoWatermark(now, 4); err != nil {
		t.Fatal(err)
	}
	nodePriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewAgentMeshNode(Options{
		Store:              st,
		PrivKey:            nodePriv,
		ControlPlanePubKey: cpPub,
		BiscuitTimeout:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := n.applyControlPlaneInfo(info, now)
	if err != nil || !accepted {
		t.Fatalf("expected equal-watermark hydration after restart, accepted=%v err=%v", accepted, err)
	}
	n.mu.Lock()
	gotSalt := slices.Clone(n.kademliaEpochSalt)
	n.mu.Unlock()
	if !bytes.Equal(gotSalt, salt) {
		t.Fatalf("expected hydrated salt %x, got %x", salt, gotSalt)
	}
	if err := n.syncMeshInfo(context.Background(), srv.URL); err != nil {
		t.Fatalf("syncMeshInfo after refreshRouterCatalog-style apply: %v", err)
	}
	if !n.revocations.IsPeerBanned(bannedPID.String()) {
		t.Fatal("expected syncMeshInfo to reconcile banned peers even after applyControlPlaneInfo already hydrated the same (sign_time, epoch)")
	}
}
