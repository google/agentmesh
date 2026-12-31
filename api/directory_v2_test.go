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

package api

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type testRouterIdentity struct {
	pid     peer.ID
	priv    ed25519.PrivateKey
	vrfPriv *ecdsa.PrivateKey
	info    *RouterInfo
}

func newTestRouterIdentity(t *testing.T, stratum NetworkStratum, hwFamily, opDomain, ingressURL string) testRouterIdentity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lpPub, err := libp2pcrypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPublicKey(lpPub)
	if err != nil {
		t.Fatal(err)
	}
	vrfPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vrfPub, err := ECVRFEncodePublicKey(&vrfPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hwHash := sha256.Sum256(append([]byte("hw:"), pub...))
	return testRouterIdentity{
		pid:     pid,
		priv:    priv,
		vrfPriv: vrfPriv,
		info: &RouterInfo{
			PeerId:           pid.String(),
			Stratum:          stratum,
			HwTier:           HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			HwFamily:         hwFamily,
			OperatorDomain:   opDomain,
			HwKeyHash:        hwHash[:],
			IngressUrl:       ingressURL,
			VrfPublicKeyP256: vrfPub,
		},
	}
}

func TestControlPlaneInfoSignAndVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x42}, KademliaEpochSaltBytes)
	revHash := bytes.Repeat([]byte{0xaa}, 32)
	now := time.Now().UTC().Truncate(time.Second)

	resp := &ControlPlaneInfoResponse{
		QuorumEpoch:        7,
		KademliaEpochSalt:  salt,
		RevocationHeadSeq:  42,
		RevocationHeadHash: revHash,
		BannedPeerIds:      []string{"peer-banned"},
	}
	if err := SignControlPlaneInfo(resp, 0, priv, now); err != nil {
		t.Fatalf("SignControlPlaneInfo legacy: %v", err)
	}
	// Post-signature transparency_receipt (field 15) is excluded from signature.
	resp.TransparencyReceipt = &TransparencyReceipt{LogId: "log-1", TreeSize: 10}
	if err := VerifyControlPlaneInfo(resp, []ed25519.PublicKey{pub}, nil, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyControlPlaneInfo legacy: %v", err)
	}
	// Tampering salt fails verification.
	resp.KademliaEpochSalt[0] ^= 0xff
	if err := VerifyControlPlaneInfo(resp, []ed25519.PublicKey{pub}, nil, now.Add(time.Minute)); err == nil {
		t.Fatal("expected failure after tampering kademlia_epoch_salt")
	}
	resp.KademliaEpochSalt[0] ^= 0xff
	// Stale timestamp fails.
	if err := VerifyControlPlaneInfo(resp, []ed25519.PublicKey{pub}, nil, now.Add(KeysResponseFreshness+time.Minute)); err == nil {
		t.Fatal("expected failure for stale sign_time")
	}

	// Tier-0 key ID signing.
	kid, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 7, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignControlPlaneInfo(resp, kid, priv, now); err != nil {
		t.Fatalf("SignControlPlaneInfo tier0: %v", err)
	}
	if err := VerifyControlPlaneInfo(resp, nil, map[uint32]crypto.PublicKey{kid: pub}, now); err != nil {
		t.Fatalf("VerifyControlPlaneInfo tier0: %v", err)
	}
	// Tier-1 key ID must be rejected.
	t1, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 7, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignControlPlaneInfo(resp, t1, priv, now); err == nil {
		t.Fatal("expected Tier-1 signing_key_id rejection")
	}
	// Stratum-0 router advertising ingress_url must be rejected.
	badRouter := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-a", "https://edge.example/ingress")
	badResp := &ControlPlaneInfoResponse{Routers: []*RouterInfo{badRouter.info}}
	if err := SignControlPlaneInfo(badResp, 0, priv, now); err == nil {
		t.Fatal("expected rejection of Stratum-0 router with ingress_url")
	}
}

func TestSelectCommitteeDiversityAndStratumExclusion(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, KademliaEpochSaltBytes)
	key, err := ServiceKey(ServiceType_SERVICE_TYPE_MCP, "vault")
	if err != nil {
		t.Fatal(err)
	}

	var routers []*RouterInfo
	families := []string{"amd-sev-snp", "intel-tdx", "arm-cca"}
	for i := 0; i < 9; i++ {
		r := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, families[i%3], fmt.Sprintf("op-%d", i%3), "")
		routers = append(routers, r.info)
	}
	// Edge, endpoint, ingress-carrying Stratum-0, and empty-hw_family routers must be excluded.
	edge := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_1_EDGE, "amd-sev-snp", "op-x", "https://e.example/ingress")
	ep := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_2_ENDPOINT, "intel-tdx", "op-x", "")
	badCore := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "arm-cca", "op-x", "https://bad.example/ingress")
	noHW := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "", "op-x", "")
	routers = append(routers, edge.info, ep.info, badCore.info, noHW.info)

	committee, err := SelectCommittee(routers, salt, key, 6, 2, 2, 3)
	if err != nil {
		t.Fatalf("SelectCommittee: %v", err)
	}
	if len(committee) != 6 {
		t.Fatalf("committee len = %d, want 6", len(committee))
	}
	hwCounts := map[string]int{}
	opCounts := map[string]int{}
	for _, ri := range committee {
		if ri.GetPeerId() == edge.pid.String() || ri.GetPeerId() == ep.pid.String() || ri.GetPeerId() == badCore.pid.String() || ri.GetPeerId() == noHW.pid.String() {
			t.Fatalf("ineligible router %s admitted into committee", ri.GetPeerId())
		}
		hwCounts[ri.GetHwFamily()]++
		opCounts[ri.GetOperatorDomain()]++
	}
	if len(hwCounts) < 3 {
		t.Fatalf("distinct hw_family = %d, want >= 3", len(hwCounts))
	}
	for f, c := range hwCounts {
		if c > 2 {
			t.Fatalf("hw_family %s count = %d > max 2", f, c)
		}
	}
	for o, c := range opCounts {
		if c > 2 {
			t.Fatalf("operator_domain %s count = %d > max 2", o, c)
		}
	}

	// Monoculture pool fails closed when minDomains=2.
	mono := []*RouterInfo{
		newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-1", "").info,
		newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-2", "").info,
	}
	if _, err := SelectCommittee(mono, salt, key, 2, 2, 2, 2); err == nil {
		t.Fatal("expected failure when pool has only 1 hw_family and minDomains=2")
	}

	// Duplicate hw_key_hash fails closed (cannot count one silicon chip twice).
	dupA := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-1", "").info
	dupB := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "intel-tdx", "op-2", "").info
	dupB.HwKeyHash = slices.Clone(dupA.HwKeyHash)
	if _, err := SelectCommittee([]*RouterInfo{dupA, dupB}, salt, key, 2, 2, 2, 2); err == nil {
		t.Fatal("expected failure for duplicate hw_key_hash")
	}

	// Software-only tier is excluded from Stratum-0 committees.
	sw := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-1", "").info
	sw.HwTier = HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
	if _, err := SelectCommittee([]*RouterInfo{sw}, salt, key, 1, 1, 1, 1); err == nil {
		t.Fatal("expected failure for software-only Stratum-0 candidate")
	}

	// Backtracking DFS finds valid committee when greedy starves:
	// R1(A,1), R2(A,2), R3(B,2), R4(A,3) sorted by XOR distance; greedy picks
	// R1, R2 and gets stuck, while DFS finds R1, R3, R4.
	kid, err := KeyID(salt, key)
	if err != nil {
		t.Fatal(err)
	}
	four := make([]testRouterIdentity, 4)
	for i := range four {
		four[i] = newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "tmp", "tmp", "")
	}
	slices.SortFunc(four, func(a, b testRouterIdentity) int {
		oa, _ := OverlayID(salt, a.pid, a.info.HwKeyHash)
		ob, _ := OverlayID(salt, b.pid, b.info.HwKeyHash)
		da := xorDistance32(oa, kid)
		db := xorDistance32(ob, kid)
		return bytes.Compare(da[:], db[:])
	})
	pairs := [][2]string{{"A", "1"}, {"A", "2"}, {"B", "2"}, {"A", "3"}}
	pool := make([]*RouterInfo, 4)
	for i := range four {
		four[i].info.HwFamily = pairs[i][0]
		four[i].info.OperatorDomain = pairs[i][1]
		pool[i] = four[i].info
	}
	bt, err := SelectCommittee(pool, salt, key, 3, 2, 1, 2)
	if err != nil {
		t.Fatalf("expected backtracking SelectCommittee to succeed, got: %v", err)
	}
	gotIDs := []string{bt[0].PeerId, bt[1].PeerId, bt[2].PeerId}
	wantIDs := []string{four[0].pid.String(), four[2].pid.String(), four[3].pid.String()}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("backtracking committee = %v, want %v", gotIDs, wantIDs)
	}

	// Reserved topology label keys cannot be self-declared.
	for _, reserved := range []string{"operator_domain", "vrf_public_key_p256", "stratum"} {
		if err := ValidateLabelKeyNotReserved(reserved); err == nil {
			t.Fatalf("expected ValidateLabelKeyNotReserved(%q) to fail", reserved)
		}
	}
}

func TestVerifySuppressionEvidenceZeroFalsePositives(t *testing.T) {
	router := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-1", "")
	provider := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_2_ENDPOINT, "intel-tdx", "op-2", "")
	key, err := ServiceKey(ServiceType_SERVICE_TYPE_MCP, "billing")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	rec := &SignedProviderRecord{
		Key:             key,
		ProviderPeerId:  provider.pid.String(),
		Service:         "mcp://billing",
		Addrs:           []string{"/ip4/127.0.0.1/tcp/4001/p2p/" + provider.pid.String()},
		ProviderBiscuit: []byte("opaque-biscuit-bytes"),
		SeqNo:           1,
		Epoch:           3,
		ExpireTime:      timestamppb.New(now.Add(15 * time.Minute)),
	}
	if err := SignProviderRecord(rec, provider.priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifySignedProviderRecord(rec, nil, now); err != nil {
		t.Fatal(err)
	}

	recDigest, err := SignedProviderRecordDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	rcpt := &DirectoryPlacementReceipt{
		RouterPeerId:        router.pid.String(),
		Key:                 key,
		ProviderPeerId:      provider.pid.String(),
		RecordSeqNo:         1,
		Epoch:               3,
		AcceptTime:          timestamppb.New(now),
		RecordDigest:        recDigest[:],
		EffectiveExpireTime: timestamppb.New(now.Add(15 * time.Minute)),
	}
	if err := SignDirectoryPlacementReceipt(rcpt, router.priv); err != nil {
		t.Fatal(err)
	}

	emptyDigest, err := ComputeRecordSetDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x77}, 32)
	ansEmpty := &SignedDirectoryAnswer{
		RouterPeerId:       router.pid.String(),
		Key:                key,
		CallerNonce:        nonce,
		Epoch:              3,
		RecordSetDigest:    emptyDigest[:],
		RevocationHeadSeq:  10,
		RevocationHeadHash: bytes.Repeat([]byte{0x10}, 32),
		AnswerTime:         timestamppb.New(now.Add(10 * time.Second)),
	}
	if err := SignDirectoryAnswer(ansEmpty, router.priv); err != nil {
		t.Fatal(err)
	}

	evOmit := &SuppressionEvidence{
		Kind:                SuppressionEvidence_RECORD_OMISSION,
		AccusedRouterPeerId: router.pid.String(),
		PlacementReceipt:    rcpt,
		AnswerA:             ansEmpty,
	}
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	biscuitExpiry := now.Add(time.Hour)
	baseOpts := func() SuppressionVerifyOptions {
		return SuppressionVerifyOptions{
			RecordTTL:                 15 * time.Minute,
			ReceiptedRecord:           rec,
			ProviderBiscuitExpiry:     biscuitExpiry,
			TrustedControlPlaneLegacy: []ed25519.PublicKey{cpPub},
		}
	}

	// Missing ReceiptedRecord or ProviderBiscuitExpiry is rejected fail-closed.
	if err := VerifySuppressionEvidence(evOmit, SuppressionVerifyOptions{
		RecordTTL:             15 * time.Minute,
		ProviderBiscuitExpiry: biscuitExpiry,
	}); err == nil {
		t.Fatal("expected failure when ReceiptedRecord is nil")
	}
	if err := VerifySuppressionEvidence(evOmit, SuppressionVerifyOptions{
		RecordTTL:       15 * time.Minute,
		ReceiptedRecord: rec,
	}); err == nil {
		t.Fatal("expected failure when ProviderBiscuitExpiry is zero")
	}
	// Expired provider Biscuit cancels accusation (0% FP).
	optsExpBiscuit := baseOpts()
	optsExpBiscuit.ProviderBiscuitExpiry = now.Add(5 * time.Second)
	if err := VerifySuppressionEvidence(evOmit, optsExpBiscuit); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation after ProviderBiscuitExpiry, got %v", err)
	}

	// Provider seq_no equivocation: signing a second distinct record
	// with the same (key, provider, epoch, seq=1) cannot frame an honest router.
	recEquiv := &SignedProviderRecord{
		Key:             key,
		ProviderPeerId:  provider.pid.String(),
		Service:         "mcp://billing",
		Addrs:           []string{"/ip4/127.0.0.1/tcp/4002/p2p/" + provider.pid.String()},
		ProviderBiscuit: []byte("opaque-biscuit-bytes"),
		SeqNo:           1,
		Epoch:           3,
		ExpireTime:      timestamppb.New(now.Add(15 * time.Minute)),
	}
	if err := SignProviderRecord(recEquiv, provider.priv); err != nil {
		t.Fatal(err)
	}
	optsEquiv := baseOpts()
	optsEquiv.ReceiptedRecord = recEquiv
	if err := VerifySuppressionEvidence(evOmit, optsEquiv); err == nil {
		t.Fatal("expected failure when ReceiptedRecord digest differs from placement_receipt (provider equivocation)")
	}
	// Ancient lifted-ban replay from before acceptAt - KeysResponseFreshness must NOT evade omission.
	evOldBan := &MeshEvent{
		Type:      MeshEvent_BANNED,
		PeerId:    provider.pid.String(),
		EventTime: timestamppb.New(now.Add(-(KeysResponseFreshness + time.Second))),
	}
	if err := SignMeshEvent(evOldBan, 0, cpPriv, evOldBan.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsOldBan := baseOpts()
	optsOldBan.DefenseRevocations = []*MeshEvent{evOldBan}
	if err := VerifySuppressionEvidence(evOmit, optsOldBan); err != nil {
		t.Fatalf("ancient BANNED event before acceptAt - KeysResponseFreshness must not defeat RECORD_OMISSION: %v", err)
	}
	// Delayed BANNED event within the router's KeysResponseFreshness acceptance window DOES cancel omission.
	evDelayedBan := &MeshEvent{
		Type:      MeshEvent_BANNED,
		PeerId:    provider.pid.String(),
		EventTime: timestamppb.New(now.Add(-3 * time.Minute)),
	}
	if err := SignMeshEvent(evDelayedBan, 0, cpPriv, evDelayedBan.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsDelayedBan := baseOpts()
	optsDelayedBan.DefenseRevocations = []*MeshEvent{evDelayedBan}
	if err := VerifySuppressionEvidence(evOmit, optsDelayedBan); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for 3m-delayed BANNED event within KeysResponseFreshness, got %v", err)
	}
	// Slightly future-skewed (<= DirectoryTimestampMaxSkew) CP defense event is accepted.
	evSkewBan := &MeshEvent{
		Type:      MeshEvent_BANNED,
		PeerId:    provider.pid.String(),
		EventTime: timestamppb.New(now.Add(20 * time.Second)), // 10s ahead of answerAt (now+10s)
	}
	if err := SignMeshEvent(evSkewBan, 0, cpPriv, evSkewBan.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsSkewBan := baseOpts()
	optsSkewBan.DefenseRevocations = []*MeshEvent{evSkewBan}
	if err := VerifySuppressionEvidence(evOmit, optsSkewBan); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for skewed honest BANNED defense, got %v", err)
	}
	// Signed RevocationsResponse snapshot cancels accusation.
	revResp := &RevocationsResponse{
		BannedPeerIds: []string{provider.pid.String()},
		QuorumEpoch:   3,
	}
	if err := SignRevocationsResponse(revResp, 0, cpPriv, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	optsRevResp := baseOpts()
	optsRevResp.DefenseRevocationResponses = []*RevocationsResponse{revResp}
	if err := VerifySuppressionEvidence(evOmit, optsRevResp); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for signed RevocationsResponse defense, got %v", err)
	}
	// Signed ControlPlaneInfoResponse carrying banned peer cancels accusation.
	infoDef := &ControlPlaneInfoResponse{
		BannedPeerIds: []string{provider.pid.String()},
		QuorumEpoch:   3,
	}
	if err := SignControlPlaneInfo(infoDef, 0, cpPriv, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	optsInfoDef := baseOpts()
	optsInfoDef.DefenseControlPlaneInfos = []*ControlPlaneInfoResponse{infoDef}
	if err := VerifySuppressionEvidence(evOmit, optsInfoDef); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for signed ControlPlaneInfoResponse defense, got %v", err)
	}
	infoDelayed := &ControlPlaneInfoResponse{BannedPeerIds: []string{provider.pid.String()}, QuorumEpoch: 3}
	if err := SignControlPlaneInfo(infoDelayed, 0, cpPriv, now.Add(-3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	optsInfoDelayed := baseOpts()
	optsInfoDelayed.DefenseControlPlaneInfos = []*ControlPlaneInfoResponse{infoDelayed}
	if err := VerifySuppressionEvidence(evOmit, optsInfoDelayed); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for 3m-delayed /info defense within KeysResponseFreshness, got %v", err)
	}
	// Short-lived revocation expiring between acceptAt and answerAt still cancels accusation,
	// whereas one expiring before acceptAt - skew or at event_time does not.
	evShort := &MeshEvent{
		Type:                 MeshEvent_BANNED,
		PeerId:               provider.pid.String(),
		EventTime:            timestamppb.New(now.Add(2 * time.Second)),
		RevocationExpireTime: timestamppb.New(now.Add(5 * time.Second)),
	}
	if err := SignMeshEvent(evShort, 0, cpPriv, evShort.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsShort := baseOpts()
	optsShort.DefenseRevocations = []*MeshEvent{evShort}
	if err := VerifySuppressionEvidence(evOmit, optsShort); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for short-lived revocation active at evTime, got %v", err)
	}
	revIDOld := bytes.Repeat([]byte{0x6a}, 32)
	evExpiredBeforeAccept := &MeshEvent{
		Type:                 MeshEvent_BISCUIT_REVOKED,
		RevocationDigest:     revIDOld,
		EventTime:            timestamppb.New(now.Add(-2 * DirectoryTimestampMaxSkew)),
		RevocationExpireTime: timestamppb.New(now.Add(-DirectoryTimestampMaxSkew - time.Second)),
	}
	if err := SignMeshEvent(evExpiredBeforeAccept, 0, cpPriv, evExpiredBeforeAccept.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsOld := baseOpts()
	optsOld.DefenseRevocations = []*MeshEvent{evExpiredBeforeAccept}
	optsOld.ProviderBiscuitRevocationIDs = [][]byte{revIDOld}
	if err := VerifySuppressionEvidence(evOmit, optsOld); err != nil {
		t.Fatalf("revocation expired before acceptAt - skew must not defeat RECORD_OMISSION: %v", err)
	}
	evZeroTTL := &MeshEvent{
		Type:                 MeshEvent_BANNED,
		PeerId:               provider.pid.String(),
		EventTime:            timestamppb.New(now.Add(2 * time.Second)),
		RevocationExpireTime: timestamppb.New(now.Add(2 * time.Second)),
	}
	if err := SignMeshEvent(evZeroTTL, 0, cpPriv, evZeroTTL.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsZeroTTL := baseOpts()
	optsZeroTTL.DefenseRevocations = []*MeshEvent{evZeroTTL}
	if err := VerifySuppressionEvidence(evOmit, optsZeroTTL); err != nil {
		t.Fatalf("revocation with expire_time == event_time must not defeat RECORD_OMISSION: %v", err)
	}

	// Valid omission proof.
	if err := VerifySuppressionEvidence(evOmit, baseOpts()); err != nil {
		t.Fatalf("expected valid RECORD_OMISSION: %v", err)
	}
	// Valid SignedWithdrawal with seq 2 (> 1) cancels accusation (0% FP).
	w := &SignedWithdrawal{
		Key:            key,
		ProviderPeerId: provider.pid.String(),
		SeqNo:          2,
		Epoch:          3,
		WithdrawTime:   timestamppb.New(now.Add(5 * time.Second)),
	}
	if err := SignWithdrawal(w, provider.priv); err != nil {
		t.Fatal(err)
	}
	optsW := baseOpts()
	optsW.ActiveWithdrawals = []*SignedWithdrawal{w}
	if err := VerifySuppressionEvidence(evOmit, optsW); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation with valid withdrawal, got %v", err)
	}
	// Forged withdrawal does NOT cancel accusation.
	forgedW := &SignedWithdrawal{
		Key:            key,
		ProviderPeerId: provider.pid.String(),
		SeqNo:          2,
		Epoch:          3,
		WithdrawTime:   timestamppb.New(now.Add(5 * time.Second)),
		Signature:      slices.Clone(w.Signature),
	}
	forgedW.Signature[0] ^= 0x01
	optsForgedW := baseOpts()
	optsForgedW.ActiveWithdrawals = []*SignedWithdrawal{forgedW}
	if err := VerifySuppressionEvidence(evOmit, optsForgedW); err != nil {
		t.Fatalf("forged withdrawal must not defeat RECORD_OMISSION: %v", err)
	}
	// Banned provider cancels accusation (0% FP).
	optsBan := baseOpts()
	optsBan.BannedPeers = map[peer.ID]bool{provider.pid: true}
	if err := VerifySuppressionEvidence(evOmit, optsBan); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for banned provider, got %v", err)
	}
	// Signed historical BANNED defense event cancels accusation even if unbanned later.
	evDefBan := &MeshEvent{
		Type:      MeshEvent_BANNED,
		PeerId:    provider.pid.String(),
		EventTime: timestamppb.New(now.Add(5 * time.Second)),
	}
	if err := SignMeshEvent(evDefBan, 0, cpPriv, evDefBan.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsDefBan := baseOpts()
	optsDefBan.DefenseRevocations = []*MeshEvent{evDefBan}
	if err := VerifySuppressionEvidence(evOmit, optsDefBan); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for signed BANNED defense event, got %v", err)
	}
	// Signed BISCUIT_REVOKED defense event cancels accusation (0% FP).
	revID := bytes.Repeat([]byte{0x5e}, 32)
	evDefBiscuit := &MeshEvent{
		Type:             MeshEvent_BISCUIT_REVOKED,
		RevocationDigest: revID,
		EventTime:        timestamppb.New(now.Add(5 * time.Second)),
	}
	if err := SignMeshEvent(evDefBiscuit, 0, cpPriv, evDefBiscuit.EventTime.AsTime()); err != nil {
		t.Fatal(err)
	}
	optsDefBiscuit := baseOpts()
	optsDefBiscuit.DefenseRevocations = []*MeshEvent{evDefBiscuit}
	optsDefBiscuit.ProviderBiscuitRevocationIDs = [][]byte{revID}
	if err := VerifySuppressionEvidence(evOmit, optsDefBiscuit); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for signed BISCUIT_REVOKED defense event, got %v", err)
	}
	// Expired TTL cancels accusation (0% FP).
	optsTTL := baseOpts()
	optsTTL.RecordTTL = 5 * time.Second
	if err := VerifySuppressionEvidence(evOmit, optsTTL); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation after RecordTTL, got %v", err)
	}
	// Forged AnswerARecords mismatching digest fails.
	optsBadRecs := baseOpts()
	optsBadRecs.AnswerARecords = []*SignedProviderRecord{rec}
	if err := VerifySuppressionEvidence(evOmit, optsBadRecs); err == nil {
		t.Fatal("expected failure when AnswerARecords does not match digest")
	}

	// REVOCATION_SUPPRESSION.
	wm := &EventWatermarkReceipt{
		RouterPeerId: router.pid.String(),
		QuorumEpoch:  3,
		SeqNo:        42,
		EventHash:    bytes.Repeat([]byte{0x42}, 32),
		AckTime:      timestamppb.New(now.Add(5 * time.Second)),
	}
	if err := SignEventWatermarkReceipt(wm, router.priv); err != nil {
		t.Fatal(err)
	}
	evRev := &SuppressionEvidence{
		Kind:                SuppressionEvidence_REVOCATION_SUPPRESSION,
		AccusedRouterPeerId: router.pid.String(),
		PriorWatermark:      wm,
		AnswerA:             ansEmpty, // seq 10 < 42
	}
	if err := VerifySuppressionEvidence(evRev, SuppressionVerifyOptions{}); err != nil {
		t.Fatalf("expected valid REVOCATION_SUPPRESSION: %v", err)
	}

	// EQUIVOCATION (same key + nonce + epoch, different digest).
	nonEmptyDigest, err := ComputeRecordSetDigest([]*SignedProviderRecord{rec})
	if err != nil {
		t.Fatal(err)
	}
	ansFull := &SignedDirectoryAnswer{
		RouterPeerId:       router.pid.String(),
		Key:                key,
		CallerNonce:        nonce,
		Epoch:              3,
		RecordSetDigest:    nonEmptyDigest[:],
		RevocationHeadSeq:  10,
		RevocationHeadHash: bytes.Repeat([]byte{0x10}, 32),
		AnswerTime:         timestamppb.New(now.Add(10 * time.Second)),
	}
	if err := SignDirectoryAnswer(ansFull, router.priv); err != nil {
		t.Fatal(err)
	}
	evEq := &SuppressionEvidence{
		Kind:                SuppressionEvidence_EQUIVOCATION,
		AccusedRouterPeerId: router.pid.String(),
		AnswerA:             ansEmpty,
		AnswerB:             ansFull,
	}
	if err := VerifySuppressionEvidence(evEq, SuppressionVerifyOptions{}); err != nil {
		t.Fatalf("expected valid EQUIVOCATION: %v", err)
	}
	// Identical answers must NOT trigger EQUIVOCATION.
	evSame := &SuppressionEvidence{
		Kind:                SuppressionEvidence_EQUIVOCATION,
		AccusedRouterPeerId: router.pid.String(),
		AnswerA:             ansEmpty,
		AnswerB:             ansEmpty,
	}
	if err := VerifySuppressionEvidence(evSame, SuppressionVerifyOptions{}); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation for identical answers, got %v", err)
	}
	// Same nonce outside DirectoryAnswerNonceWindow is NOT equivocation.
	ansLate := &SignedDirectoryAnswer{
		RouterPeerId:       router.pid.String(),
		Key:                key,
		CallerNonce:        nonce,
		Epoch:              3,
		RecordSetDigest:    nonEmptyDigest[:],
		RevocationHeadSeq:  10,
		RevocationHeadHash: bytes.Repeat([]byte{0x10}, 32),
		AnswerTime:         timestamppb.New(now.Add(10*time.Second + DirectoryAnswerNonceWindow + time.Second)),
	}
	if err := SignDirectoryAnswer(ansLate, router.priv); err != nil {
		t.Fatal(err)
	}
	evLate := &SuppressionEvidence{
		Kind:                SuppressionEvidence_EQUIVOCATION,
		AccusedRouterPeerId: router.pid.String(),
		AnswerA:             ansEmpty,
		AnswerB:             ansLate,
	}
	if err := VerifySuppressionEvidence(evLate, SuppressionVerifyOptions{}); !errors.Is(err, ErrNoSuppressionViolation) {
		t.Fatalf("expected ErrNoSuppressionViolation outside nonce window, got %v", err)
	}
}

func TestPartitionSubEpochCertChainAndHorizon(t *testing.T) {
	baseSalt := bytes.Repeat([]byte{0x09}, KademliaEpochSaltBytes)
	r0 := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-1", "")
	r1 := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "intel-tdx", "op-2", "")
	r2 := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "arm-cca", "op-3", "")
	r3 := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op-4", "")
	roster := []*RouterInfo{r0.info, r1.info, r2.info, r3.info}
	settings := DirectorySettings{
		MaxPartitionHorizon:  30 * time.Minute,
		MinPartitionStratum0: 3,
		MinPartitionDomains:  2,
	}
	start := time.Now().UTC().Truncate(time.Second)
	if fips140.Enabled() {
		alpha, err := PartitionVRFAlpha(5, 1, baseSalt)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ECVRFProveP256(r0.vrfPriv, alpha); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("ECVRFProveP256 in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
		}
		stub := &PartitionSubEpochCert{
			BaseQuorumEpoch:    5,
			SubEpoch:           1,
			SubEpochSalt:       baseSalt,
			VrfOutput:          make([]byte, 32),
			VrfProof:           make([]byte, ECVRFProofSizeP256),
			LeaderPeerId:       r0.pid.String(),
			PartitionStartTime: timestamppb.New(start),
			ExpireTime:         timestamppb.New(start.Add(15 * time.Minute)),
		}
		if err := VerifyPartitionSubEpochCert(stub, roster, baseSalt, settings, start, start.Add(time.Minute)); !errors.Is(err, ErrECVRFDisabledInFIPS) {
			t.Fatalf("VerifyPartitionSubEpochCert in FIPS mode = %v, want ErrECVRFDisabledInFIPS", err)
		}
		return
	}

	buildCert := func(sub uint32, prevSalt []byte, leader testRouterIdentity, s, exp time.Time, signers []testRouterIdentity) *PartitionSubEpochCert {
		alpha, err := PartitionVRFAlpha(5, sub, prevSalt)
		if err != nil {
			t.Fatal(err)
		}
		proof, beta, err := ECVRFProveP256(leader.vrfPriv, alpha)
		if err != nil {
			t.Fatal(err)
		}
		nextSalt, err := DerivePartitionSubEpochSalt(5, sub, prevSalt, beta[:])
		if err != nil {
			t.Fatal(err)
		}
		c := &PartitionSubEpochCert{
			BaseQuorumEpoch:    5,
			SubEpoch:           sub,
			SubEpochSalt:       nextSalt[:],
			VrfOutput:          beta[:],
			VrfProof:           proof,
			LeaderPeerId:       leader.pid.String(),
			PartitionStartTime: timestamppb.New(s),
			ExpireTime:         timestamppb.New(exp),
		}
		for _, sg := range signers {
			if err := CosignPartitionSubEpochCert(c, sg.pid, sg.priv); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}

	c1 := buildCert(1, baseSalt, r0, start, start.Add(15*time.Minute), []testRouterIdentity{r0, r1, r2})
	c2 := buildCert(2, c1.SubEpochSalt, r1, start, start.Add(30*time.Minute), []testRouterIdentity{r1, r2, r3})
	if err := VerifyPartitionSubEpochCertChain([]*PartitionSubEpochCert{c1, c2}, roster, 5, baseSalt, settings, start, start.Add(20*time.Minute)); err != nil {
		t.Fatalf("VerifyPartitionSubEpochCertChain: %v", err)
	}
	// Past horizon fails closed.
	if err := VerifyPartitionSubEpochCertChain([]*PartitionSubEpochCert{c1, c2}, roster, 5, baseSalt, settings, start, start.Add(30*time.Minute)); err == nil {
		t.Fatal("expected failure at/past partition horizon")
	}
	// Shifting partition_start_time within [lastSignedInfoTime-skew, horizonEnd)
	// succeeds as long as expire_time stays <= horizonEnd.
	c1Later := buildCert(1, baseSalt, r0, start.Add(5*time.Minute), start.Add(30*time.Minute), []testRouterIdentity{r0, r1, r2})
	if err := VerifyPartitionSubEpochCert(c1Later, roster, baseSalt, settings, start, start.Add(6*time.Minute)); err != nil {
		t.Fatalf("expected partition cert starting 5m after lastSignedInfoTime within horizon to succeed: %v", err)
	}
	// Shifting expire_time past lastSignedInfoTime + MaxPartitionHorizon still fails closed.
	c1Shifted := buildCert(1, baseSalt, r0, start.Add(20*time.Minute), start.Add(35*time.Minute), []testRouterIdentity{r0, r1, r2})
	if err := VerifyPartitionSubEpochCert(c1Shifted, roster, baseSalt, settings, start, start.Add(21*time.Minute)); err == nil {
		t.Fatal("expected failure when expire_time extends past lastSignedInfoTime + MaxPartitionHorizon")
	}
	// Shifting partition_start_time past horizonEnd fails closed.
	c1Past := buildCert(1, baseSalt, r0, start.Add(31*time.Minute), start.Add(40*time.Minute), []testRouterIdentity{r0, r1, r2})
	if err := VerifyPartitionSubEpochCert(c1Past, roster, baseSalt, settings, start, start.Add(32*time.Minute)); err == nil {
		t.Fatal("expected failure when partition_start_time is past horizonEnd")
	}
	// Appending a bogus/nil/duplicate cosignature must NOT poison a valid cert.
	c1Poison := buildCert(1, baseSalt, r0, start, start.Add(15*time.Minute), []testRouterIdentity{r0, r1, r2})
	c1Poison.Cosignatures = append(c1Poison.Cosignatures, nil, &Cosignature{PeerId: r3.pid.String(), Signature: []byte("bogus")}, c1Poison.Cosignatures[0])
	if err := VerifyPartitionSubEpochCert(c1Poison, roster, baseSalt, settings, start, start.Add(time.Minute)); err != nil {
		t.Fatalf("expected bogus appended cosignatures to be skipped rather than poisoning cert: %v", err)
	}
	// Attempting to reset partition_start_time in sub_epoch 2 fails closed.
	c2Reset := buildCert(2, c1.SubEpochSalt, r1, start.Add(15*time.Minute), start.Add(45*time.Minute), []testRouterIdentity{r1, r2, r3})
	if err := VerifyPartitionSubEpochCertChain([]*PartitionSubEpochCert{c1, c2Reset}, roster, 5, baseSalt, settings, start, start.Add(20*time.Minute)); err == nil {
		t.Fatal("expected failure when sub_epoch 2 resets partition_start_time")
	}
	// CosignPartitionSubEpochCert rejects duplicate cosigner.
	if err := CosignPartitionSubEpochCert(c1, r0.pid, r0.priv); err == nil {
		t.Fatal("expected duplicate cosigner rejection")
	}
	// Insufficient domain diversity (only amd-sev-snp) fails closed even with duplicate cosigs.
	cMono := buildCert(1, baseSalt, r0, start, start.Add(10*time.Minute), []testRouterIdentity{r0, r3})
	cMono.Cosignatures = append(cMono.Cosignatures, cMono.Cosignatures[0])
	if err := VerifyPartitionSubEpochCert(cMono, roster, baseSalt, settings, start, start.Add(time.Minute)); err == nil {
		t.Fatal("expected failure for duplicate / single-domain cosignatures")
	}
	// Partition quarantine notice.
	qn := &PartitionQuarantineNotice{
		TargetPeerId:    r3.pid.String(),
		BaseQuorumEpoch: 5,
		SubEpoch:        2,
		NoticeTime:      timestamppb.New(start.Add(20 * time.Minute)),
		SubEpochSalt:    slices.Clone(c2.GetSubEpochSalt()),
	}
	for _, sg := range []testRouterIdentity{r0, r1, r2} {
		if err := CosignPartitionQuarantineNotice(qn, sg.pid, sg.priv); err != nil {
			t.Fatal(err)
		}
	}
	if err := VerifyPartitionQuarantineNotice(qn, c2, roster, settings, start.Add(20*time.Minute)); err != nil {
		t.Fatalf("VerifyPartitionQuarantineNotice: %v", err)
	}
	// Mismatched sub_epoch_salt must be rejected so cross-branch notices cannot apply.
	qnWrongSalt := &PartitionQuarantineNotice{
		TargetPeerId:    r3.pid.String(),
		BaseQuorumEpoch: 5,
		SubEpoch:        2,
		NoticeTime:      timestamppb.New(start.Add(20 * time.Minute)),
		SubEpochSalt:    bytes.Repeat([]byte{0xEE}, KademliaEpochSaltBytes),
	}
	for _, sg := range []testRouterIdentity{r0, r1, r2} {
		if err := CosignPartitionQuarantineNotice(qnWrongSalt, sg.pid, sg.priv); err != nil {
			t.Fatal(err)
		}
	}
	if err := VerifyPartitionQuarantineNotice(qnWrongSalt, c2, roster, settings, start.Add(20*time.Minute)); err == nil {
		t.Fatal("expected failure when partition quarantine notice sub_epoch_salt mismatches active cert")
	}
	// Target peer cannot count toward its own quarantine notice cosignatures.
	qnSelf := &PartitionQuarantineNotice{
		TargetPeerId:    r2.pid.String(),
		BaseQuorumEpoch: 5,
		SubEpoch:        2,
		NoticeTime:      timestamppb.New(start.Add(20 * time.Minute)),
		SubEpochSalt:    slices.Clone(c2.GetSubEpochSalt()),
	}
	for _, sg := range []testRouterIdentity{r0, r1, r2} {
		if err := CosignPartitionQuarantineNotice(qnSelf, sg.pid, sg.priv); err != nil {
			t.Fatal(err)
		}
	}
	if err := VerifyPartitionQuarantineNotice(qnSelf, c2, roster, settings, start.Add(20*time.Minute)); err == nil {
		t.Fatal("expected failure when target peer is one of the 3 required cosigners")
	}
	if err := VerifyPartitionQuarantineNotice(qn, c2, roster, settings, start.Add(31*time.Minute)); err == nil {
		t.Fatal("expected partition quarantine notice to fail when active cert expired")
	}
}

func TestPartitionCosignatureBucketSearchAndPoisonResilience(t *testing.T) {
	// 60 identical (amd, op1) + 2 (intel, op2) cosigners must succeed
	// without hitting DFS step limit, and >4096 prepended wrong-length and
	// duplicate 64-byte bogus entries must not poison valid cosigners.
	var roster []*RouterInfo
	var amdSigners []testRouterIdentity
	for range 60 {
		id := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "amd-sev-snp", "op1", "")
		amdSigners = append(amdSigners, id)
		roster = append(roster, id.info)
	}
	intelA := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "intel-tdx", "op2", "")
	intelB := newTestRouterIdentity(t, NetworkStratum_NETWORK_STRATUM_0_CORE, "intel-tdx", "op2", "")
	roster = append(roster, intelA.info, intelB.info)

	settings := DirectorySettings{
		Replication:          5,
		Reprovide:            time.Minute,
		RecordTTL:            3 * time.Minute,
		MaxPerHWFamily:       2,
		MaxPerOperator:       2,
		MinPartitionStratum0: 4,
		MinPartitionDomains:  2,
		MaxPartitionHorizon:  time.Hour,
	}
	// MinPartitionStratum0 > 0 with MinPartitionDomains == 0 must fail validation.
	badSettings := settings
	badSettings.MinPartitionDomains = 0
	if err := ValidateDirectorySettings(badSettings); err == nil {
		t.Fatal("expected ValidateDirectorySettings to reject MinPartitionStratum0 > 0 with MinPartitionDomains == 0")
	}

	payload := []byte("agentmesh:test:partition-bucket-search")
	dupBogus := bytes.Repeat([]byte{0x42}, ed25519.SignatureSize)
	cosigs := make([]*Cosignature, 0, 5200)
	for range 2500 {
		cosigs = append(cosigs, &Cosignature{PeerId: intelA.pid.String(), Signature: []byte("short")})
		cosigs = append(cosigs, &Cosignature{PeerId: intelA.pid.String(), Signature: slices.Clone(dupBogus)})
	}
	for _, s := range amdSigners {
		cosigs = append(cosigs, &Cosignature{PeerId: s.pid.String(), Signature: ed25519.Sign(s.priv, payload)})
	}
	cosigs = append(cosigs,
		&Cosignature{PeerId: intelA.pid.String(), Signature: ed25519.Sign(intelA.priv, payload)},
		&Cosignature{PeerId: intelB.pid.String(), Signature: ed25519.Sign(intelB.priv, payload)},
	)
	eligible := indexEligibleStratum0(roster)
	subset, err := verifyStratum0Cosignatures(cosigs, payload, eligible, settings, "", nil, "test")
	if err != nil {
		t.Fatalf("verifyStratum0Cosignatures failed with 60 amd + 2 intel + 5000 bogus entries: %v", err)
	}
	if len(subset) != int(settings.MinPartitionStratum0) {
		t.Fatalf("expected pruned diverse subset of len %d, got %d", settings.MinPartitionStratum0, len(subset))
	}
}
