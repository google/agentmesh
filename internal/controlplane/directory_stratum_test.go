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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

func TestHandleRouterLeaseStratumAndSignedInfo(t *testing.T) {
	issuer, _ := startCustomMockOIDC(t)
	// Always verify FIPS mode rejects ECVRF partition contingency config after defaults.
	fipsPartitionOpts := &Options{
		DriverName:           "sqlite",
		DataSourceName:       ":memory:",
		FIPS:                 true,
		PartitionMaxHorizon:  30 * time.Minute,
		PartitionMinStratum0: 5,
		PartitionMinDomains:  3,
	}
	fipsPartitionOpts.Default()
	if err := fipsPartitionOpts.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
		t.Fatalf("expected Options.Validate to reject ECVRF partition contingency in FIPS mode, got %v", err)
	}
	if fipsmode.Active() {
		badOpts := &Options{
			DriverName:           "sqlite",
			DataSourceName:       ":memory:",
			PartitionMaxHorizon:  30 * time.Minute,
			PartitionMinStratum0: 5,
			PartitionMinDomains:  3,
		}
		badOpts.Default()
		if err := badOpts.Validate(); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("expected Options.Validate under fipsmode.Active() to reject ECVRF partition settings, got %v", err)
		}
	}
	srv, st, _ := setupTestServer(t, issuer, func(o *Options) {
		o.DHTReplication = 7
		o.DHTQuorumW = 5
		o.DHTQuorumR = 5
		o.DHTMaxPerHWFamily = 3
		o.DHTMaxPerOperator = 2
		o.DHTMinDomains = 3
		if !fipsmode.Active() {
			o.PartitionMaxHorizon = 30 * time.Minute
			o.PartitionMinStratum0 = 5
			o.PartitionMinDomains = 3
		}
	})
	defer func() {
		_ = srv.Close()
		_ = st.Close()
	}()

	ctx := context.Background()
	privCP, pubCP, err := st.GetCurrentKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rPriv, rPub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rPID, err := peer.IDFromPublicKey(rPub)
	if err != nil {
		t.Fatal(err)
	}
	rPubBytes, err := crypto.MarshalPublicKey(rPub)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := identity.MintBiscuitToken(privCP, jwt.MapClaims{"sub": "router-1"}, nil, rPID, time.Now().Add(time.Hour), []string{api.RoleRouter}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	vrfPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vrfPub, err := api.ECVRFEncodePublicKey(&vrfPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	enrollRouter := func(tier api.HardwareTier) {
		t.Helper()
		node := &storage.EnrolledNode{
			PeerID:         rPID.String(),
			PublicKey:      rPubBytes,
			Biscuit:        tok,
			Role:           api.RoleRouter,
			EnrollmentType: "bootstrap",
			EnrolledAt:     time.Now(),
			ExpiresAt:      time.Now().Add(time.Hour),
			HWTier:         tier,
			HWFamily:       "amd-sev-snp",
			HWKeyHash:      bytes.Repeat([]byte{0xab}, 32),
		}
		if err := st.EnrollNode(ctx, node); err != nil {
			t.Fatal(err)
		}
	}

	sendLease := func(stratum api.NetworkStratum, ingressURL string, redact bool) *httptest.ResponseRecorder {
		t.Helper()
		ts := time.Now().UnixMilli()
		sig, err := rPriv.Sign(api.RouterLeaseChallenge(rPID.String(), ts))
		if err != nil {
			t.Fatal(err)
		}
		body, err := proto.Marshal(&api.RouterLeaseRequest{
			PeerId:             rPID.String(),
			Addresses:          []string{"/ip4/127.0.0.1/tcp/5001/p2p/" + rPID.String()},
			Biscuit:            tok,
			ConnectedPeers:     []string{"secret-peer-1"},
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
			IngressUrl:         ingressURL,
			RequestedStratum:   stratum,
			RedactPeerGraph:    redact,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.HandleRouterLease(rec, httptest.NewRequest(http.MethodPost, "/routers/lease", bytes.NewReader(body)))
		return rec
	}

	// Unattested / software router cannot lease as Stratum-0 core.
	enrollRouter(api.HardwareTier_HARDWARE_TIER_UNSPECIFIED)
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unattested Stratum-0, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Stratum-2 endpoint is rejected.
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_2_ENDPOINT, "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Stratum-2 endpoint, got %d", rec.Code)
	}
	// Tier-1 split-enclave router without control-plane RouterAuthorization is rejected.
	enrollRouter(api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE)
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without RouterAuthorization, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Bad VRF proof-of-possession is rejected.
	popSig, err := api.SignVRFKeyPoP(rPID, vrfPriv)
	if err != nil {
		t.Fatal(err)
	}
	badPop := append([]byte(nil), popSig...)
	badPop[0] ^= 0xff
	if err := srv.SetRouterAuthorization(ctx, rPID.String(), api.NetworkStratum_NETWORK_STRATUM_0_CORE, "op-alpha", vrfPub, badPop); err == nil {
		t.Fatal("expected bad VRF PoP to be rejected")
	}
	if err := srv.SetRouterAuthorization(ctx, rPID.String(), api.NetworkStratum_NETWORK_STRATUM_0_CORE, "op-alpha", vrfPub, popSig); err != nil {
		t.Fatalf("SetRouterAuthorization: %v", err)
	}
	// Duplicate VRF public key bound to another peer is rejected.
	_, otherPub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPID, err := peer.IDFromPublicKey(otherPub)
	if err != nil {
		t.Fatal(err)
	}
	otherPop, err := api.SignVRFKeyPoP(otherPID, vrfPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.SetRouterAuthorization(ctx, otherPID.String(), api.NetworkStratum_NETWORK_STRATUM_0_CORE, "op-beta", vrfPub, otherPop); err == nil {
		t.Fatal("expected duplicate VRF public key to be rejected")
	}
	// Tier-1 split-enclave router cannot lease as Stratum-0 core with ingress_url.
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "https://edge.example/ingress", false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Stratum-0 with ingress_url, got %d", rec.Code)
	}
	// Valid Stratum-0 lease with redact_peer_graph succeeds and blanks connected_peers.
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", true); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Stratum-0 lease, got %d (%s)", rec.Code, rec.Body.String())
	}
	active, err := st.GetActiveRouters(ctx)
	if err != nil || len(active) != 1 {
		t.Fatalf("GetActiveRouters: %v len=%d", err, len(active))
	}
	if len(active[0].ConnectedPeers) != 0 || !active[0].RedactPeerGraph {
		t.Fatalf("expected redacted connected_peers, got %v redact=%v", active[0].ConnectedPeers, active[0].RedactPeerGraph)
	}
	if active[0].Stratum != api.NetworkStratum_NETWORK_STRATUM_0_CORE || active[0].OperatorDomain != "op-alpha" {
		t.Fatalf("unexpected persisted lease metadata: %+v", active[0])
	}
	// Rotate epoch salt, reject same-epoch mutation, and record revocation head.
	salt2 := bytes.Repeat([]byte{0x22}, api.KademliaEpochSaltBytes)
	if err := srv.SetKademliaEpoch(ctx, 2, salt2); err != nil {
		t.Fatalf("SetKademliaEpoch: %v", err)
	}
	if err := srv.SetKademliaEpoch(ctx, 2, bytes.Repeat([]byte{0x33}, api.KademliaEpochSaltBytes)); err == nil {
		t.Fatal("expected error mutating salt within unchanged epoch")
	}
	revHash := bytes.Repeat([]byte{0x99}, 32)
	if err := srv.RecordRevocationHead(ctx, 2, 17, revHash); err != nil {
		t.Fatal(err)
	}
	infoRec := httptest.NewRecorder()
	srv.HandleInfo(infoRec, httptest.NewRequest(http.MethodGet, "/info", nil))
	if infoRec.Code != http.StatusOK {
		t.Fatalf("/info status = %d: %s", infoRec.Code, infoRec.Body.String())
	}
	var info api.ControlPlaneInfoResponse
	if err := proto.Unmarshal(infoRec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyControlPlaneInfo(&info, []ed25519.PublicKey{pubCP}, nil, time.Now()); err != nil {
		t.Fatalf("VerifyControlPlaneInfo: %v", err)
	}
	if !bytes.Equal(info.GetKademliaEpochSalt(), salt2) {
		t.Fatalf("kademlia_epoch_salt mismatch: got %x want %x", info.GetKademliaEpochSalt(), salt2)
	}
	if info.GetQuorumEpoch() != 2 || info.GetRevocationHeadSeq() != 17 || !bytes.Equal(info.GetRevocationHeadHash(), revHash) {
		t.Fatalf("unexpected epoch/revocation head: epoch=%d seq=%d", info.GetQuorumEpoch(), info.GetRevocationHeadSeq())
	}
	wantMinPartStratum0 := uint32(5)
	if fipsmode.Active() {
		wantMinPartStratum0 = 0
	}
	if info.GetDirectory().GetQuorumW() != 5 || info.GetDirectory().GetQuorumR() != 5 || info.GetDirectory().GetMinDomains() != 3 || info.GetDirectory().GetMinPartitionStratum0() != wantMinPartStratum0 {
		t.Fatalf("unexpected v2 directory params: %+v", info.GetDirectory())
	}
	if len(info.GetRouters()) != 1 || info.GetRouters()[0].GetStratum() != api.NetworkStratum_NETWORK_STRATUM_0_CORE || info.GetRouters()[0].GetOperatorDomain() != "op-alpha" || !bytes.Equal(info.GetRouters()[0].GetVrfPublicKeyP256(), vrfPub) {
		t.Fatalf("unexpected RouterInfo v2 fields: %+v", info.GetRouters())
	}

	// Revoked HWKeyHash rejects Stratum-0 AND non-Stratum-0 lease renewal AND drops the router from /info.
	if err := st.SaveRevokedHWKey(ctx, bytes.Repeat([]byte{0xab}, 32), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked Stratum-0 HWKeyHash, got %d", rec.Code)
	}
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_1_EDGE, "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked Stratum-1 edge router HWKeyHash, got %d", rec.Code)
	}
	revInfoRec := httptest.NewRecorder()
	srv.HandleInfo(revInfoRec, httptest.NewRequest(http.MethodGet, "/info", nil))
	var revInfo api.ControlPlaneInfoResponse
	if err := proto.Unmarshal(revInfoRec.Body.Bytes(), &revInfo); err != nil {
		t.Fatal(err)
	}
	if len(revInfo.GetRouters()) != 0 || len(revInfo.GetRouterAddresses()) != 0 {
		t.Fatalf("expected revoked router omitted from /info routers and router_addresses, got %d/%d", len(revInfo.GetRouters()), len(revInfo.GetRouterAddresses()))
	}
	// SetRouterAuthorization nil-store guard fails cleanly.
	if err := (&Server{}).SetRouterAuthorization(ctx, rPID.String(), api.NetworkStratum_NETWORK_STRATUM_0_CORE, "op-beta", nil, nil); err == nil {
		t.Fatal("expected error from SetRouterAuthorization with nil store")
	}

	// Re-enroll with a fresh unrevoked HWKeyHash, confirm 200, then verify
	// monotonic AuditorTierFloor downgrade independently rejects renewal and omits from /info.
	if err := st.EnrollNode(ctx, &storage.EnrolledNode{
		PeerID:         rPID.String(),
		PublicKey:      rPubBytes,
		Biscuit:        tok,
		Role:           api.RoleRouter,
		EnrollmentType: "bootstrap",
		EnrolledAt:     time.Now(),
		ExpiresAt:      time.Now().Add(time.Hour),
		HWTier:         api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		HWFamily:       "amd-sev-snp",
		HWKeyHash:      bytes.Repeat([]byte{0xcd}, 32),
	}); err != nil {
		t.Fatal(err)
	}
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", true); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after rotating to unrevoked HWKeyHash, got %d (%s)", rec.Code, rec.Body.String())
	}
	if err := st.SetNodeAuditorTierFloor(ctx, rPID.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY); err != nil {
		t.Fatal(err)
	}
	if rec := sendLease(api.NetworkStratum_NETWORK_STRATUM_0_CORE, "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after AuditorTierFloor downgrade, got %d", rec.Code)
	}
	downInfoRec := httptest.NewRecorder()
	srv.HandleInfo(downInfoRec, httptest.NewRequest(http.MethodGet, "/info", nil))
	var downInfo api.ControlPlaneInfoResponse
	if err := proto.Unmarshal(downInfoRec.Body.Bytes(), &downInfo); err != nil {
		t.Fatal(err)
	}
	if len(downInfo.GetRouters()) != 0 {
		t.Fatalf("expected downgraded Stratum-0 router omitted from /info, got %d", len(downInfo.GetRouters()))
	}

	// Verify epoch/salt/revocation head persist across a new Server on the same SQLStore.
	srv2, err := NewServer(srv.config, st)
	if err != nil {
		t.Fatalf("NewServer srv2: %v", err)
	}
	defer func() { _ = srv2.Close() }()
	infoRec2 := httptest.NewRecorder()
	srv2.HandleInfo(infoRec2, httptest.NewRequest(http.MethodGet, "/info", nil))
	if infoRec2.Code != http.StatusOK {
		t.Fatalf("srv2 /info status = %d", infoRec2.Code)
	}
	var info2 api.ControlPlaneInfoResponse
	if err := proto.Unmarshal(infoRec2.Body.Bytes(), &info2); err != nil {
		t.Fatal(err)
	}
	if info2.GetQuorumEpoch() != 2 || !bytes.Equal(info2.GetKademliaEpochSalt(), salt2) || info2.GetRevocationHeadSeq() != 17 {
		t.Fatalf("epoch state did not persist across restart: epoch=%d seq=%d salt=%x", info2.GetQuorumEpoch(), info2.GetRevocationHeadSeq(), info2.GetKademliaEpochSalt())
	}
}
