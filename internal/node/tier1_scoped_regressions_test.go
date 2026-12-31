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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/identity"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func compressP256TestKey(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	e, err := pub.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	u := e.Bytes()
	out := make([]byte, 33)
	out[0] = 0x02 | (u[64] & 1)
	copy(out[1:], u[1:33])
	return out
}

func TestTier1ScopedRegressionsNode(t *testing.T) {
	now := time.Now()

	// P-256 Tier-0 root key (trustedKeys empty!) must keep
	// hasTrustedControlPlaneKeys() == true, enforce outbound authZ instead of
	// bypassing, accept 33B SEC1 P-256 keys in isTrustedKey/enrollment, never
	// pollute trustedKeys in adoptEnrolledKeys, and enforce peer binding even
	// when RequiredRole == "".
	t.Run("P256Tier0AuthZAndEnroll", func(t *testing.T) {
		p256Root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		trustedT0 := map[uint32]stdcrypto.PublicKey{tier0ID: &p256Root.PublicKey}
		p256Wire := compressP256TestKey(t, &p256Root.PublicKey)

		priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := peer.IDFromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		st, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		n, err := NewAgentMeshNode(Options{
			PrivKey: priv,
			Store:   st,
			// RequiredRole deliberately empty to test missing-role peer binding enforcement.
		})
		if err != nil {
			t.Fatal(err)
		}
		n.SetTrustedTier0Keys(trustedT0)

		if len(n.trustedPublicKeys()) != 0 {
			t.Fatalf("expected empty legacy trustedKeys under P-256 Tier-0, got %d", len(n.trustedPublicKeys()))
		}
		if !n.hasTrustedControlPlaneKeys() {
			t.Fatal("hasTrustedControlPlaneKeys() returned false under P-256 Tier-0")
		}
		if !n.isTrustedKey(p256Wire) {
			t.Fatal("isTrustedKey rejected valid 33-byte P-256 Tier-0 key")
		}

		// Forged biscuit bound to a different peer MUST be rejected even with RequiredRole == "".
		otherPriv, otherPub, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_ = otherPriv
		otherPID, _ := peer.IDFromPublicKey(otherPub)
		wrongPeerBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(p256Root, &tier0ID, otherPID, api.RoleNode, now.Add(10*time.Minute), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		badEnrollRaw, _ := proto.Marshal(&api.EnrollResponse{
			BiscuitToken:          wrongPeerBiscuit,
			ControlPlanePublicKey: p256Wire,
			ExpireTime:            timestamppb.New(now.Add(10 * time.Minute)),
		})
		badRec := httptest.NewRecorder()
		_, _ = badRec.Write(badEnrollRaw)
		if _, err := n.processEnrollResponseForPeer(context.Background(), "", badRec.Result(), pid); err == nil {
			t.Fatal("processEnrollResponseForPeer accepted biscuit bound to different peer when RequiredRole==\"\"")
		}

		// Valid P-256 Tier-0 biscuit bound to pid MUST succeed and NOT pollute legacy trustedKeys.
		goodBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(p256Root, &tier0ID, pid, api.RoleNode, now.Add(10*time.Minute), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		goodEnrollRaw, _ := proto.Marshal(&api.EnrollResponse{
			BiscuitToken:          goodBiscuit,
			ControlPlanePublicKey: p256Wire,
			ExpireTime:            timestamppb.New(now.Add(10 * time.Minute)),
		})
		goodRec := httptest.NewRecorder()
		_, _ = goodRec.Write(goodEnrollRaw)
		if _, err := n.processEnrollResponseForPeer(context.Background(), "", goodRec.Result(), pid); err != nil {
			t.Fatalf("valid P-256 Tier-0 enrollment failed: %v", err)
		}

		// adoptEnrolledKeys MUST NOT inject random Ed25519 bytes into trustedKeys when Tier-0 is active.
		untrustedEdPub, _, _ := ed25519.GenerateKey(rand.Reader)
		n.adoptEnrolledKeys(context.Background(), "", untrustedEdPub)
		if len(n.trustedPublicKeys()) != 0 {
			t.Fatalf("adoptEnrolledKeys polluted legacy trustedKeys in BFT threshold (len=%d)", len(n.trustedPublicKeys()))
		}

		// OpenAI facade authorizeLocal under P-256 Tier-0 MUST enforce policy (not return nil!).
		h, err := libp2p.New(libp2p.NoListenAddrs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		n.Host = h
		// Re-mint for h.ID() with NO inference grant so VerifyBiscuitToken denies!
		deniedBiscuit, err := identity.MintBootstrapBiscuitTokenWithSigner(p256Root, &tier0ID, h.ID(), api.RoleNode, now.Add(10*time.Minute), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.saveIdentityIfUnfrozen(deniedBiscuit, now.Add(10*time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
		facade := newOpenAIFacade(n, http.NotFoundHandler())
		attrCtx := context.WithValue(context.Background(), callerAttributionContextKey{}, CallerAttribution{TaintDomainID: 42})
		if err := facade.authorizeLocal(attrCtx, "inference://secret-model", http.MethodPost, "/v1/chat/completions"); err == nil {
			t.Fatal("openai_facade.authorizeLocal bypassed VerifyBiscuitToken under P-256 Tier-0!")
		}
	})

	// buildIdentityEvidence / buildPeerEvidence must reject SUBJECT_REVOKED,
	// reject revoked Tier-1 intermediate keys, and trustedControlPlaneKeySPKIs must
	// exclude inactive 0x2 partition certs and 0x3 canary certs.
	t.Run("IdentityEvidenceSubjectRevokedAndCertClassFilter", func(t *testing.T) {
		t0Pub, t0Priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		t0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		t1Pub, t1Priv, _ := ed25519.GenerateKey(rand.Reader)
		t1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 2)
		partitionPub, _, _ := ed25519.GenerateKey(rand.Reader)
		partitionID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1PartitionCell, 1, 3)
		canaryPub, _, _ := ed25519.GenerateKey(rand.Reader)
		canaryID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1CanaryTrap, 1, 4)

		makeCert := func(id uint32, pub ed25519.PublicKey) *api.IntermediateIssuerCert {
			c := &api.IntermediateIssuerCert{
				KeyId:         id,
				Algorithm:     "ed25519",
				PublicKey:     pub,
				Scope:         &api.IssuerScopeConstraints{AllowedRoles: []string{api.RoleNode}, MaxTokenTtl: durationpb.New(30 * time.Minute), MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, AllowedClaimIssuers: []string{"https://idp.example.com"}},
				NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
				ExpireTime:    timestamppb.New(now.Add(time.Hour)),
			}
			if err := api.SignIntermediateIssuerCert(c, t0ID, t0Priv); err != nil {
				t.Fatal(err)
			}
			return c
		}
		t1Cert := makeCert(t1ID, t1Pub)
		partitionCert := makeCert(partitionID, partitionPub)
		canaryCert := makeCert(canaryID, canaryPub)

		h, err := libp2p.New(libp2p.NoListenAddrs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		st, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		_ = st.SaveControlPlaneURL("http://127.0.0.1:8080")

		priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		n, err := NewAgentMeshNode(Options{PrivKey: priv, Store: st, RequiredRole: api.RoleNode})
		if err != nil {
			t.Fatal(err)
		}
		n.Host = h
		n.SetTrustedTier0Keys(map[uint32]stdcrypto.PublicKey{t0ID: t0Pub})
		n.keysMu.Lock()
		n.intermediateCerts = map[uint32]*api.IntermediateIssuerCert{
			t1ID:        t1Cert,
			partitionID: partitionCert,
			canaryID:    canaryCert,
		}
		n.keysMu.Unlock()

		kh := sha256.Sum256([]byte("k"))
		td := sha256.Sum256([]byte("t"))
		hw := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, Family: "software", HWKeyHash: kh[:], TupleDigest: td[:]}
		bRaw, _, err := identity.MintBiscuitTokenWithSigner(t1Priv, &t1ID, jwt.MapClaims{"iss": "https://idp.example.com", "sub": "alice@example.com"}, nil, h.ID(), now.Add(15*time.Minute), []string{api.RoleNode}, nil, nil, nil, hw)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.saveIdentityIfUnfrozen(bRaw, now.Add(15*time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}

		ev, err := n.buildIdentityEvidence(now.UTC())
		if err != nil {
			t.Fatalf("buildIdentityEvidence valid failed: %v", err)
		}
		partitionSPKI, _ := x509.MarshalPKIXPublicKey(partitionPub)
		canarySPKI, _ := x509.MarshalPKIXPublicKey(canaryPub)
		for _, k := range ev.GetTrustedControlPlaneKeys() {
			if bytes.Equal(k, partitionSPKI) {
				t.Fatal("inactive 0x2 partition cert exported in TrustedControlPlaneKeys")
			}
			if bytes.Equal(k, canarySPKI) {
				t.Fatal("0x3 canary cert exported in TrustedControlPlaneKeys")
			}
		}

		// SUBJECT_REVOKED MUST fail closed on both buildIdentityEvidence and buildPeerEvidence.
		subDigest, err := api.SubjectRevocationDigest("https://idp.example.com", "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		n.RevokeSubjectDigest(subDigest, now.Add(time.Hour))
		if _, err := n.buildIdentityEvidence(now.UTC()); err == nil {
			t.Fatal("buildIdentityEvidence accepted SUBJECT_REVOKED identity")
		}
		if _, err := n.buildPeerEvidence(h.ID(), peerBiscuitObservation{Biscuit: bRaw, ConnectionPeer: h.ID()}, now.UTC()); err == nil {
			t.Fatal("buildPeerEvidence accepted SUBJECT_REVOKED peer")
		}
	})

	// RevokeIntermediateKeyID must synchronously evict admitted peers,
	// purge indexedTokenCache + activeStreamTracker, and leave other cells untouched.
	t.Run("IntermediateRevokedLiveEviction", func(t *testing.T) {
		cellA, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 10)
		cellB, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 11)
		st, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		n, err := NewAgentMeshNode(Options{PrivKey: priv, Store: st})
		if err != nil {
			t.Fatal(err)
		}
		n.delegatedBiscuitCache = newIndexedTokenCache[*api.TokenExchangeResponse](64)
		n.stsTokenCache = newIndexedTokenCache[*api.STSTokenResponse](64)
		n.peerLabelGate = newIndexedTokenCache[struct{}](64)

		pA := peer.ID("peer-cell-a")
		pB := peer.ID("peer-cell-b")
		tagsA := tokenCacheTags{PeerIDs: []string{pA.String()}, RootKeyIDs: []uint32{cellA}}
		tagsB := tokenCacheTags{PeerIDs: []string{pB.String()}, RootKeyIDs: []uint32{cellB}}

		n.authPeers.Store(pA, now.Add(time.Hour))
		n.authPeerTags.Store(pA, tagsA)
		n.authPeers.Store(pB, now.Add(time.Hour))
		n.authPeerTags.Store(pB, tagsB)

		n.delegatedBiscuitCache.Add("kA", &api.TokenExchangeResponse{}, now.Add(time.Hour), tagsA, now)
		n.delegatedBiscuitCache.Add("kB", &api.TokenExchangeResponse{}, now.Add(time.Hour), tagsB, now)
		n.stsTokenCache.Add("sA", &api.STSTokenResponse{}, now.Add(time.Hour), tagsA, now)
		n.stsTokenCache.Add("sB", &api.STSTokenResponse{}, now.Add(time.Hour), tagsB, now)
		n.peerLabelGate.Add("lA", struct{}{}, now.Add(time.Hour), tagsA, now)
		n.peerLabelGate.Add("lB", struct{}{}, now.Add(time.Hour), tagsB, now)

		var closedA, closedB atomic.Bool
		unregA := n.activeStreams.Register(tagsA, func() { closedA.Store(true) })
		defer unregA()
		unregB := n.activeStreams.Register(tagsB, func() { closedB.Store(true) })
		defer unregB()

		n.RevokeIntermediateKeyID(cellA, now.Add(time.Hour))

		if _, still := n.authPeers.Load(pA); still {
			t.Fatal("peer on revoked Tier-1 cellA still admitted")
		}
		if _, still := n.authPeers.Load(pB); !still {
			t.Fatal("unintended eviction of peer on healthy cellB")
		}
		if _, ok := n.delegatedBiscuitCache.Get("kA", now, nil); ok {
			t.Fatal("delegatedBiscuitCache entry for cellA not purged")
		}
		if _, ok := n.delegatedBiscuitCache.Get("kB", now, nil); !ok {
			t.Fatal("unintended purge of cellB in delegatedBiscuitCache")
		}
		if _, ok := n.stsTokenCache.Get("sA", now, nil); ok {
			t.Fatal("stsTokenCache entry for cellA not purged")
		}
		if _, ok := n.peerLabelGate.Get("lA", now, nil); ok {
			t.Fatal("peerLabelGate entry for cellA not purged")
		}
		if !closedA.Load() {
			t.Fatal("active stream on revoked cellA was NOT terminated")
		}
		if closedB.Load() {
			t.Fatal("unintended stream termination on healthy cellB")
		}
		if !n.isBrokerTagsRevoked(credprovider.CallerRevocationTags{RootKeyIDs: []uint32{cellA}}) {
			t.Fatal("isBrokerTagsRevoked did not flag revoked cellA")
		}

		// verifyBiscuitTokenWithDetails -> authorizeParsed MUST populate
		// streamTags.RootKeyIDs so inbound streams registered from real auth output
		// are terminated when their Tier-1 cell is revoked, and Tier-0 IDs must not
		// evict active sessions.
		t0Pub, t0Priv, _ := ed25519.GenerateKey(rand.Reader)
		t0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		t1Pub, t1Priv, _ := ed25519.GenerateKey(rand.Reader)
		t1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 22)
		t1Cert := &api.IntermediateIssuerCert{
			KeyId:     t1ID,
			Algorithm: "ed25519",
			PublicKey: t1Pub,
			Scope: &api.IssuerScopeConstraints{
				AllowedRoles:        []string{api.RoleNode},
				MaxTokenTtl:         durationpb.New(30 * time.Minute),
				MaxAssuredHwTier:    api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
				AllowedClaimIssuers: []string{"https://idp.example.com"},
			},
			NotBeforeTime: timestamppb.New(now.Add(-time.Minute)),
			ExpireTime:    timestamppb.New(now.Add(time.Hour)),
		}
		if err := api.SignIntermediateIssuerCert(t1Cert, t0ID, t0Priv); err != nil {
			t.Fatal(err)
		}
		n.SetTrustedTier0Keys(map[uint32]stdcrypto.PublicKey{t0ID: t0Pub})
		n.keysMu.Lock()
		n.intermediateCerts = map[uint32]*api.IntermediateIssuerCert{t1ID: t1Cert}
		n.keysMu.Unlock()

		_, callerPub, _ := crypto.GenerateEd25519Key(rand.Reader)
		callerPID, _ := peer.IDFromPublicKey(callerPub)
		kh := sha256.Sum256([]byte("test-hw-key"))
		td := sha256.Sum256([]byte("test-tuple-digest"))
		hw := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, Family: "software", HWKeyHash: kh[:], TupleDigest: td[:]}
		polRoles := []*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"mcp://*"}, AllowedTargets: []string{"*"}}}
		builtRules, _ := api.BuildPolicyRules(polRoles, nil)
		parsedRules, err := api.ParseDatalogRules(api.PolicyRuleTexts(builtRules))
		if err != nil {
			t.Fatal(err)
		}
		n.MeshPolicyMu.Lock()
		n.MeshPolicyRules = parsedRules
		n.MeshPolicyMu.Unlock()
		t1Biscuit, _, err := identity.MintBiscuitTokenWithSigner(t1Priv, &t1ID, jwt.MapClaims{"iss": "https://idp.example.com", "sub": "stream@example.com"}, nil, callerPID, now.Add(15*time.Minute), []string{api.RoleNode}, polRoles, nil, nil, hw)
		if err != nil {
			t.Fatal(err)
		}
		_, authStreamTags, _, _, err := n.verifyBiscuitTokenWithDetails(t1Biscuit, RequestContext{
			PeerID:   callerPID,
			Protocol: "mcp",
			Target:   "mcp://vault",
		})
		if err != nil {
			t.Fatalf("verifyBiscuitTokenWithDetails(t1Biscuit): %v", err)
		}
		var liveClosed atomic.Bool
		unregLive := n.activeStreams.Register(authStreamTags, func() { liveClosed.Store(true) })
		defer unregLive()

		// Passing a Tier-0 ID must be ignored (no unrelated stream close).
		var t0Closed atomic.Bool
		unregT0 := n.activeStreams.Register(tokenCacheTags{RootKeyIDs: []uint32{t0ID}}, func() { t0Closed.Store(true) })
		defer unregT0()
		n.RevokeIntermediateKeyID(t0ID, now.Add(time.Hour))
		if t0Closed.Load() {
			t.Fatal("RevokeIntermediateKeyID evicted a Tier-0 root stream")
		}

		n.RevokeIntermediateKeyID(t1ID, now.Add(time.Hour))
		if !liveClosed.Load() {
			t.Fatal("live inbound stream authorized via verifyBiscuitTokenWithDetails survived RevokeIntermediateKeyID")
		}
	})
}
