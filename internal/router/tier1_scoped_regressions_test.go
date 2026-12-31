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
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTier1ScopedRegressionsRouter(t *testing.T) {
	now := time.Now()

	// Under P-256 Tier-0 root key (trustedPublicKeys empty!),
	// pruneRevokedDirectoryRecords MUST prune revoked records AND
	// MeshEvent_INTERMEDIATE_REVOKED MUST evict live member credentials & peers.
	t.Run("P256PruningAndIntermediateEviction", func(t *testing.T) {
		p256Root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		t1Pub, t1Priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		t1ID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 7)
		if err != nil {
			t.Fatal(err)
		}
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
		if err := api.SignIntermediateIssuerCert(t1Cert, tier0ID, p256Root); err != nil {
			t.Fatal(err)
		}

		provPriv, provPub, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		provPID, err := peer.IDFromPublicKey(provPub)
		if err != nil {
			t.Fatal(err)
		}
		provSigner, err := api.SignerFromLibp2pPrivKey(provPriv)
		if err != nil {
			t.Fatal(err)
		}
		kh := sha256.Sum256([]byte("hw-scoped"))
		td := sha256.Sum256([]byte("t-scoped"))
		hw := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, Family: "software", HWKeyHash: kh[:], TupleDigest: td[:]}
		provBiscuit, _, err := identity.MintBiscuitTokenWithSigner(t1Priv, &t1ID, jwt.MapClaims{"iss": "https://idp.example.com", "sub": "prov@example.com"}, nil, provPID, now.Add(15*time.Minute), []string{api.RoleNode}, nil, nil, nil, hw)
		if err != nil {
			t.Fatal(err)
		}

		r := &Router{
			config:           Options{BiscuitTimeout: time.Second},
			trustedTier0Keys: map[uint32]stdcrypto.PublicKey{tier0ID: &p256Root.PublicKey},
			intermediateCerts: map[uint32]*api.IntermediateIssuerCert{
				t1ID: t1Cert,
			},
			directory: api.DirectorySettings{Replication: 3, Reprovide: time.Minute, RecordTTL: 5 * time.Minute},
			records:   newRecordStore(5 * time.Minute),
		}
		if len(r.getTrustedPublicKeys()) != 0 {
			t.Fatal("expected empty legacy trustedPublicKeys under P-256 Tier-0")
		}
		if !r.hasTrustedControlPlaneKeys() {
			t.Fatal("router.hasTrustedControlPlaneKeys() returned false under P-256 Tier-0")
		}

		svcKey, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "vault")
		if err != nil {
			t.Fatal(err)
		}
		sealedProvBiscuit, err := identity.SealBiscuitForWire(provBiscuit)
		if err != nil {
			t.Fatal(err)
		}
		sr := &api.SignedProviderRecord{
			Key:             svcKey,
			ProviderPeerId:  provPID.String(),
			Service:         "mcp://vault",
			Addrs:           []string{"/ip4/127.0.0.1/tcp/4001/p2p/" + provPID.String()},
			ProviderBiscuit: sealedProvBiscuit,
			SeqNo:           1,
			ExpireTime:      timestamppb.New(now.Add(4 * time.Minute)),
		}
		if err := api.SignProviderRecord(sr, provSigner); err != nil {
			t.Fatal(err)
		}
		ma, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001/p2p/" + provPID.String())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.records.putSigned(sr, provPID, []multiaddr.Multiaddr{ma}, now.Add(15*time.Minute), now); err != nil {
			t.Fatalf("putSigned: %v", err)
		}

		// Store live admitted credential for provPID signed by Tier-1 cell t1ID.
		claims, err := identity.InspectVerifiedBiscuitWithScope(provBiscuit, time.Second, r.scopedVerifyOptions(now))
		if err != nil {
			t.Fatalf("InspectVerifiedBiscuitWithScope(Tier-1 under P-256 Tier-0): %v", err)
		}
		r.authenticatedPeers.Store(provPID, claims.Expiration)
		r.credentials.Store(provPID, memberCredential{
			biscuit:        claims.Biscuit,
			rawBiscuit:     provBiscuit,
			key:            claims.VerifyingPublicKey,
			tier1Scope:     claims.Tier1Scope,
			rootKeyID:      t1ID,
			hasRootKeyID:   true,
			peerIDs:        []string{provPID.String()},
			subjectDigests: claims.SubjectDigests(),
			hwKeyHashes:    claims.HWKeyHashes(),
		})

		// Emit signed MeshEvent_INTERMEDIATE_REVOKED signed by P-256 Tier-0 root!
		ev := &api.MeshEvent{
			Type:                     api.MeshEvent_INTERMEDIATE_REVOKED,
			RevokedIntermediateKeyId: t1ID,
			EventTime:                timestamppb.New(now),
		}
		if err := api.SignMeshEvent(ev, tier0ID, p256Root, now); err != nil {
			t.Fatal(err)
		}
		if applied, err := r.applyVerifiedRevocationEvent(ev); err != nil || !applied {
			t.Fatalf("applyVerifiedRevocationEvent(INTERMEDIATE_REVOKED): applied=%v err=%v", applied, err)
		}
		if _, still := r.authenticatedPeers.Load(provPID); still {
			t.Fatal("router did not evict live authenticated peer after INTERMEDIATE_REVOKED")
		}
		if _, still := r.credentials.Load(provPID); still {
			t.Fatal("router did not evict memberCredential after INTERMEDIATE_REVOKED")
		}
		if entries := r.records.providerEntries(svcKey, now); len(entries) != 0 {
			t.Fatalf("P-256 Tier-0 pruneRevokedDirectoryRecords left %d revoked record(s) in directory!", len(entries))
		}
	})

	// TargetFactsFromBiscuitWithScope MUST NOT hardcode AllowExpired=true
	// (expired Tier-1 cert and max_token_ttl violations MUST fail closed).
	t.Run("TargetFactsEnforcesTier1CertExpiryAndMaxTTL", func(t *testing.T) {
		t0Pub, t0Priv, _ := ed25519.GenerateKey(rand.Reader)
		t0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		t1Pub, t1Priv, _ := ed25519.GenerateKey(rand.Reader)
		t1ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 8)
		expiredCert := &api.IntermediateIssuerCert{
			KeyId:         t1ID,
			Algorithm:     "ed25519",
			PublicKey:     t1Pub,
			Scope:         &api.IssuerScopeConstraints{AllowedRoles: []string{api.RoleNode}, MaxTokenTtl: durationpb.New(5 * time.Minute), MaxAssuredHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, AllowedClaimIssuers: []string{"https://idp.example.com"}},
			NotBeforeTime: timestamppb.New(now.Add(-2 * time.Hour)),
			ExpireTime:    timestamppb.New(now.Add(-time.Minute)), // expired!
		}
		if err := api.SignIntermediateIssuerCert(expiredCert, t0ID, t0Priv); err != nil {
			t.Fatal(err)
		}
		_, provPub, _ := crypto.GenerateEd25519Key(rand.Reader)
		provPID, _ := peer.IDFromPublicKey(provPub)
		kh := sha256.Sum256([]byte("hw"))
		td := sha256.Sum256([]byte("td"))
		hw := &identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, Family: "software", HWKeyHash: kh[:], TupleDigest: td[:]}
		bRaw, _, err := identity.MintBiscuitTokenWithSigner(t1Priv, &t1ID, jwt.MapClaims{"iss": "https://idp.example.com", "sub": "prov@example.com"}, nil, provPID, now.Add(3*time.Minute), []string{api.RoleNode}, nil, nil, nil, hw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := identity.TargetFactsFromBiscuitWithScope(bRaw, time.Second, identity.ScopedVerifyOptions{
			TrustedTier0:           map[uint32]stdcrypto.PublicKey{t0ID: t0Pub},
			IntermediateCerts:      map[uint32]*api.IntermediateIssuerCert{t1ID: expiredCert},
			RequireStrictRootKeyID: true,
			Now:                    now,
		}); err == nil {
			t.Fatal("TargetFactsFromBiscuitWithScope accepted expired Tier-1 intermediate cert")
		}
	})
}
