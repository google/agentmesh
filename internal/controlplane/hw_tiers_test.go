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
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/google/agentmesh/api"
	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/revocation"
	"github.com/google/agentmesh/internal/storage"
	sevsnpabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tpm/tpm2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

func generateTestCertChain(t *testing.T, cnRoot, cnLeaf string, extBytes int) (*x509.CertPool, [][]byte, *ecdsa.PrivateKey) {
	t.Helper()
	return generateTestCertChainWithCurve(t, cnRoot, cnLeaf, extBytes, elliptic.P256())
}

func generateTestCertChainWithCurve(t *testing.T, cnRoot, cnLeaf string, extBytes int, leafCurve elliptic.Curve) (*x509.CertPool, [][]byte, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   cnRoot,
			Organization: []string{"Hardware Silicon Attestation Authority"},
			Country:      []string{"US"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions: []pkix.Extension{{
			Id:    []int{1, 3, 6, 1, 4, 1, 41482, 1, 99},
			Value: bytes.Repeat([]byte{0x42}, extBytes),
		}},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(leafCurve, rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   cnLeaf,
			Organization: []string{"Hardware Batch Attestation Unit"},
			Country:      []string{"US"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:    []int{1, 3, 6, 1, 4, 1, 41482, 1, 100},
			Value: bytes.Repeat([]byte{0x77}, extBytes),
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return pool, [][]byte{leafDER, rootDER}, leafKey
}

// generateTestTDXPCKChain creates a synthetic 3-tier ECDSA P-256 Intel SGX PCK
// certificate chain carrying valid SGX PCK ASN.1 extensions (OID 1.2.840.113741.1.13.1)
// so tests exercise the full production google/go-tdx-guest/verify.TdxQuote path.
func generateTestTDXPCKChain(t *testing.T) (*x509.CertPool, [][]byte, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TDX root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Intel SGX Root CA", Organization: []string{"Intel Corporation"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create TDX root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse TDX root cert: %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TDX intermediate key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Intel SGX PCK Platform CA", Organization: []string{"Intel Corporation"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{5, 6, 7, 8},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create TDX intermediate cert: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse TDX intermediate cert: %v", err)
	}

	// Build Intel SGX PCK Extension (OID 1.2.840.113741.1.13.1).
	tcbItems := make([]pkix.AttributeTypeAndValue, 0, 18)
	for i := 1; i <= 16; i++ {
		oid := asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, i}
		tcbItems = append(tcbItems, pkix.AttributeTypeAndValue{Type: oid, Value: 1})
	}
	tcbItems = append(tcbItems,
		pkix.AttributeTypeAndValue{Type: pcs.OidPCESvn, Value: 11},
		pkix.AttributeTypeAndValue{Type: pcs.OidCPUSvn, Value: bytes.Repeat([]byte{1}, 16)},
	)
	sgxItems := []any{
		pkix.Extension{Id: pcs.OidPPID, Value: bytes.Repeat([]byte{0x11}, 16)},
		struct {
			Type  asn1.ObjectIdentifier
			Value []pkix.AttributeTypeAndValue
		}{Type: pcs.OidTCB, Value: tcbItems},
		pkix.Extension{Id: pcs.OidPCEID, Value: []byte{0x00, 0x00}},
		pkix.Extension{Id: pcs.OidFMSPC, Value: []byte{0x50, 0x80, 0x6f, 0x00, 0x00, 0x00}},
	}
	sgxExtBytes, err := asn1.Marshal(sgxItems)
	if err != nil {
		t.Fatalf("marshal SGX PCK extension: %v", err)
	}

	pckKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TDX PCK key: %v", err)
	}
	pckTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Intel SGX PCK Certificate", Organization: []string{"Intel Corporation"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{9, 10, 11, 12},
		CRLDistributionPoints: []string{"https://example.invalid/sgx/pckcrl"},
		ExtraExtensions:       []pkix.Extension{{Id: pcs.OidSgxExtension, Value: sgxExtBytes}},
	}
	pckDER, err := x509.CreateCertificate(rand.Reader, pckTmpl, interCert, &pckKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("create TDX PCK cert: %v", err)
	}
	pckCert, err := x509.ParseCertificate(pckDER)
	if err != nil {
		t.Fatalf("parse TDX PCK cert: %v", err)
	}
	if len(pckCert.Extensions) != 6 {
		t.Fatalf("synthetic TDX PCK cert has %d extensions, want 6 for go-tdx-guest/pcs", len(pckCert.Extensions))
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return pool, [][]byte{pckDER, interDER, rootDER}, pckKey
}

func registerPeerWithHW(
	t *testing.T,
	baseURL string,
	jwtStr string,
	labels map[string]string,
	buildEvidence func(bindingNonce []byte) (*api.HardwareEvidence, error),
) (crypto.PrivKey, peer.ID, *api.EnrollResponse, int, []byte) {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}
	pubBytes, err := crypto.MarshalPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPublicKey: %v", err)
	}
	ts := time.Now().UnixMilli()
	challenge := api.RegisterChallenge(pid.String(), ts)
	sig, err := priv.Sign(challenge)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var hwEv *api.HardwareEvidence
	if buildEvidence != nil {
		hwEv, err = buildEvidence(HardwareBindingNonce(challenge))
		if err != nil {
			t.Fatalf("buildEvidence: %v", err)
		}
	}
	req := &api.EnrollRequest{
		Jwt:                jwtStr,
		PeerId:             pid.String(),
		PublicKey:          pubBytes,
		RequestedRole:      api.RoleNode,
		ChallengeUnixMs:    ts,
		ChallengeSignature: sig,
		Labels:             labels,
		HardwareEvidence:   hwEv,
	}
	rawReq, _ := proto.Marshal(req)
	resp, err := http.Post(baseURL+"/register", "application/x-protobuf", bytes.NewReader(rawReq))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return priv, pid, nil, resp.StatusCode, body
	}
	var out api.EnrollResponse
	if err := proto.Unmarshal(body, &out); err != nil {
		t.Fatalf("unmarshal EnrollResponse: %v", err)
	}
	return priv, pid, &out, resp.StatusCode, body
}

func TestHWTiersWireShrinkAndFIDO2BatchCertSafeRevocation(t *testing.T) {
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()

	// Realistic 2-cert FIDO2 factory batch cert chain (~3.1 KB wire evidence),
	// shared across 100,000 devices!
	fidoRoots, batchChainDER, batchSigner := generateTestCertChain(t, "FIDO2-Factory-Root-CA", "FIDO2-Batch-100k-Cert", 900)
	srv.config.HardwareAttestation.TrustedFIDO2Roots = fidoRoots

	ctx := context.Background()
	roles := []*api.PolicyRole{
		{
			Name:            api.RoleNode,
			AllowedServices: []string{"mcp://weather", "egress://bigquery.googleapis.com"},
			AllowedTargets:  []string{"*"},
			MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		},
		{
			Name:            "analyst",
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			AllowedTargets:  []string{"*"},
			MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}, MinHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST},
		{Role: "analyst", Members: []string{"user:alice"}, MinHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST},
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, nil); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	// Device A has unique PK_hw1; Device B has unique PK_hw2.
	// BOTH are attested by the EXACT SAME factory batch cert!
	hwKeyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate hwKeyA: %v", err)
	}
	hwKeyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate hwKeyB: %v", err)
	}

	var evWireBytes int
	var hwHashA, hwHashB [sha256.Size]byte
	// Enroll Peer_A1 with PK_hw1.
	privA1, peerA1, respA1, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "ops-a1", "email": "a1@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, h, err := BuildFIDO2HardwareEvidence(nonce, &hwKeyA.PublicKey, []byte("cred-a1"), true, batchChainDER, batchSigner)
			if err != nil {
				return nil, err
			}
			hwHashA = h
			evWireBytes = proto.Size(ev)
			return ev, nil
		},
	)
	if code != http.StatusOK {
		t.Fatalf("register Peer_A1 failed (%d): %s", code, string(body))
	}

	// Hardware attestation wire shrink: verify X.509 cert chain (~2.8-3.4 KB) was discarded from
	// wire Biscuit and replaced by a single 32-byte hw_key_hash!
	if evWireBytes < 2000 {
		t.Fatalf("expected realistic multi-KB FIDO2 X.509 wire evidence, got %d bytes", evWireBytes)
	}
	if bytes.Contains(respA1.BiscuitToken, batchChainDER[0]) {
		t.Fatalf("Biscuit token must NOT embed raw X.509 batch certificate bytes")
	}
	shrinkPct := (1.0 - (34.0 / float64(evWireBytes))) * 100.0
	t.Logf("Hardware attestation wire shrink: HardwareEvidence=%d B -> Block-0 hw_key_hash=34 B (%.2f%% reduction); full Biscuit=%d B",
		evWireBytes, shrinkPct, len(respA1.BiscuitToken))
	if shrinkPct < 98.0 {
		t.Fatalf("expected >= 98%% wire shrink for hw_key_hash vs X.509 chain, got %.2f%%", shrinkPct)
	}

	claimsA1, err := identity.InspectVerifiedBiscuit(respA1.BiscuitToken, []ed25519.PublicKey{ed25519.PublicKey(respA1.ControlPlanePublicKey)}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit(Peer_A1): %v", err)
	}
	if claimsA1.HWTier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST || claimsA1.HWFamily != "fido2" {
		t.Fatalf("Peer_A1 posture = (%v, %q), want (TIER_3, fido2)", claimsA1.HWTier, claimsA1.HWFamily)
	}
	if !bytes.Equal(claimsA1.HWKeyHash, hwHashA[:]) {
		t.Fatalf("Peer_A1 hw_key_hash mismatch")
	}

	// Enroll Peer_A2 bound to the SAME PK_hw1 (second session on the same hardware token).
	privA2, peerA2, respA2, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "ops-a2", "email": "a2@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildFIDO2HardwareEvidence(nonce, &hwKeyA.PublicKey, []byte("cred-a2"), true, batchChainDER, batchSigner)
			return ev, err
		},
	)
	if code != http.StatusOK {
		t.Fatalf("register Peer_A2 failed (%d): %s", code, string(body))
	}

	// Enroll innocent Peer_B1 with PK_hw2 attested by the EXACT SAME factory batch cert!
	privB1, peerB1, respB1, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "ops-b1", "email": "b1@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, h, err := BuildFIDO2HardwareEvidence(nonce, &hwKeyB.PublicKey, []byte("cred-b1"), true, batchChainDER, batchSigner)
			hwHashB = h
			return ev, err
		},
	)
	if code != http.StatusOK {
		t.Fatalf("register Peer_B1 failed (%d): %s", code, string(body))
	}
	if hwHashA == hwHashB {
		t.Fatalf("unique device keys must produce distinct H(PK_hw)")
	}

	// Mint a stateless Delegated Session Biscuit on Peer_A1 via /token/exchange
	// using Alice's distinct hardware key (hwKeyAlice != hwKeyA) and domain-separated
	// HardwareBindingNonceSubject. Revoking Peer_A1's hwKeyA MUST still transitively
	// revoke the delegated Biscuit via Block-0 actor_hw_key_hash!
	hwKeyAlice, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate hwKeyAlice: %v", err)
	}
	exTS := time.Now().UnixMilli()
	exChallenge := []byte(api.TokenExchangeChallenge(peerA1.String(), exTS))
	exSig, err := privA1.Sign(exChallenge)
	if err != nil {
		t.Fatalf("sign token exchange challenge: %v", err)
	}
	aliceJWT := mintOIDC(map[string]any{"sub": "alice", "email": "alice@example.com", "email_verified": true})
	aliceTokDigest := sha256.Sum256([]byte(aliceJWT))

	// Negative check: actor node reflecting its OWN hwKeyA as SubjectHardwareEvidence MUST be rejected!
	reflectedEv, _, err := BuildFIDO2HardwareEvidence(HardwareBindingNonceSubject(exChallenge, aliceTokDigest[:]), &hwKeyA.PublicKey, []byte("cred-reflected"), true, batchChainDER, batchSigner)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence(reflected): %v", err)
	}
	reflectedReqBytes, _ := proto.Marshal(&api.TokenExchangeRequest{
		SubjectToken:            aliceJWT,
		ChallengeUnixMs:         exTS,
		ChallengeSignature:      exSig,
		SubjectHardwareEvidence: reflectedEv,
	})
	reflReq, _ := http.NewRequest(http.MethodPost, baseURL+"/token/exchange", bytes.NewReader(reflectedReqBytes))
	reflReq.Header.Set("Content-Type", "application/x-protobuf")
	reflReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(respA1.BiscuitToken))
	reflResp, err := http.DefaultClient.Do(reflReq)
	if err != nil {
		t.Fatalf("POST /token/exchange (reflected): %v", err)
	}
	_, _ = io.ReadAll(reflResp.Body)
	_ = reflResp.Body.Close()
	if reflResp.StatusCode != http.StatusForbidden {
		t.Fatalf("actor reflecting own hwKeyA as SubjectHardwareEvidence got %d, want 403", reflResp.StatusCode)
	}

	// Now submit with a fresh challenge and Alice's distinct hwKeyAlice.
	exTS = time.Now().UnixMilli() + 1
	exChallenge = []byte(api.TokenExchangeChallenge(peerA1.String(), exTS))
	exSig, err = privA1.Sign(exChallenge)
	if err != nil {
		t.Fatalf("sign token exchange challenge 2: %v", err)
	}
	exEv, _, err := BuildFIDO2HardwareEvidence(HardwareBindingNonceSubject(exChallenge, aliceTokDigest[:]), &hwKeyAlice.PublicKey, []byte("cred-alice"), true, batchChainDER, batchSigner)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence(exchange): %v", err)
	}
	exReqBytes, _ := proto.Marshal(&api.TokenExchangeRequest{
		SubjectToken:            aliceJWT,
		ChallengeUnixMs:         exTS,
		ChallengeSignature:      exSig,
		SubjectHardwareEvidence: exEv,
	})
	httpReq, _ := http.NewRequest(http.MethodPost, baseURL+"/token/exchange", bytes.NewReader(exReqBytes))
	httpReq.Header.Set("Content-Type", "application/x-protobuf")
	httpReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(respA1.BiscuitToken))
	exRespHTTP, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("POST /token/exchange: %v", err)
	}
	exBody, _ := io.ReadAll(exRespHTTP.Body)
	_ = exRespHTTP.Body.Close()
	if exRespHTTP.StatusCode != http.StatusOK {
		t.Fatalf("POST /token/exchange failed (%d): %s", exRespHTTP.StatusCode, string(exBody))
	}
	var exResp api.TokenExchangeResponse
	if err := proto.Unmarshal(exBody, &exResp); err != nil {
		t.Fatalf("unmarshal TokenExchangeResponse: %v", err)
	}

	// Register an egress destination served by Peer_B1 so we can test /sts/token too.
	egressDest := &api.EgressDestination{
		Name:      "bigquery.googleapis.com",
		TargetUrl: "https://bigquery.googleapis.com",
		ServedBy:  []string{api.RoleNode},
		MinHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, []*api.EgressDestination{egressDest}); err != nil {
		t.Fatalf("SavePolicyDocument(egress): %v", err)
	}

	callRefresh := func(p peer.ID, priv crypto.PrivKey, tok []byte) int {
		ts := time.Now().UnixMilli()
		sig, err := priv.Sign(api.RefreshChallenge(p.String(), ts))
		if err != nil {
			t.Fatalf("sign refresh: %v", err)
		}
		rb, _ := proto.Marshal(&api.TokenRefreshRequest{
			PeerId:             p.String(),
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(rb))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(tok))
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /refresh: %v", err)
		}
		defer func() { _ = r.Body.Close() }()
		_, _ = io.ReadAll(r.Body)
		return r.StatusCode
	}

	callSTS := func(egressPeer peer.ID, egressPriv crypto.PrivKey, egressBiscuit, callerBiscuit []byte) int {
		ts := time.Now().UnixMilli()
		sig, err := egressPriv.Sign([]byte(api.STSTokenChallenge(egressPeer.String(), ts)))
		if err != nil {
			t.Fatalf("sign sts: %v", err)
		}
		rb, _ := proto.Marshal(&api.STSTokenRequest{
			Biscuit:            callerBiscuit,
			Destination:        "bigquery.googleapis.com",
			Audience:           "https://bigquery.googleapis.com",
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/sts/token", bytes.NewReader(rb))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(egressBiscuit))
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /sts/token: %v", err)
		}
		defer func() { _ = r.Body.Close() }()
		_, _ = io.ReadAll(r.Body)
		return r.StatusCode
	}

	// Pre-revocation: delegated Biscuit from Peer_A1 works at /sts/token (served by Peer_B1).
	if st := callSTS(peerB1, privB1, respB1.BiscuitToken, exResp.BiscuitToken); st != http.StatusOK {
		t.Fatalf("pre-revocation /sts/token for Peer_A1 delegated biscuit = %d, want 200", st)
	}

	// NOW REVOKE PK_hw1 (transitively revokes Peer_A1, Peer_A2, and stateless delegated Biscuit,
	// while innocent Peer_B1 on the EXACT SAME factory batch cert stays 200 OK!).
	if err := srv.RevokeHWKey(ctx, hwHashA, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("RevokeHWKey: %v", err)
	}

	if st := callRefresh(peerA1, privA1, respA1.BiscuitToken); st == http.StatusOK {
		t.Fatalf("Peer_A1 /refresh MUST fail after RevokeHWKey(H(PK_hw1))")
	}
	// Revoked Peer_A1 CANNOT pass admittedNode on GET /egress!
	egReq, _ := http.NewRequest(http.MethodGet, baseURL+"/egress", nil)
	egReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(respA1.BiscuitToken))
	egResp, err := http.DefaultClient.Do(egReq)
	if err != nil {
		t.Fatalf("GET /egress (revoked): %v", err)
	}
	_, _ = io.ReadAll(egResp.Body)
	_ = egResp.Body.Close()
	if egResp.StatusCode == http.StatusOK {
		t.Fatalf("revoked hardware key Peer_A1 still passed admittedNode on GET /egress")
	}

	// Revoked Peer_A1 CANNOT bypass revocation by supplying a new unrevoked key on /refresh!
	hwKeySwap, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	swapTS := time.Now().UnixMilli() + 2
	swapChallenge := api.RefreshChallenge(peerA1.String(), swapTS)
	swapSig, _ := privA1.Sign(swapChallenge)
	swapEv, _, err := BuildFIDO2HardwareEvidence(HardwareBindingNonce(swapChallenge), &hwKeySwap.PublicKey, []byte("cred-swap"), true, batchChainDER, batchSigner)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence(swap): %v", err)
	}
	swapRB, _ := proto.Marshal(&api.TokenRefreshRequest{
		PeerId:             peerA1.String(),
		ChallengeUnixMs:    swapTS,
		ChallengeSignature: swapSig,
		HardwareEvidence:   swapEv,
	})
	swapReq, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(swapRB))
	swapReq.Header.Set("Content-Type", "application/x-protobuf")
	swapReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(respA1.BiscuitToken))
	swapResp, err := http.DefaultClient.Do(swapReq)
	if err != nil {
		t.Fatalf("POST /refresh (swap): %v", err)
	}
	_, _ = io.ReadAll(swapResp.Body)
	_ = swapResp.Body.Close()
	if swapResp.StatusCode == http.StatusOK {
		t.Fatalf("Peer_A1 escaped revoked HWKeyHash by swapping in fresh HardwareEvidence on /refresh")
	}

	if st := callRefresh(peerA2, privA2, respA2.BiscuitToken); st == http.StatusOK {
		t.Fatalf("Peer_A2 /refresh MUST fail transitively after RevokeHWKey(H(PK_hw1))")
	}
	if st := callSTS(peerB1, privB1, respB1.BiscuitToken, exResp.BiscuitToken); st == http.StatusOK {
		t.Fatalf("Peer_A1 stateless delegated biscuit MUST fail at /sts/token after RevokeHWKey(H(PK_hw1))")
	}
	// Innocent Peer_B1 (same FIDO2 batch cert, different unique PK_hw2) MUST remain unaffected!
	if st := callRefresh(peerB1, privB1, respB1.BiscuitToken); st != http.StatusOK {
		t.Fatalf("innocent Peer_B1 (same FIDO2 batch cert!) failed /refresh with %d, want 200", st)
	}

	// Verify /revocations publishes hwHashA to mesh peers/routers with a valid signed payload.
	cpCli := cpclient.New(baseURL, http.DefaultClient)
	cpCli.WithIdentity(peerB1.String(), privB1)
	revResp, err := cpCli.FetchRevocations(ctx, respB1.BiscuitToken, []ed25519.PublicKey{ed25519.PublicKey(respB1.ControlPlanePublicKey)}, nil)
	if err != nil {
		t.Fatalf("FetchRevocations: %v", err)
	}
	foundRevokedHW := false
	for _, raw := range revResp.GetRevokedHwKeyHashes() {
		if bytes.Equal(raw, hwHashA[:]) {
			foundRevokedHW = true
			break
		}
	}
	if !foundRevokedHW {
		t.Fatalf("GET /revocations did not include revoked hw_key_hash %x", hwHashA)
	}
}

func TestHWTiersFourSpoofVectorsBlocked(t *testing.T) {
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()

	ctx := context.Background()
	if err := store.SavePolicyDocument(ctx,
		[]*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"mcp://weather"}, AllowedTargets: []string{"*"}}},
		[]*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}},
		nil,
	); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	// Vector 1: Self-asserted EnrollRequest.labels["hw.tier"] MUST be rejected.
	_, _, _, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "spoof-1", "email": "s1@example.com", "email_verified": true}),
		map[string]string{"hw.tier": "tier_1_split_enclave"},
		nil,
	)
	if code == http.StatusOK {
		t.Fatalf("Vector 1 FAILED: EnrollRequest.labels[hw.tier] was accepted")
	}
	t.Logf("Vector 1 blocked (%d): %s", code, strings.TrimSpace(string(body)))

	// Vector 2: OIDC JWT claim attempting to spoof hw_tier cannot elevate Block-0 hw_tier above Tier 4.
	_, _, enrollResp, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{
			"sub":            "spoof-2",
			"email":          "s2@example.com",
			"email_verified": true,
			"hw_tier":        "tier_1_split_enclave",
		}),
		nil,
		nil,
	)
	if code != http.StatusOK {
		t.Fatalf("Vector 2 baseline enroll failed (%d): %s", code, string(body))
	}
	claims, err := identity.InspectVerifiedBiscuit(enrollResp.BiscuitToken, []ed25519.PublicKey{ed25519.PublicKey(enrollResp.ControlPlanePublicKey)}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit: %v", err)
	}
	if claims.HWTier != api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY {
		t.Fatalf("Vector 2 FAILED: OIDC hw_tier claim elevated tier to %v", claims.HWTier)
	}

	// Vector 3: PolicyRole.custom_datalog injecting hw_tier(10, "tier_1_split_enclave") MUST be rejected!
	if err := validatePolicyConfig(&api.PolicyConfig{
		Roles: []*api.PolicyRole{{
			Name:          "spoof-role",
			CustomDatalog: []string{`hw_tier(10, "tier_1_split_enclave")`},
		}},
	}); err == nil {
		t.Fatalf("Vector 3 FAILED: PolicyRole.custom_datalog allowed reserved hw_tier predicate")
	}

	// Vector 4: Appended Biscuit block forging hw_tier(10, "tier_1_split_enclave") MUST be rejected!
	b, err := biscuit.Unmarshal(enrollResp.BiscuitToken)
	if err != nil {
		t.Fatalf("biscuit.Unmarshal: %v", err)
	}
	bb := b.CreateBlock()
	forgedFact, err := parser.FromStringFact(`hw_tier(10, "tier_1_split_enclave")`)
	if err != nil {
		t.Fatalf("FromStringFact: %v", err)
	}
	if err := bb.AddFact(forgedFact); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	forgedB, err := b.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	forgedBytes, err := forgedB.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if _, _, err := identity.UnmarshalInbound(forgedBytes); err == nil {
		t.Fatalf("Vector 4 FAILED: appended Biscuit block forging hw_tier was accepted")
	}
}

func TestHWTiersSEVSNPDebugRejectAndWeakestLinkBorderJWT(t *testing.T) {
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()

	sevRoots, vcekChainDER, vcekSigner := generateTestCertChainWithCurve(t, "AMD-SEV-ARK-Root", "AMD-SEV-VCEK", 400, elliptic.P384())
	fidoRoots, batchChainDER, batchSigner := generateTestCertChain(t, "FIDO2-Root", "FIDO2-Batch", 400)
	srv.config.HardwareAttestation.TrustedSEVSNPRoots = sevRoots
	srv.config.HardwareAttestation.TrustedFIDO2Roots = fidoRoots

	ctx := context.Background()
	roles := []*api.PolicyRole{
		{
			Name:            api.RoleNode,
			AllowedServices: []string{"egress://vault.cloud.internal"},
			AllowedTargets:  []string{"*"},
			MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		},
		{
			Name:            "enclave-agent",
			AllowedServices: []string{"egress://vault.cloud.internal"},
			AllowedTargets:  []string{"*"},
			MinHwTier:       api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}},
		{Role: "enclave-agent", Members: []string{"user:enclave-agent-1"}},
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, nil); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	sevKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate sevKey: %v", err)
	}
	sevMeasurement := sha512.Sum384([]byte("oak-sev-snp-enclave-v1"))
	sevMeasuredTuple := SEVSNPMeasuredTupleDigest(sevMeasurement[:])
	srv.config.HardwareAttestation.TrustedSEVSNPSplitEnclaveTuples = [][]byte{sevMeasuredTuple[:]}

	// 1. SEV-SNP with DEBUG=1 (policy bit 19) MUST be rejected!
	_, _, _, debugCode, debugBody := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "debug-enclave", "email": "dbg@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildSEVSNPHardwareEvidence(nonce, &sevKey.PublicKey, sevMeasurement[:], 0, true, vcekChainDER, vcekSigner)
			return ev, err
		},
	)
	if debugCode == http.StatusOK {
		t.Fatalf("SEV-SNP report with DEBUG=1 MUST be rejected")
	}
	t.Logf("SEV-SNP DEBUG=1 rejected (%d): %s", debugCode, strings.TrimSpace(string(debugBody)))

	// 2. Enroll valid SEV-SNP VMPL=0 (Tier 1) node to confirm Tier-1 posture.
	_, _, sevResp, sevCode, sevBody := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "enclave-node", "email": "enc@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildSEVSNPHardwareEvidence(nonce, &sevKey.PublicKey, sevMeasurement[:], 0, false, vcekChainDER, vcekSigner)
			return ev, err
		},
	)
	if sevCode != http.StatusOK {
		t.Fatalf("valid SEV-SNP enroll failed (%d): %s", sevCode, string(sevBody))
	}
	sevClaims, err := identity.InspectVerifiedBiscuit(sevResp.BiscuitToken, []ed25519.PublicKey{ed25519.PublicKey(sevResp.ControlPlanePublicKey)}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit(SEV-SNP): %v", err)
	}
	if sevClaims.HWTier != api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE || sevClaims.HWFamily != "sev_snp" {
		t.Fatalf("SEV-SNP posture = (%v, %q), want (TIER_1, sev_snp)", sevClaims.HWTier, sevClaims.HWFamily)
	}

	// 3. Enroll Tier-3 FIDO2 actor node and exchange a Tier-1 SEV-SNP subject through it.
	fidoKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	actorPriv, actorPeer, actorResp, actorCode, actorBody := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "laptop-actor", "email": "lap@example.com", "email_verified": true}),
		nil,
		func(nonce []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildFIDO2HardwareEvidence(nonce, &fidoKey.PublicKey, []byte("cred-laptop"), true, batchChainDER, batchSigner)
			return ev, err
		},
	)
	if actorCode != http.StatusOK {
		t.Fatalf("FIDO2 actor enroll failed (%d): %s", actorCode, string(actorBody))
	}

	egressDest := &api.EgressDestination{
		Name:      "vault.cloud.internal",
		TargetUrl: "https://vault.cloud.internal",
		ServedBy:  []string{api.RoleNode},
		MinHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, []*api.EgressDestination{egressDest}); err != nil {
		t.Fatalf("SavePolicyDocument(egress): %v", err)
	}

	exTS := time.Now().UnixMilli()
	exChallenge := []byte(api.TokenExchangeChallenge(actorPeer.String(), exTS))
	exSig, err := actorPriv.Sign(exChallenge)
	if err != nil {
		t.Fatalf("sign exchange: %v", err)
	}
	subjJWT := mintOIDC(map[string]any{"sub": "enclave-agent-1", "email": "ea1@example.com", "email_verified": true})
	subjJWTHash := sha256.Sum256([]byte(subjJWT))
	exSEV, sevKeyHash, err := BuildSEVSNPHardwareEvidence(HardwareBindingNonceSubject(exChallenge, subjJWTHash[:]), &sevKey.PublicKey, sevMeasurement[:], 0, false, vcekChainDER, vcekSigner)
	if err != nil {
		t.Fatalf("BuildSEVSNPHardwareEvidence(exchange): %v", err)
	}
	exReqBytes, _ := proto.Marshal(&api.TokenExchangeRequest{
		SubjectToken:            subjJWT,
		ChallengeUnixMs:         exTS,
		ChallengeSignature:      exSig,
		SubjectHardwareEvidence: exSEV,
	})
	exHTTPReq, _ := http.NewRequest(http.MethodPost, baseURL+"/token/exchange", bytes.NewReader(exReqBytes))
	exHTTPReq.Header.Set("Content-Type", "application/x-protobuf")
	exHTTPReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(actorResp.BiscuitToken))
	exHTTPResp, err := http.DefaultClient.Do(exHTTPReq)
	if err != nil {
		t.Fatalf("POST /token/exchange: %v", err)
	}
	exRespBytes, _ := io.ReadAll(exHTTPResp.Body)
	_ = exHTTPResp.Body.Close()
	if exHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token/exchange failed (%d): %s", exHTTPResp.StatusCode, string(exRespBytes))
	}
	var exResp api.TokenExchangeResponse
	if err := proto.Unmarshal(exRespBytes, &exResp); err != nil {
		t.Fatalf("unmarshal TokenExchangeResponse: %v", err)
	}

	// 4. Mint outbound ES256 border JWT via /sts/token and verify weakest-link HW claims!
	stsTS := time.Now().UnixMilli()
	stsSig, err := actorPriv.Sign([]byte(api.STSTokenChallenge(actorPeer.String(), stsTS)))
	if err != nil {
		t.Fatalf("sign sts: %v", err)
	}
	stsReqBytes, _ := proto.Marshal(&api.STSTokenRequest{
		Biscuit:            exResp.BiscuitToken,
		Destination:        "vault.cloud.internal",
		Audience:           "https://vault.cloud.internal",
		ChallengeUnixMs:    stsTS,
		ChallengeSignature: stsSig,
	})
	stsHTTPReq, _ := http.NewRequest(http.MethodPost, baseURL+"/sts/token", bytes.NewReader(stsReqBytes))
	stsHTTPReq.Header.Set("Content-Type", "application/x-protobuf")
	stsHTTPReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(actorResp.BiscuitToken))
	stsHTTPResp, err := http.DefaultClient.Do(stsHTTPReq)
	if err != nil {
		t.Fatalf("POST /sts/token: %v", err)
	}
	stsRespBytes, _ := io.ReadAll(stsHTTPResp.Body)
	_ = stsHTTPResp.Body.Close()
	if stsHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /sts/token failed (%d): %s", stsHTTPResp.StatusCode, string(stsRespBytes))
	}
	var stsResp api.STSTokenResponse
	if err := proto.Unmarshal(stsRespBytes, &stsResp); err != nil {
		t.Fatalf("unmarshal STSTokenResponse: %v", err)
	}

	parts := strings.Split(stsResp.GetJwt(), ".")
	if len(parts) != 3 {
		t.Fatalf("malformed border JWT: %q", stsResp.GetJwt())
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode border JWT payload: %v", err)
	}
	var jwtClaims map[string]any
	if err := json.Unmarshal(payloadJSON, &jwtClaims); err != nil {
		t.Fatalf("unmarshal border JWT payload: %v", err)
	}

	if got := jwtClaims["mesh_hw_tier"]; got != "tier_1_split_enclave" {
		t.Fatalf("mesh_hw_tier = %v, want tier_1_split_enclave", got)
	}
	if got := jwtClaims["mesh_actor_hw_tier"]; got != "tier_3_hw_rooted_host" {
		t.Fatalf("mesh_actor_hw_tier = %v, want tier_3_hw_rooted_host", got)
	}
	if got := jwtClaims["mesh_effective_hw_tier"]; got != "tier_3_hw_rooted_host" {
		t.Fatalf("mesh_effective_hw_tier = %v, want tier_3_hw_rooted_host", got)
	}
	if got, ok := jwtClaims["mesh_effective_hw_rank"].(float64); !ok || int64(got) != api.HardwareRankHWRootedHost {
		t.Fatalf("mesh_effective_hw_rank = %v, want %d", jwtClaims["mesh_effective_hw_rank"], api.HardwareRankHWRootedHost)
	}
	if got := jwtClaims["mesh_hw_family"]; got != "sev_snp" {
		t.Fatalf("mesh_hw_family = %v, want sev_snp", got)
	}
	if got := jwtClaims["mesh_hw_key_hash"]; got != hex.EncodeToString(sevKeyHash[:]) {
		t.Fatalf("mesh_hw_key_hash = %v, want %s", got, hex.EncodeToString(sevKeyHash[:]))
	}
	wantTupleDigest := SEVSNPMeasuredTupleDigest(sevMeasurement[:])
	if got := jwtClaims["mesh_tuple_digest"]; got != hex.EncodeToString(wantTupleDigest[:]) {
		t.Fatalf("mesh_tuple_digest = %v, want %s", got, hex.EncodeToString(wantTupleDigest[:]))
	}
}

// TestHWTiersHardeningRegressions covers TDX split_l1_mode + DEBUG, raw AMD
// SEV-SNP ABI layout with POLICY at 0x08 & P-384 SHA-384 LE signature,
// re-registration preserving AuditorTierFloor, CA-as-leaf rejection, TPMS_ATTEST
// binary parsing, and border JWT reflecting downgraded tiers.
func TestHWTiersHardeningRegressions(t *testing.T) {
	now := time.Now().UTC()

	// --- Independent raw 1184-byte AMD SEV-SNP ABI vector ---
	// Build a P-384 VCEK chain directly (matching real AMD Milan/Genoa/Turin silicon).
	sevRootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-384 root: %v", err)
	}
	sevRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "AMD-ARK-P384"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	sevRootDER, err := x509.CreateCertificate(rand.Reader, sevRootTmpl, sevRootTmpl, &sevRootKey.PublicKey, sevRootKey)
	if err != nil {
		t.Fatalf("create ARK: %v", err)
	}
	sevRootCert, _ := x509.ParseCertificate(sevRootDER)
	vcekKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-384 VCEK: %v", err)
	}
	vcekTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "AMD-VCEK-P384"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	vcekDER, err := x509.CreateCertificate(rand.Reader, vcekTmpl, sevRootCert, &vcekKey.PublicKey, sevRootKey)
	if err != nil {
		t.Fatalf("create VCEK: %v", err)
	}
	sevPool := x509.NewCertPool()
	sevPool.AddCert(sevRootCert)

	hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hwHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(&hwKey.PublicKey)
	if err != nil {
		t.Fatalf("ComputeHardwareKeyHashFromPublicKey: %v", err)
	}
	nonce := HardwareBindingNonce([]byte("raw-sev-abi-test"))
	sevMeas := sha512.Sum384([]byte("oak-tuple-raw"))
	td := SEVSNPMeasuredTupleDigest(sevMeas[:])

	buildRawSEVReport := func(policy08, currentTCB38 uint64, measurement48 []byte, claimedTuple []byte) []byte {
		report := make([]byte, sevsnpabi.ReportSize)
		binary.LittleEndian.PutUint32(report[0x00:0x04], 2)            // VERSION = 2
		binary.LittleEndian.PutUint64(report[0x08:0x10], policy08)     // POLICY at 0x08 (ABI!)
		binary.LittleEndian.PutUint32(report[0x30:0x34], 0)            // VMPL = 0
		binary.LittleEndian.PutUint32(report[0x34:0x38], 1)            // SIGNATURE_ALGO = 1 (ECDSA P-384)
		binary.LittleEndian.PutUint64(report[0x38:0x40], currentTCB38) // CURRENT_TCB at 0x38
		rd := ExecTupleReportData(nonce, claimedTuple, hwHash[:])
		copy(report[0x50:0x90], rd[:])
		copy(report[0x90:0xC0], measurement48)
		h384 := sha512Sum384(sevsnpabi.SignedComponent(report))
		rInt, sInt, signErr := ecdsa.Sign(rand.Reader, vcekKey, h384[:])
		if signErr != nil {
			t.Fatalf("ecdsa.Sign P-384: %v", signErr)
		}
		if err := sevsnpabi.SetSignature(rInt, sInt, report); err != nil {
			t.Fatalf("sevsnpabi.SetSignature: %v", err)
		}
		return report
	}

	cfgNoAllowlist := HardwareAttestationConfig{TrustedSEVSNPRoots: sevPool}
	cfg := HardwareAttestationConfig{
		TrustedSEVSNPRoots:              sevPool,
		TrustedSEVSNPSplitEnclaveTuples: [][]byte{td[:]},
	}
	validBasePolicy := sevsnpabi.SnpPolicyToBytes(sevsnpabi.SnpPolicy{})
	// Bit 19 set in CURRENT_TCB (0x38) with valid POLICY (0x08) (bit 17=1, DEBUG=0) MUST PASS:
	// capped at Tier 2 without split-enclave allowlist, promoted to Tier 1 when allowlisted.
	rawOK := buildRawSEVReport(validBasePolicy, uint64(1)<<19, sevMeas[:], td[:])
	if len(rawOK) != 1184 {
		t.Fatalf("raw SEV-SNP ABI report len = %d, want 1184", len(rawOK))
	}
	vmpl0 := uint32(0)
	sevEvOK := &api.HardwareEvidence{
		BindingNonce:   nonce,
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    td[:],
		Evidence: &api.HardwareEvidence_SevSnp{
			SevSnp: &api.SEVSNPEvidence{AttestationReport: rawOK, VcekCertChain: [][]byte{vcekDER, sevRootDER}, Vmpl: &vmpl0},
		},
	}
	postureCapped, err := VerifyHardwareEvidenceWithConfig(cfgNoAllowlist, sevEvOK, nonce, now)
	if err != nil {
		t.Fatalf("un-allowlisted SEV-SNP VMPL 0 report failed: %v", err)
	}
	if postureCapped.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE {
		t.Fatalf("un-allowlisted SEV-SNP VMPL 0 got tier %v, want TIER_2", postureCapped.Tier)
	}
	if postureCapped.CapMask&api.HWCapSplitRingEnclave != 0 {
		t.Fatal("un-allowlisted SEV-SNP VMPL 0 unexpectedly received HWCapSplitRingEnclave")
	}
	postureOK, err := VerifyHardwareEvidenceWithConfig(cfg, sevEvOK, nonce, now)
	if err != nil {
		t.Fatalf("valid raw 1184B P-384 SEV-SNP report (bit 19 in CURRENT_TCB, DEBUG=0 in POLICY 0x08) failed: %v", err)
	}
	if postureOK.Tier != api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE {
		t.Fatalf("got tier %v, want TIER_1", postureOK.Tier)
	}

	// Missing reserved-1 bit 17, DEBUG=1 (bit 19), and MIGRATE_MA=1 (bit 18) in POLICY (0x08) MUST be rejected.
	for _, tc := range []struct {
		name   string
		policy uint64
	}{
		{"missing_reserved_bit17", 0},
		{"DEBUG=1", sevsnpabi.SnpPolicyToBytes(sevsnpabi.SnpPolicy{Debug: true})},
		{"MIGRATE_MA=1", sevsnpabi.SnpPolicyToBytes(sevsnpabi.SnpPolicy{MigrateMA: true})},
	} {
		rawBad := buildRawSEVReport(tc.policy, 0, sevMeas[:], td[:])
		if _, err := VerifyHardwareEvidenceWithConfig(cfg, &api.HardwareEvidence{
			BindingNonce:   nonce,
			HwPublicKey:    canonicalPub,
			HwKeyAlgorithm: alg,
			TupleDigest:    td[:],
			Evidence: &api.HardwareEvidence_SevSnp{
				SevSnp: &api.SEVSNPEvidence{AttestationReport: rawBad, VcekCertChain: [][]byte{vcekDER, sevRootDER}, Vmpl: &vmpl0},
			},
		}, nonce, now); err == nil {
			t.Fatalf("SEV-SNP report with %s at POLICY offset 0x08 was accepted", tc.name)
		}
	}

	// Forged guest-chosen tuple_digest (matching REPORT_DATA but mismatching PSP MEASUREMENT) MUST be rejected.
	forgedTD := sha256.Sum256([]byte("attacker-forged-tuple"))
	rawForgedTD := buildRawSEVReport(validBasePolicy, 0, sevMeas[:], forgedTD[:])
	if _, err := VerifyHardwareEvidenceWithConfig(cfg, &api.HardwareEvidence{
		BindingNonce:   nonce,
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    forgedTD[:],
		Evidence: &api.HardwareEvidence_SevSnp{
			SevSnp: &api.SEVSNPEvidence{AttestationReport: rawForgedTD, VcekCertChain: [][]byte{vcekDER, sevRootDER}, Vmpl: &vmpl0},
		},
	}, nonce, now); err == nil {
		t.Fatal("SEV-SNP report with forged tuple_digest mismatching hardware MEASUREMENT was accepted")
	}

	// CA cert submitted as attestation leaf MUST be rejected.
	if _, err := verifyCertChain(sevPool, [][]byte{sevRootDER}, now); err == nil {
		t.Fatal("CA certificate was accepted as leaf attestation cert")
	}

	// TDX unsigned split_l1_mode MUST NOT elevate to Tier 1, and TDATTRIBUTES.DEBUG=1 MUST reject.
	tdxPool, tdxChain, tdxSigner := generateTestTDXPCKChain(t)
	tdxCfg := HardwareAttestationConfig{TrustedTDXRoots: tdxPool}
	tdxMRTD := sha512.Sum384([]byte("tdx-mrtd-image-v1"))
	tdxRTMRs := make([]byte, tdxRTMRLen)
	tdxRTMRs[0] = 0x55
	tdxTD := TDXMeasuredTupleDigest(tdxMRTD[:], tdxRTMRs)
	tdxEv, _, err := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, tdxMRTD[:], tdxRTMRs, false, true, tdxChain, tdxSigner)
	if err != nil {
		t.Fatalf("BuildTDXHardwareEvidence: %v", err)
	}
	tdxPosture, err := VerifyHardwareEvidenceWithConfig(tdxCfg, tdxEv, nonce, now)
	if err != nil {
		t.Fatalf("VerifyHardwareEvidenceWithConfig(TDX): %v", err)
	}
	if tdxPosture.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE {
		t.Fatalf("unsigned TDXEvidence.split_l1_mode=true elevated tier to %v, want TIER_2", tdxPosture.Tier)
	}
	tdxDebugEv, _, err := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, tdxMRTD[:], tdxRTMRs, true, false, tdxChain, tdxSigner)
	if err != nil {
		t.Fatalf("BuildTDXHardwareEvidence(debug): %v", err)
	}
	if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, tdxDebugEv, nonce, now); err == nil {
		t.Fatal("TDX quote with TDATTRIBUTES.DEBUG=1 was accepted")
	}

	// Independent Intel TDX DCAP QuoteV4 vector exercising SEAM_ATTRIBUTES,
	// TD_ATTRIBUTES.DEBUG, MRTD/RTMR tuple binding, and REPORT_DATA via go-tdx-guest.
	buildMutatedTDXEvidence := func(seamAttr70, tdAttr78 uint64, mrtd48, claimedTD []byte) *api.HardwareEvidence {
		baseEv, _, bErr := BuildTDXHardwareEvidence(nonce, &hwKey.PublicKey, mrtd48, tdxRTMRs, false, false, tdxChain, tdxSigner)
		if bErr != nil {
			t.Fatalf("BuildTDXHardwareEvidence(base): %v", bErr)
		}
		parsedAny, pErr := tdxabi.QuoteToProto(baseEv.GetTdx().GetQuote())
		if pErr != nil {
			t.Fatalf("tdxabi.QuoteToProto: %v", pErr)
		}
		q := parsedAny.(*tdxpb.QuoteV4)
		binary.LittleEndian.PutUint64(q.TdQuoteBody.SeamAttributes, seamAttr70)
		binary.LittleEndian.PutUint64(q.TdQuoteBody.TdAttributes, tdAttr78)
		rd := ExecTupleReportData(nonce, claimedTD, hwHash[:])
		q.TdQuoteBody.ReportData = slices.Clone(rd[:])
		// Re-sign Header || TDQuoteBody with a fresh ephemeral AK bound in QE report.
		akKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		akECDH, _ := akKey.PublicKey.ECDH()
		akPub64 := slices.Clone(akECDH.Bytes()[1:])
		hdrBytes, _ := tdxabi.HeaderToAbiBytes(q.Header)
		bodyBytes, _ := tdxabi.TdQuoteBodyToAbiBytes(q.TdQuoteBody)
		qSig, _ := signRawECDSAP256(akKey, append(hdrBytes, bodyBytes...))
		q.SignedData.Signature = qSig
		q.SignedData.EcdsaAttestationKey = akPub64
		qeReport := q.SignedData.CertificationData.QeReportCertificationData.QeReport
		qeDigest := sha256.Sum256(akPub64)
		qeReport.ReportData = append(slices.Clone(qeDigest[:]), make([]byte, 32)...)
		qeBytes, _ := tdxabi.EnclaveReportToAbiBytes(qeReport)
		qeSig, _ := signRawECDSAP256(tdxSigner, qeBytes)
		q.SignedData.CertificationData.QeReportCertificationData.QeReportSignature = qeSig
		rawQuote, mErr := tdxabi.QuoteToAbiBytes(q)
		if mErr != nil {
			t.Fatalf("tdxabi.QuoteToAbiBytes: %v", mErr)
		}
		return &api.HardwareEvidence{
			BindingNonce:   nonce,
			HwPublicKey:    canonicalPub,
			HwKeyAlgorithm: alg,
			TupleDigest:    claimedTD,
			Evidence:       &api.HardwareEvidence_Tdx{Tdx: &api.TDXEvidence{Quote: rawQuote}},
		}
	}
	if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, buildMutatedTDXEvidence(0, 1, tdxMRTD[:], tdxTD[:]), nonce, now); err == nil {
		t.Fatal("TDX QuoteV4 with TD_ATTRIBUTES.DEBUG=1 was accepted")
	}
	if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, buildMutatedTDXEvidence(1, 0, tdxMRTD[:], tdxTD[:]), nonce, now); err == nil {
		t.Fatal("TDX QuoteV4 with non-zero SEAM_ATTRIBUTES was accepted")
	}
	if _, err := VerifyHardwareEvidenceWithConfig(tdxCfg, buildMutatedTDXEvidence(0, 0, tdxMRTD[:], forgedTD[:]), nonce, now); err == nil {
		t.Fatal("TDX QuoteV4 with forged tuple_digest mismatching MRTD/RTMR was accepted")
	}
	rawTDXPosture, err := VerifyHardwareEvidenceWithConfig(tdxCfg, buildMutatedTDXEvidence(0, 0, tdxMRTD[:], tdxTD[:]), nonce, now)
	if err != nil {
		t.Fatalf("valid TDX QuoteV4 rejected: %v", err)
	}
	if rawTDXPosture.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE {
		t.Fatalf("TDX QuoteV4 posture tier = %v, want TIER_2", rawTDXPosture.Tier)
	}

	// TPM2: arbitrary blob, 0-PCR quote, resettable debug PCR 16, missing pcrs_cbor,
	// and uncertified exportable key MUST reject; certified key + valid PCRs MUST verify.
	tpmPool, tpmChain, tpmSigner := generateTestCertChain(t, "TPM-Root", "TPM-EK", 200)
	tpmCfg := HardwareAttestationConfig{TrustedTPMRoots: tpmPool}
	fakeBlob := append([]byte("arbitrary-garbage"), TPMQuoteBindingDigest(nonce, hwHash[:], td[:])...)
	fakeSig, _ := signHardwarePayload(tpmSigner, fakeBlob)
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfg, &api.HardwareEvidence{
		BindingNonce:   nonce,
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    td[:],
		Evidence: &api.HardwareEvidence_Tpm2{
			Tpm2: &api.TPM2Evidence{QuoteAttest: fakeBlob, QuoteSignature: fakeSig, EkCertChain: tpmChain},
		},
	}, nonce, now); err == nil {
		t.Fatal("non-TPMS_ATTEST arbitrary blob passed TPM2 verification")
	}
	pcr0 := sha256.Sum256([]byte("measured-boot-pcr0"))
	tpmEv, _, err := BuildTPM2HardwareEvidence(nonce, hwKey, map[uint8][sha256.Size]byte{0: pcr0}, tpmChain, tpmSigner)
	if err != nil {
		t.Fatalf("BuildTPM2HardwareEvidence: %v", err)
	}
	// Without an explicit TrustedTPM2MeasuredTuples allowlist, TPM 2.0 stays capped at Tier 3.
	tpmPostureTier3, err := VerifyHardwareEvidenceWithConfig(tpmCfg, tpmEv, nonce, now)
	if err != nil {
		t.Fatalf("BuildTPM2HardwareEvidence verification failed: %v", err)
	}
	if tpmPostureTier3.Tier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST {
		t.Fatalf("un-allowlisted TPM2 posture tier = %v, want TIER_3", tpmPostureTier3.Tier)
	}
	if tpmPostureTier3.CapMask&api.HWCapMeasuredVsockVerity != 0 {
		t.Fatal("un-allowlisted TPM2 unexpectedly received HWCapMeasuredVsockVerity")
	}
	// With TrustedTPM2MeasuredTuples allowlisting the measured PCR digest, TPM 2.0 promotes to Tier 2.
	tpmCfgAllowlisted := HardwareAttestationConfig{
		TrustedTPMRoots:           tpmPool,
		TrustedTPM2MeasuredTuples: [][]byte{tpmEv.GetTupleDigest()},
	}
	tpmPosture, err := VerifyHardwareEvidenceWithConfig(tpmCfgAllowlisted, tpmEv, nonce, now)
	if err != nil {
		t.Fatalf("allowlisted TPM2 verification failed: %v", err)
	}
	if tpmPosture.Tier != api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE {
		t.Fatalf("allowlisted TPM2 posture tier = %v, want TIER_2", tpmPosture.Tier)
	}
	// PCR index substitution: quoting the EXACT same PCR value in OS-writable
	// PCR 15 MUST produce a distinct index-bound TupleDigest and MUST NOT
	// promote to Tier 2 under PCR 0's allowlist entry.
	pcr15Ev, _, err := BuildTPM2HardwareEvidence(nonce, hwKey, map[uint8][sha256.Size]byte{15: pcr0}, tpmChain, tpmSigner)
	if err != nil {
		t.Fatalf("BuildTPM2HardwareEvidence(PCR 15): %v", err)
	}
	if bytes.Equal(pcr15Ev.GetTupleDigest(), tpmEv.GetTupleDigest()) {
		t.Fatal("PCR 15 quote produced identical TupleDigest to PCR 0 quote")
	}
	pcr15Posture, err := VerifyHardwareEvidenceWithConfig(tpmCfgAllowlisted, pcr15Ev, nonce, now)
	if err != nil {
		t.Fatalf("PCR 15 quote verification failed unexpectedly: %v", err)
	}
	if pcr15Posture.Tier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST {
		t.Fatalf("PCR 15 substitution promoted to %v, want capped at TIER_3", pcr15Posture.Tier)
	}
	// Claiming PCR 0's TupleDigest on PCR 15's quote MUST fail closed.
	spoofedPCR15 := proto.Clone(pcr15Ev).(*api.HardwareEvidence)
	spoofedPCR15.TupleDigest = slices.Clone(tpmEv.GetTupleDigest())
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfgAllowlisted, spoofedPCR15, nonce, now); err == nil {
		t.Fatal("PCR 15 quote claiming PCR 0 TupleDigest was accepted")
	}

	// Real-world P-384 TPM EK/AK certificate certifying a P-256 hardware key via TPM2_Certify MUST succeed.
	p384RootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384RootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "TPM-P384-Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	p384RootDER, err := x509.CreateCertificate(rand.Reader, p384RootTmpl, p384RootTmpl, &p384RootKey.PublicKey, p384RootKey)
	if err != nil {
		t.Fatal(err)
	}
	p384RootCert, err := x509.ParseCertificate(p384RootDER)
	if err != nil {
		t.Fatal(err)
	}
	p384AKKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384LeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12),
		Subject:      pkix.Name{CommonName: "TPM-P384-AK"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	p384LeafDER, err := x509.CreateCertificate(rand.Reader, p384LeafTmpl, p384RootCert, &p384AKKey.PublicKey, p384RootKey)
	if err != nil {
		t.Fatal(err)
	}
	p384Pool := x509.NewCertPool()
	p384Pool.AddCert(p384RootCert)
	p384Ev, _, err := BuildTPM2HardwareEvidence(nonce, hwKey, map[uint8][sha256.Size]byte{0: pcr0}, [][]byte{p384LeafDER, p384RootDER}, p384AKKey)
	if err != nil {
		t.Fatalf("BuildTPM2HardwareEvidence(P-384 AK): %v", err)
	}
	if postureP384, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedTPMRoots: p384Pool}, p384Ev, nonce, now); err != nil || postureP384.Tier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST {
		t.Fatalf("P-384 AK certifying P-256 hwKey failed: posture=%+v err=%v", postureP384, err)
	}
	// Forged TPM2_Certify for an exportable key (TPMA_OBJECT = {} in TPMT_PUBLIC)
	// MUST be rejected even when signed by the TPM EK/AK and matching nonce.
	exportablePubArea, expObjName, err := marshalTPM2PublicArea(&hwKey.PublicKey, tpm2.TPMAObject{})
	if err != nil {
		t.Fatalf("marshalTPM2PublicArea(exportable): %v", err)
	}
	certExtra := TPM2CertifyExtraData(nonce, hwHash[:])
	expCertAttest := tpm2.Marshal(&tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: certExtra},
		Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *expObjName}),
	})
	expCertSig, _ := signHardwarePayload(tpmSigner, expCertAttest)
	expPoPSig, _ := signHardwarePayload(hwKey, TPMKeyCertifyPoPPayload(nonce, hwHash[:]))
	expAkPub, _ := hwCBOREncMode.Marshal(tpm2KeyCertifyBundle{
		CertifyAttest: expCertAttest,
		CertifySig:    expCertSig,
		KeyPoPSig:     expPoPSig,
		PublicArea:    exportablePubArea,
	})
	tpmExportable := proto.Clone(tpmEv).(*api.HardwareEvidence)
	tpmExportable.GetTpm2().AkPub = expAkPub
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfgAllowlisted, tpmExportable, nonce, now); err == nil {
		t.Fatal("TPM2_Certify with exportable TPMT_PUBLIC (attrs=0) was accepted")
	}
	// Swapping TPMT_PUBLIC to a different key than declared hw_public_key MUST fail.
	otherHWKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPubArea, otherObjName, _ := marshalTPM2PublicArea(&otherHWKey.PublicKey, tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, SignEncrypt: true,
	})
	otherCertAttest := tpm2.Marshal(&tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: certExtra},
		Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *otherObjName}),
	})
	otherCertSig, _ := signHardwarePayload(tpmSigner, otherCertAttest)
	otherAkPub, _ := hwCBOREncMode.Marshal(tpm2KeyCertifyBundle{
		CertifyAttest: otherCertAttest,
		CertifySig:    otherCertSig,
		KeyPoPSig:     expPoPSig,
		PublicArea:    otherPubArea,
	})
	tpmWrongKey := proto.Clone(tpmEv).(*api.HardwareEvidence)
	tpmWrongKey.GetTpm2().AkPub = otherAkPub
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfgAllowlisted, tpmWrongKey, nonce, now); err == nil {
		t.Fatal("TPM2_Certify certifying a different public key in TPMT_PUBLIC was accepted")
	}
	// Stripping TPM2_Certify bundle (uncertified distinct key) MUST fail closed.
	tpmNoCert := proto.Clone(tpmEv).(*api.HardwareEvidence)
	tpmNoCert.GetTpm2().AkPub = nil
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfg, tpmNoCert, nonce, now); err == nil {
		t.Fatal("TPM2 evidence without TPM2_Certify for distinct hw_public_key was accepted")
	}
	// Stripping pcrs_cbor MUST fail closed.
	tpmNoPCRs := proto.Clone(tpmEv).(*api.HardwareEvidence)
	tpmNoPCRs.GetTpm2().PcrsCbor = nil
	if _, err := VerifyHardwareEvidenceWithConfig(tpmCfg, tpmNoPCRs, nonce, now); err == nil {
		t.Fatal("TPM2 evidence without pcrs_cbor was accepted")
	}
	// 0-PCR quote and resettable PCR-16 quote MUST fail parseTPM2QuoteAttest.
	for _, tc := range []struct {
		name string
		sels []tpm2.TPMSPCRSelection
	}{
		{"zero_pcr_count", nil},
		{"empty_pcr_bitmap", []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0, 0, 0}}}},
		{"resettable_pcr16", []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0, 0, 0x01}}}},
	} {
		qBytes := tpm2.Marshal(&tpm2.TPMSAttest{
			Magic: tpm2.TPMGeneratedValue,
			Type:  tpm2.TPMSTAttestQuote,
			Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
				PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: tc.sels},
				PCRDigest: tpm2.TPM2BDigest{Buffer: pcr0[:]},
			}),
		})
		if _, _, _, pErr := parseTPM2QuoteAttest(qBytes); pErr == nil {
			t.Fatalf("parseTPM2QuoteAttest(%s) unexpectedly succeeded", tc.name)
		}
	}

	// PIV evidence round-trip (verifies BuildPIVHardwareEvidence and verifyPIVEB).
	pivPool, pivChain, pivSigner := generateTestCertChain(t, "PIV-Root", "PIV-Device", 201)
	pivEv, _, err := BuildPIVHardwareEvidence(nonce, pivSigner, pivChain)
	if err != nil {
		t.Fatalf("BuildPIVHardwareEvidence: %v", err)
	}
	pivPosture, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedPIVRoots: pivPool}, pivEv, nonce, now)
	if err != nil || pivPosture.Tier != api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST || pivPosture.Family != "piv" {
		t.Fatalf("PIV verify = (%+v, %v), want TIER_3/piv", pivPosture, err)
	}

	// FIDO2 strict WebAuthn clientDataJSON rejects crossOrigin:true and duplicate keys.
	fidoPool, fidoChain, fidoBatch := generateTestCertChain(t, "FIDO2-Root", "FIDO2-Batch", 202)
	fidoEv, _, err := BuildFIDO2HardwareEvidence(nonce, &hwKey.PublicKey, []byte("cred-strict"), true, fidoChain, fidoBatch)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence: %v", err)
	}
	fidoBad := proto.Clone(fidoEv).(*api.HardwareEvidence)
	fidoBad.GetFido2().ClientDataJson = []byte(`{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(nonce) + `","origin":"https://agentmesh.local","crossOrigin":true}`)
	if _, err := VerifyHardwareEvidenceWithConfig(HardwareAttestationConfig{TrustedFIDO2Roots: fidoPool}, fidoBad, nonce, now); err == nil {
		t.Fatal("FIDO2 evidence with crossOrigin:true was accepted")
	}

	// --- Re-registration preserves AuditorTierFloor, and border JWT reflects downgraded tier ---
	issuer, mintOIDC := startCustomMockOIDC(t)
	srv, store, baseURL := setupTestServer(t, issuer)
	defer func() { _ = srv.Close() }()
	srv.config.HardwareAttestation.TrustedSEVSNPRoots = sevPool

	ctx := context.Background()
	roles := []*api.PolicyRole{{
		Name:            api.RoleNode,
		AllowedServices: []string{"egress://downgraded.internal"},
		AllowedTargets:  []string{"*"},
	}}
	bindings := []*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}}
	egressDest := &api.EgressDestination{
		Name:      "downgraded.internal",
		TargetUrl: "https://downgraded.internal",
		ServedBy:  []string{api.RoleNode},
	}
	if err := store.SavePolicyDocument(ctx, roles, bindings, []*api.EgressDestination{egressDest}); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}

	nodePriv, nodePeer, regResp, code, body := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "downgrade-node", "email": "downgrade@example.com", "email_verified": true}),
		nil,
		func(n []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildSEVSNPHardwareEvidence(n, &hwKey.PublicKey, sevMeas[:], 0, false, [][]byte{vcekDER, sevRootDER}, vcekKey)
			return ev, err
		},
	)
	if code != http.StatusOK {
		t.Fatalf("initial SEV-SNP enroll failed (%d): %s", code, string(body))
	}

	// Downgrade peer to Tier 4.
	if err := srv.DowngradePeerTier(ctx, nodePeer.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY); err != nil {
		t.Fatalf("DowngradePeerTier: %v", err)
	}

	// Minting border JWT with pre-downgrade Tier-1 Biscuit MUST emit mesh_hw_tier=tier_4_software_only AND mesh_effective_hw_tier=tier_4_software_only!
	stsTS := time.Now().UnixMilli()
	stsSig, _ := nodePriv.Sign([]byte(api.STSTokenChallenge(nodePeer.String(), stsTS)))
	stsBodyBytes, _ := proto.Marshal(&api.STSTokenRequest{
		Biscuit:            regResp.BiscuitToken,
		Destination:        "downgraded.internal",
		Audience:           "https://downgraded.internal",
		ChallengeUnixMs:    stsTS,
		ChallengeSignature: stsSig,
	})
	stsReq, _ := http.NewRequest(http.MethodPost, baseURL+"/sts/token", bytes.NewReader(stsBodyBytes))
	stsReq.Header.Set("Content-Type", "application/x-protobuf")
	stsReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(regResp.BiscuitToken))
	stsRespHTTP, err := http.DefaultClient.Do(stsReq)
	if err != nil {
		t.Fatalf("POST /sts/token: %v", err)
	}
	stsRespRaw, _ := io.ReadAll(stsRespHTTP.Body)
	_ = stsRespHTTP.Body.Close()
	if stsRespHTTP.StatusCode != http.StatusOK {
		t.Fatalf("POST /sts/token = %d: %s", stsRespHTTP.StatusCode, string(stsRespRaw))
	}
	var stsResp api.STSTokenResponse
	_ = proto.Unmarshal(stsRespRaw, &stsResp)
	jwtParts := strings.Split(stsResp.GetJwt(), ".")
	pJSON, _ := base64.RawURLEncoding.DecodeString(jwtParts[1])
	var downgradedClaims map[string]any
	_ = json.Unmarshal(pJSON, &downgradedClaims)
	if downgradedClaims["mesh_hw_tier"] != "tier_4_software_only" || downgradedClaims["mesh_effective_hw_tier"] != "tier_4_software_only" {
		t.Fatalf("border JWT after downgrade emitted mesh_hw_tier=%v mesh_effective_hw_tier=%v, want tier_4_software_only",
			downgradedClaims["mesh_hw_tier"], downgradedClaims["mesh_effective_hw_tier"])
	}

	// Re-register SAME PeerID with fresh Tier-1 SEV-SNP quote; AuditorTierFloor MUST NOT be wiped!
	reRegTS := time.Now().UnixMilli() + 5
	reRegChallenge := api.RegisterChallenge(nodePeer.String(), reRegTS)
	reRegSig, _ := nodePriv.Sign(reRegChallenge)
	reRegPub, _ := crypto.MarshalPublicKey(nodePriv.GetPublic())
	reRegEv, _, err := BuildSEVSNPHardwareEvidence(HardwareBindingNonce(reRegChallenge), &hwKey.PublicKey, sevMeas[:], 0, false, [][]byte{vcekDER, sevRootDER}, vcekKey)
	if err != nil {
		t.Fatalf("BuildSEVSNPHardwareEvidence(re-reg): %v", err)
	}
	reRegReqBytes, _ := proto.Marshal(&api.EnrollRequest{
		Jwt:                mintOIDC(map[string]any{"sub": "downgrade-node", "email": "downgrade@example.com", "email_verified": true}),
		PeerId:             nodePeer.String(),
		PublicKey:          reRegPub,
		RequestedRole:      api.RoleNode,
		ChallengeUnixMs:    reRegTS,
		ChallengeSignature: reRegSig,
		HardwareEvidence:   reRegEv,
	})
	reRegRespHTTP, err := http.Post(baseURL+"/register", "application/x-protobuf", bytes.NewReader(reRegReqBytes))
	if err != nil {
		t.Fatalf("POST /register (re-reg): %v", err)
	}
	reRegBody, _ := io.ReadAll(reRegRespHTTP.Body)
	_ = reRegRespHTTP.Body.Close()
	if reRegRespHTTP.StatusCode != http.StatusOK {
		t.Fatalf("re-register returned %d: %s", reRegRespHTTP.StatusCode, string(reRegBody))
	}
	var reRegOut api.EnrollResponse
	_ = proto.Unmarshal(reRegBody, &reRegOut)
	reClaims, err := identity.InspectVerifiedBiscuit(reRegOut.BiscuitToken, []ed25519.PublicKey{ed25519.PublicKey(reRegOut.ControlPlanePublicKey)}, time.Second)
	if err != nil {
		t.Fatalf("InspectVerifiedBiscuit(re-reg): %v", err)
	}
	if reClaims.HWTier != api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY {
		t.Fatalf("re-registration wiped AuditorTierFloor and minted tier %v", reClaims.HWTier)
	}
	persisted, err := store.GetNode(ctx, nodePeer.String())
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if persisted.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY {
		t.Fatalf("persisted AuditorTierFloor = %v, want TIER_4", persisted.AuditorTierFloor)
	}

	// --- SQL SetNodeAuditorTierFloor must be strictly monotonic (cannot weaken Tier 4 back to Tier 2) ---
	if err := store.SetNodeAuditorTierFloor(ctx, nodePeer.String(), api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE); err != nil {
		t.Fatalf("SetNodeAuditorTierFloor(TIER_2): %v", err)
	}
	persistedAfter, err := store.GetNode(ctx, nodePeer.String())
	if err != nil {
		t.Fatalf("GetNode(after monotonic check): %v", err)
	}
	if persistedAfter.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY {
		t.Fatalf("SetNodeAuditorTierFloor weakened TIER_4 back to %v", persistedAfter.AuditorTierFloor)
	}

	// --- Actor swapping ActorHardwareEvidence to key B while reflecting enrolled nodeRecord.HWKeyHash (key A) as SubjectHardwareEvidence MUST be rejected ---
	fidoRootsSwap, fidoChainSwap, fidoSignerSwap := generateTestCertChain(t, "FIDO2-Swap-Root", "FIDO2-Swap-Batch", 200)
	srv.config.HardwareAttestation.TrustedFIDO2Roots = fidoRootsSwap
	keyA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyB, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	actPrivSwap, actPeerSwap, actRespSwap, actCodeSwap, actBodySwap := registerPeerWithHW(t, baseURL,
		mintOIDC(map[string]any{"sub": "delegated-actor", "email": "actor@example.com", "email_verified": true}),
		nil,
		func(n []byte) (*api.HardwareEvidence, error) {
			ev, _, err := BuildFIDO2HardwareEvidence(n, &keyA.PublicKey, []byte("cred-swap-a"), true, fidoChainSwap, fidoSignerSwap)
			return ev, err
		},
	)
	if actCodeSwap != http.StatusOK {
		t.Fatalf("actor enroll failed (%d): %s", actCodeSwap, string(actBodySwap))
	}
	swapSubjJWT := mintOIDC(map[string]any{"sub": "delegated-subj", "email": "subj@example.com", "email_verified": true})
	swapSubjDigest := sha256.Sum256([]byte(swapSubjJWT))
	swapTS := time.Now().UnixMilli()
	swapChal := []byte(api.TokenExchangeChallenge(actPeerSwap.String(), swapTS))
	swapSig, _ := actPrivSwap.Sign(swapChal)
	actorEvB, _, err := BuildFIDO2HardwareEvidence(HardwareBindingNonceActor(swapChal), &keyB.PublicKey, []byte("cred-swap-b"), true, fidoChainSwap, fidoSignerSwap)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence(keyB): %v", err)
	}
	subjEvA, _, err := BuildFIDO2HardwareEvidence(HardwareBindingNonceSubject(swapChal, swapSubjDigest[:]), &keyA.PublicKey, []byte("cred-refl-a"), true, fidoChainSwap, fidoSignerSwap)
	if err != nil {
		t.Fatalf("BuildFIDO2HardwareEvidence(keyA): %v", err)
	}
	swapReqBytes, _ := proto.Marshal(&api.TokenExchangeRequest{
		SubjectToken:            swapSubjJWT,
		ChallengeUnixMs:         swapTS,
		ChallengeSignature:      swapSig,
		ActorHardwareEvidence:   actorEvB,
		SubjectHardwareEvidence: subjEvA,
	})
	swapHTTPReq, _ := http.NewRequest(http.MethodPost, baseURL+"/token/exchange", bytes.NewReader(swapReqBytes))
	swapHTTPReq.Header.Set("Content-Type", "application/x-protobuf")
	swapHTTPReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(actRespSwap.BiscuitToken))
	swapHTTPResp, err := http.DefaultClient.Do(swapHTTPReq)
	if err != nil {
		t.Fatalf("POST /token/exchange: %v", err)
	}
	_, _ = io.ReadAll(swapHTTPResp.Body)
	_ = swapHTTPResp.Body.Close()
	if swapHTTPResp.StatusCode != http.StatusForbidden {
		t.Fatalf("actor reflecting enrolled nodeRecord.HWKeyHash while swapping ActorHardwareEvidence got %d, want 403", swapHTTPResp.StatusCode)
	}

	// --- consumeHWChallengeOnce keys strictly on payload (different signature over same payload must still replay-reject) ---
	replayPayload := []byte("hw-challenge-replay-payload")
	if err := srv.consumeHWChallengeOnce(replayPayload, now); err != nil {
		t.Fatalf("first consumeHWChallengeOnce unexpectedly failed: %v", err)
	}
	if err := srv.consumeHWChallengeOnce(replayPayload, now.Add(time.Second)); err == nil {
		t.Fatalf("second consumeHWChallengeOnce on same payload succeeded")
	}
}

func TestControlPlaneAttestationReplayOAuthAndGenesisHardening(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// 1. NewServer enforces GenesisManifest.RootKeys pinning for ExternalRootSigner (ModeCloudKMSHSM).
	t.Run("external_root_signer_genesis_pinning", func(t *testing.T) {
		st, err := storage.NewSQLStore("sqlite", filepath.Join(t.TempDir(), "ext-pin.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		oidcSigner := newMemOnlyOIDCSigner(t)
		tier0ID, _ := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
		actualKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		adminKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		encP256 := func(k *ecdsa.PublicKey) []byte {
			b, err := api.ECVRFEncodePublicKey(k)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		extSigner, err := NewExternalRootSigner(actualKey, tier0ID, now.Add(-time.Hour), now.Add(24*time.Hour), oidcSigner)
		if err != nil {
			t.Fatal(err)
		}
		badManifest := &GenesisManifest{
			MeshID:         "pin-test",
			RPID:           "mesh.example.com",
			RootKeys:       []GenesisRootKey{{RootKeyID: tier0ID, Algorithm: "secp256r1", PublicKey: encP256(&otherKey.PublicKey)}},
			AdminThreshold: 1,
			Admins:         []GenesisAdmin{{AdminID: "a1", PublicKey: encP256(&adminKey.PublicKey)}},
		}
		if _, err := NewServer(Options{
			DriverName:      "sqlite",
			DataSourceName:  filepath.Join(t.TempDir(), "ext-pin.db"),
			RootSigner:      extSigner,
			GenesisManifest: badManifest,
		}, st); err == nil {
			t.Fatal("NewServer accepted ExternalRootSigner whose key did not match GenesisManifest.RootKeys")
		}
		goodManifest := badManifest.Clone()
		goodManifest.RootKeys[0].PublicKey = encP256(&actualKey.PublicKey)
		srvOK, err := NewServer(Options{
			DriverName:      "sqlite",
			DataSourceName:  filepath.Join(t.TempDir(), "ext-pin.db"),
			RootSigner:      extSigner,
			GenesisManifest: goodManifest,
		}, st)
		if err != nil {
			t.Fatalf("NewServer with matching ExternalRootSigner failed: %v", err)
		}
		_ = srvOK.Close()
	})

	// 2. Failed hardware evidence on /refresh does NOT consume hwChallengeSeen, and /refresh enforces refreshLimiter.
	t.Run("refresh_failed_hw_no_replay_cache_DoS_and_ratelimit", func(t *testing.T) {
		issuer, mintOIDC := startCustomMockOIDC(t)
		srv, store, baseURL := setupTestServer(t, issuer)
		defer func() { _ = srv.Close() }()
		fidoRoots, fidoChain, fidoSigner := generateTestCertChain(t, "FIDO2-Ref-Root", "FIDO2-Ref-Batch", 200)
		srv.config.HardwareAttestation.TrustedFIDO2Roots = fidoRoots
		if err := store.SavePolicyDocument(ctx, []*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}}}, []*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}}, nil); err != nil {
			t.Fatal(err)
		}
		hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		priv, pid, resp, code, body := registerPeerWithHW(t, baseURL,
			mintOIDC(map[string]any{"sub": "refresh-user", "email": "ref@example.com", "email_verified": true}),
			nil,
			func(n []byte) (*api.HardwareEvidence, error) {
				ev, _, err := BuildFIDO2HardwareEvidence(n, &hwKey.PublicKey, []byte("cred-ref"), true, fidoChain, fidoSigner)
				return ev, err
			},
		)
		if code != http.StatusOK {
			t.Fatalf("register failed (%d): %s", code, string(body))
		}
		srv.hwChallengeReplayMu.Lock()
		beforeCount := len(srv.hwChallengeSeen)
		srv.hwChallengeReplayMu.Unlock()

		// Send invalid HardwareEvidence on /refresh: MUST return 403 and NOT allocate a hwChallengeSeen entry.
		badTS := time.Now().UnixMilli() + 50
		badChal := api.RefreshChallenge(pid.String(), badTS)
		badSig, _ := priv.Sign(badChal)
		badBody, _ := proto.Marshal(&api.TokenRefreshRequest{
			PeerId:             pid.String(),
			ChallengeUnixMs:    badTS,
			ChallengeSignature: badSig,
			HardwareEvidence:   &api.HardwareEvidence{BindingNonce: bytes.Repeat([]byte{0xee}, 32)},
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(badBody))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(resp.BiscuitToken))
		httpResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(httpResp.Body)
		_ = httpResp.Body.Close()
		if httpResp.StatusCode != http.StatusForbidden {
			t.Fatalf("invalid HW evidence on /refresh = %d, want 403", httpResp.StatusCode)
		}
		srv.hwChallengeReplayMu.Lock()
		afterCount := len(srv.hwChallengeSeen)
		srv.hwChallengeReplayMu.Unlock()
		if afterCount != beforeCount {
			t.Fatalf("failed /refresh attestation leaked hwChallengeSeen slot: %d -> %d", beforeCount, afterCount)
		}

		// Unauthenticated recovering /refresh floods targeting victim req.PeerId
		// MUST NOT exhaust victim's per-peer refreshLimiter bucket.
		srv.refreshLimiter, _ = ratelimit.NewPeerRateLimiterWithRate(64, 0.01, 1)
		floodBody, _ := proto.Marshal(&api.TokenRefreshRequest{
			PeerId:             pid.String(),
			ChallengeUnixMs:    time.Now().UnixMilli(),
			ChallengeSignature: []byte("forged"),
		})
		for i := 0; i < 3; i++ {
			fReq, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(floodBody))
			fReq.Header.Set("Content-Type", "application/x-protobuf")
			fReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString([]byte("not-a-valid-biscuit")))
			fResp, err := http.DefaultClient.Do(fReq)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(fResp.Body)
			_ = fResp.Body.Close()
		}
		// Victim's own authenticated bucket must still have its burst token available.
		victimReq, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(badBody))
		victimReq.Header.Set("Content-Type", "application/x-protobuf")
		victimReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(resp.BiscuitToken))
		victimResp, err := http.DefaultClient.Do(victimReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(victimResp.Body)
		_ = victimResp.Body.Close()
		if victimResp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("unauthenticated recovering flood exhausted victim's refreshLimiter bucket (got 429)")
		}
		// Second authenticated request from victim immediately after consumes burst and hits 429.
		rlReq, _ := http.NewRequest(http.MethodPost, baseURL+"/refresh", bytes.NewReader(badBody))
		rlReq.Header.Set("Content-Type", "application/x-protobuf")
		rlReq.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(resp.BiscuitToken))
		rlResp, err := http.DefaultClient.Do(rlReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(rlResp.Body)
		_ = rlResp.Body.Close()
		if rlResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("rate-limited /refresh = %d, want 429", rlResp.StatusCode)
		}
	})

	// 3. OAuth /oauth/authorize and /oauth/token reject revoked actor_peer_id hardware keys.
	t.Run("oauth_rejects_revoked_actor_hw_key", func(t *testing.T) {
		issuer, mintOIDC := startCustomMockOIDC(t)
		srv, store, baseURL := setupTestServer(t, issuer)
		defer func() { _ = srv.Close() }()
		fidoRoots, fidoChain, fidoSigner := generateTestCertChain(t, "FIDO2-OA-Root", "FIDO2-OA-Batch", 200)
		srv.config.HardwareAttestation.TrustedFIDO2Roots = fidoRoots
		if err := store.SavePolicyDocument(ctx, []*api.PolicyRole{{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}}}, []*api.PolicyBinding{{Role: api.RoleNode, Members: []string{api.SystemAuthenticated}}}, nil); err != nil {
			t.Fatal(err)
		}
		hwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		var hwHash [sha256.Size]byte
		_, actorPID, _, code, body := registerPeerWithHW(t, baseURL,
			mintOIDC(map[string]any{"sub": "oauth-actor", "email": "oa@example.com", "email_verified": true}),
			nil,
			func(n []byte) (*api.HardwareEvidence, error) {
				ev, h, err := BuildFIDO2HardwareEvidence(n, &hwKey.PublicKey, []byte("cred-oa"), true, fidoChain, fidoSigner)
				hwHash = h
				return ev, err
			},
		)
		if code != http.StatusOK {
			t.Fatalf("register actor failed (%d): %s", code, string(body))
		}
		userJWT := mintOIDC(map[string]any{"sub": "oauth-user", "email": "ou@example.com", "email_verified": true})

		// Seed a pending auth code bound to actorPID, then revoke actorPID's hardware key BEFORE code redemption.
		codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-0123456789"
		ch := sha256.Sum256([]byte(codeVerifier))
		codeChallenge := base64.RawURLEncoding.EncodeToString(ch[:])
		authCode := "test-auth-code-revoked-hw"
		srv.oauthCodesMu.Lock()
		srv.oauthCodes[authCode] = &oauthAuthCode{
			ClientID:      "mcp-client",
			RedirectURI:   "http://127.0.0.1:9999/cb",
			CodeChallenge: codeChallenge,
			SubjectJWT:    userJWT,
			ActorPeerID:   actorPID,
			ExpiresAt:     time.Now().Add(5 * time.Minute),
		}
		srv.oauthCodesMu.Unlock()

		if err := srv.RevokeHWKey(ctx, hwHash, time.Now().Add(24*time.Hour)); err != nil {
			t.Fatal(err)
		}

		// /oauth/authorize MUST reject revoked actor_peer_id with 403.
		mux := http.NewServeMux()
		srv.RegisterRoutes(mux)
		authzURL := "/oauth/authorize?response_type=code&client_id=mcp-client&redirect_uri=" + url.QueryEscape("http://127.0.0.1:9999/cb") +
			"&code_challenge=" + codeChallenge + "&code_challenge_method=S256&actor_peer_id=" + actorPID.String()
		authzReq := httptest.NewRequest(http.MethodGet, authzURL, nil)
		authzReq.Header.Set("Authorization", "Bearer "+userJWT)
		authzRec := httptest.NewRecorder()
		mux.ServeHTTP(authzRec, authzReq)
		if authzRec.Code != http.StatusForbidden {
			t.Fatalf("/oauth/authorize with revoked actor HW key = %d (%s), want 403", authzRec.Code, authzRec.Body.String())
		}

		// /oauth/token MUST reject code redemption after actor HW key revocation with 403.
		form := url.Values{
			"grant_type":    {api.GrantTypeAuthorizationCode},
			"code":          {authCode},
			"redirect_uri":  {"http://127.0.0.1:9999/cb"},
			"client_id":     {"mcp-client"},
			"code_verifier": {codeVerifier},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		mux.ServeHTTP(tokRec, tokReq)
		if tokRec.Code != http.StatusForbidden {
			t.Fatalf("/oauth/token after actor HW key revocation = %d (%s), want 403", tokRec.Code, tokRec.Body.String())
		}
	})

	// 4. Bootstrap enrollment with a node:<peerID> custom role outside Tier-1 AllowedRoles routes to Tier-0.
	t.Run("bootstrap_node_binding_routes_to_tier0", func(t *testing.T) {
		_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := peer.IDFromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		bindings := []*api.PolicyBinding{
			{Role: "privileged-ops", Members: []string{"node:" + pid.String()}},
		}
		eff := bootstrapEffectiveRoles(pid.String(), api.RoleNode, bindings, SoftwareOnlyPosture(now))
		if len(eff) != 2 || eff[0] != api.RoleNode || eff[1] != "privileged-ops" {
			t.Fatalf("bootstrapEffectiveRoles = %v, want [%s privileged-ops]", eff, api.RoleNode)
		}
	})
}

func sha512Sum384(b []byte) [48]byte {
	return sha512.Sum384(b)
}

func BenchmarkRevokedHWKeyLookup100k(b *testing.B) {
	store := revocation.NewStore()
	now := time.Now()
	exp := now.Add(24 * time.Hour)
	var target [sha256.Size]byte
	for i := 0; i < 100000; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		h := sha256.Sum256(buf[:])
		store.RevokeHWKeyHash(h, exp, now)
		if i == 54321 {
			target = h
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !store.IsHWKeyRevoked(target, now) {
			b.Fatalf("expected target key to be revoked")
		}
	}
}
