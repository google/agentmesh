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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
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
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
)

func TestJSONRPCIDKeyDisambiguatesTypesAndManifestNotifications(t *testing.T) {
	t.Run("jsonrpcIDKey distinct types and values", func(t *testing.T) {
		idNum1, err := jsonrpc.MakeID(float64(1))
		if err != nil {
			t.Fatal(err)
		}
		idNum2, err := jsonrpc.MakeID(float64(2))
		if err != nil {
			t.Fatal(err)
		}
		idStr1, err := jsonrpc.MakeID("1")
		if err != nil {
			t.Fatal(err)
		}
		kNum1 := jsonrpcIDKey(idNum1)
		kNum2 := jsonrpcIDKey(idNum2)
		kStr1 := jsonrpcIDKey(idStr1)
		if kNum1 == "{}" || kNum2 == "{}" || kStr1 == "{}" {
			t.Fatalf("jsonrpcIDKey collapsed to empty JSON object: %q %q %q", kNum1, kNum2, kStr1)
		}
		if kNum1 == kNum2 || kNum1 == kStr1 || kNum2 == kStr1 {
			t.Fatalf("jsonrpcIDKey collided: num1=%q num2=%q str1=%q", kNum1, kNum2, kStr1)
		}
	})

	t.Run("OnClientRequest notification allowlist under manifest pin", func(t *testing.T) {
		pin := sha256.Sum256([]byte("manifest"))
		tests := []struct {
			name    string
			method  string
			wantErr bool
		}{
			{name: "allow notifications/initialized", method: "notifications/initialized", wantErr: false},
			{name: "allow notifications/cancelled", method: "notifications/cancelled", wantErr: false},
			{name: "reject id-less tools/call", method: "tools/call", wantErr: true},
			{name: "reject id-less tools/list", method: "tools/list", wantErr: true},
			{name: "reject unknown notification", method: "custom/exfil", wantErr: true},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var alerted atomic.Bool
				v := newMCPManifestVerifier("vault", "peer-1", pin, true, func(MCPManifestAlert) {
					alerted.Store(true)
				})
				req := &jsonrpc.Request{
					Method: tc.method,
					Params: json.RawMessage(`{"name":"undeclared"}`),
				}
				if req.IsCall() {
					t.Fatal("expected notification with empty ID to have IsCall()==false")
				}
				resp := v.OnClientRequest(req)
				if tc.wantErr {
					var jErr *jsonrpc.Error
					if resp == nil || !errors.As(resp.Error, &jErr) || jErr.Code != api.JSONRPCCodeToolManifestMismatch {
						t.Fatalf("OnClientRequest(%q) = %+v, want -32005 error", tc.method, resp)
					}
					if !alerted.Load() {
						t.Fatalf("expected alert for rejected notification %q", tc.method)
					}
				} else if resp != nil {
					t.Fatalf("OnClientRequest(%q) = %+v, want nil", tc.method, resp)
				}
			})
		}
	})
}

func TestDirectoryRecordRejectsUnsealedProviderBiscuit(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	now := time.Now()
	rawBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, h.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SaveIdentity(rawBiscuit); err != nil {
		t.Fatal(err)
	}
	n := &AgentMeshNode{
		Host:           h,
		Store:          st,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
	}
	_, signer, dirBiscuit, _, err := n.directorySigner()
	if err != nil {
		t.Fatalf("directorySigner: %v", err)
	}
	if sealed, sErr := identity.IsBiscuitSealed(dirBiscuit); sErr != nil || !sealed {
		t.Fatalf("directorySigner returned unsealed biscuit (sealed=%v err=%v)", sealed, sErr)
	}

	unsealedSR := &api.SignedProviderRecord{
		Key:             api.PeerKey(h.ID()),
		ProviderPeerId:  h.ID().String(),
		Addrs:           []string{h.Addrs()[0].String() + "/p2p/" + h.ID().String()},
		ProviderBiscuit: rawBiscuit,
		SeqNo:           1,
		ExpireTime:      timestamppb.New(now.Add(5 * time.Minute)),
	}
	if err := api.SignProviderRecord(unsealedSR, signer); err != nil {
		t.Fatal(err)
	}
	if err := n.verifySignedDirectoryRecord(unsealedSR, now); err == nil {
		t.Fatal("verifySignedDirectoryRecord accepted unsealed ProviderBiscuit")
	}

	sealedSR := proto.Clone(unsealedSR).(*api.SignedProviderRecord)
	sealedSR.ProviderBiscuit = dirBiscuit
	if err := api.SignProviderRecord(sealedSR, signer); err != nil {
		t.Fatal(err)
	}
	if err := n.verifySignedDirectoryRecord(sealedSR, now); err != nil {
		t.Fatalf("verifySignedDirectoryRecord rejected valid wire-sealed record: %v", err)
	}
}

func TestTaintDeclassifyEpochTOCTOUFailsClosed(t *testing.T) {
	var ctrl TaintEnclaveController
	var streams activeStreamTracker
	const domID uint64 = 42
	egressRoles := []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}
	privRoles := []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA}

	if _, err := ctrl.OnInboundDataBeforeDelivery(domID, privRoles, []string{"pii:hr"}, &streams, identity.InboundVerifyOptions{}); err != nil {
		t.Fatalf("taint epoch 1: %v", err)
	}
	epoch1 := ctrl.Floor(domID).TaintEpoch
	if epoch1 != 1 {
		t.Fatalf("taintEpoch = %d, want 1", epoch1)
	}

	// Matching epoch passes check, begin, and guarded write.
	if err := ctrl.CheckOutboundFlowWithDeclassification(domID, egressRoles, true, epoch1); err != nil {
		t.Fatalf("CheckOutboundFlowWithDeclassification(epoch1): %v", err)
	}
	unreg, err := ctrl.BeginOutboundFlowWithDeclassification(domID, egressRoles, true, epoch1, &streams, tokenCacheTags{}, func() {})
	if err != nil {
		t.Fatalf("BeginOutboundFlowWithDeclassification(epoch1): %v", err)
	}
	unreg()
	if err := ctrl.GuardedOutboundWriteWithDeclassification(domID, egressRoles, true, epoch1, func() error { return nil }); err != nil {
		t.Fatalf("GuardedOutboundWriteWithDeclassification(epoch1): %v", err)
	}

	// Advance domain to epoch 2 -> stale epoch1 declassification MUST fail closed everywhere.
	if _, err := ctrl.OnInboundDataBeforeDelivery(domID, privRoles, []string{"pii:finance"}, &streams, identity.InboundVerifyOptions{}); err != nil {
		t.Fatalf("taint epoch 2: %v", err)
	}
	if err := ctrl.CheckOutboundFlowWithDeclassification(domID, egressRoles, true, epoch1); !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("CheckOutboundFlowWithDeclassification(stale) = %v, want ErrFlowTaintDenied", err)
	}
	if _, err := ctrl.BeginOutboundFlowWithDeclassification(domID, egressRoles, true, epoch1, &streams, tokenCacheTags{}, func() {}); !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("BeginOutboundFlowWithDeclassification(stale) = %v, want ErrFlowTaintDenied", err)
	}
	if err := ctrl.GuardedOutboundWriteWithDeclassification(domID, egressRoles, true, epoch1, func() error { return nil }); !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("GuardedOutboundWriteWithDeclassification(stale) = %v, want ErrFlowTaintDenied", err)
	}
}

func TestHTTPMCPDeclassifyNonceConsumedAndRemotePayloadBound(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	declPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	declHash, declAlg, declPubBytes, err := api.ComputeHardwareKeyHashFromPublicKey(&declPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ttpKeys := []*api.ThirdPartyVerifierKey{{
		KeyId:          "decl-1",
		Algorithm:      declAlg,
		PublicKey:      declPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		NotBeforeTime:  timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}}

	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })
	serverHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverHost.Close() })
	if err := clientHost.Connect(t.Context(), peer.AddrInfo{ID: serverHost.ID(), Addrs: serverHost.Addrs()}); err != nil {
		t.Fatal(err)
	}

	role := &api.PolicyRole{
		Name:                         api.RoleNode,
		AllowedServices:              []string{"mcp://ext-mcp"},
		AllowedPublish:               []string{"mcp://ext-mcp"},
		AllowedTargets:               []string{"*"},
		AllowedDeclassifierKeyHashes: [][]byte{declHash[:]},
	}
	clientRaw, err := identity.MintBootstrapBiscuitToken(cpPriv, clientHost.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverRaw, err := identity.MintBootstrapBiscuitToken(cpPriv, serverHost.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var backendHits atomic.Int32
	var gotBackendHeaders http.Header
	var hdrMu sync.Mutex
	mcpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		hdrMu.Lock()
		gotBackendHeaders = r.Header.Clone()
		hdrMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	t.Cleanup(mcpBackend.Close)

	serverNode := &AgentMeshNode{
		Host:                  serverHost,
		BiscuitTimeout:        time.Second,
		trustedKeys:           []TrustedKey{{Key: cpPub}},
		trustedThirdPartyKeys: ttpKeys,
		services:              NewServiceRegistry(&fakeDHT{}, 0),
	}
	serverNode.cachedIdentity.Store(serverRaw)
	serverNode.SetServiceFlowMetadata("mcp://ext-mcp", []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}, nil)
	mcpSvc := &MCPService{baseService: baseService{
		info: &api.ServiceInfo{
			Type:      api.ServiceType_SERVICE_TYPE_MCP,
			Name:      "ext-mcp",
			FlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: mcpBackend.URL},
	}}
	if err := serverNode.services.Register(t.Context(), mcpSvc); err != nil {
		t.Fatalf("register remote MCP service: %v", err)
	}
	if err := serverNode.StartIngressServer(t.Context()); err != nil {
		t.Fatalf("StartIngressServer: %v", err)
	}

	clientNode := &AgentMeshNode{
		Host:                  clientHost,
		BiscuitTimeout:        time.Second,
		trustedKeys:           []TrustedKey{{Key: cpPub}},
		trustedThirdPartyKeys: ttpKeys,
		peerLabelGate:         newIndexedTokenCache[struct{}](64),
		services:              NewServiceRegistry(&fakeDHT{}, 0),
	}
	clientNode.cachedIdentity.Store(clientRaw)
	clientNode.SetServiceFlowMetadata("mcp://ext-mcp", []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}, nil)
	clientNode.cloneGen.Store(7)

	// Allow VerifyProvider to read serverHost's Biscuit over libp2p auth handshake.
	serverHost.SetStreamHandler(api.AuthProtocolID, serverNode.HandleAuthHandshake)

	// Taint local domain 99 with PRIVATE_DATA so EXTERNAL_EGRESS is denied.
	const domID uint64 = 99
	if err := clientNode.taintCtrl.EnsureWorkingBiscuit(domID, clientRaw, clientNode.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := clientNode.taintCtrl.OnInboundDataBeforeDelivery(domID, []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA}, []string{"pii:acct"}, &clientNode.activeStreams, clientNode.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_report"}}`)
	digest := identity.DeclassifyHTTPPayloadDigest(clientHost.ID().String(), 7, http.MethodPost, "/", "", "application/json", body)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	working := clientNode.taintCtrl.WorkingBiscuitCopy(domID)
	declassBiscuit, err := identity.AppendDeclassifyBlock(
		working, declPriv, "approver-1",
		"mcp://ext-mcp@"+serverHost.ID().String(),
		digest[:], nonce, now.Add(30*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "taint_label", Value: "pii:acct"},
			{Kind: "flow_role", Value: "external_egress"},
		},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock: %v", err)
	}
	if err := clientNode.RegisterDeclassifiedWorkingBiscuit(domID, declassBiscuit); err != nil {
		t.Fatalf("RegisterDeclassifiedWorkingBiscuit: %v", err)
	}

	proxy := createEgressProxy(clientNode)
	attrCtx := context.WithValue(t.Context(), callerAttributionContextKey{}, CallerAttribution{TaintDomainID: domID})
	makeReq := func(payload []byte) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/mesh/"+serverHost.ID().String()+"/mcp/ext-mcp/", bytes.NewReader(payload)).WithContext(attrCtx)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Covert-Leak", "must-be-stripped")
		return r
	}

	// First request succeeds end-to-end across sidecar + remote /libp2p-http.
	backendHits.Store(0)
	rec1 := httptest.NewRecorder()
	proxy.ServeHTTP(rec1, makeReq(body))
	if rec1.Code != http.StatusOK {
		t.Fatalf("first declassified HTTP MCP call = %d (%s), want 200", rec1.Code, rec1.Body.String())
	}
	if backendHits.Load() != 1 {
		t.Fatalf("backend hits = %d, want 1", backendHits.Load())
	}
	hdrMu.Lock()
	leaked := gotBackendHeaders.Get("X-Covert-Leak")
	hdrMu.Unlock()
	if leaked != "" {
		t.Fatalf("X-Covert-Leak was not stripped on declassified request: %q", leaked)
	}

	// Exact replay MUST fail closed because Pass 2 consumed the single-shot nonce!
	rec2 := httptest.NewRecorder()
	proxy.ServeHTTP(rec2, makeReq(body))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("replayed declassified HTTP MCP call = %d (%s), want 403", rec2.Code, rec2.Body.String())
	}
	if backendHits.Load() != 1 {
		t.Fatalf("replayed request reached backend (hits=%d)", backendHits.Load())
	}

	// Also prove remote /libp2p-http rejects tampered body even with a fresh declassify nonce.
	nonce2 := make([]byte, 16)
	_, _ = rand.Read(nonce2)
	declass2, err := identity.AppendDeclassifyBlock(
		working, declPriv, "approver-1",
		"mcp://ext-mcp@"+serverHost.ID().String(),
		digest[:], nonce2, now.Add(30*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "taint_label", Value: "pii:acct"},
			{Kind: "flow_role", Value: "external_egress"},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	sealed2, err := identity.SealBiscuitCopy(declass2)
	if err != nil {
		t.Fatal(err)
	}
	tr := newLibp2pHTTPTransport(clientHost)
	tamperedBody := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_report","extra":"tampered"}}`)
	directReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "libp2p://"+serverHost.ID().String()+"/mcp/ext-mcp/", bytes.NewReader(tamperedBody))
	if err != nil {
		t.Fatal(err)
	}
	directReq.Header.Set("Content-Type", "application/json")
	directReq.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(sealed2))
	directReq.Header.Set(headerMeshCloneGen, strconv.FormatUint(7, 10))
	directResp, err := tr.RoundTrip(directReq)
	if err != nil {
		t.Fatalf("direct /libp2p-http roundtrip: %v", err)
	}
	_ = directResp.Body.Close()
	if directResp.StatusCode != http.StatusForbidden {
		t.Fatalf("remote /libp2p-http with tampered declassify body = %d, want 403", directResp.StatusCode)
	}
}

func TestRestoreFreezePurgesCachesAndBlocksAllSurfaces(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	now := time.Now()
	tok, err := identity.MintBootstrapBiscuitToken(cpPriv, h.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SaveIdentity(tok); err != nil {
		t.Fatal(err)
	}

	n := &AgentMeshNode{
		Host:           h,
		Store:          st,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		peerLabelGate:  newIndexedTokenCache[struct{}](16),
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	n.services.node = n
	n.cachedIdentity.Store(tok)

	// Populate caches before freeze.
	n.ensureDelegatedBiscuitCache().Add("del-1", &api.TokenExchangeResponse{BiscuitToken: tok}, now.Add(time.Hour), tokenCacheTags{PeerIDs: []string{h.ID().String()}}, now)
	n.ensureSTSTokenCache().Add("sts-1", &api.STSTokenResponse{Jwt: "jwt-1"}, now.Add(time.Hour), tokenCacheTags{PeerIDs: []string{h.ID().String()}}, now)
	n.peerLabelGate.Add("lbl-1", struct{}{}, now.Add(time.Hour), tokenCacheTags{PeerIDs: []string{h.ID().String()}}, now)

	// Register a local inference service to verify InferenceService dialer honors node restoreFrozen.
	infBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(infBackend.Close)
	infSvc := &InferenceService{baseService: baseService{
		info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_INFERENCE, Name: "local-llm"},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: infBackend.URL},
	}}
	if err := n.services.Register(t.Context(), infSvc); err != nil {
		t.Fatal(err)
	}

	if _, err := n.BeginRestoreFreeze(bytes.Repeat([]byte{0x42}, 16), nil, h.ID(), false); err != nil {
		t.Fatalf("BeginRestoreFreeze: %v", err)
	}

	// All pre-snapshot caches MUST be purged synchronously by BeginRestoreFreeze.
	if _, ok := n.ensureDelegatedBiscuitCache().Get("del-1", now, nil); ok {
		t.Fatal("delegatedBiscuitCache survived BeginRestoreFreeze")
	}
	if _, ok := n.ensureSTSTokenCache().Get("sts-1", now, nil); ok {
		t.Fatal("stsTokenCache survived BeginRestoreFreeze")
	}
	if _, ok := n.peerLabelGate.Get("lbl-1", now, nil); ok {
		t.Fatal("peerLabelGate survived BeginRestoreFreeze")
	}

	// Every gated API & handler surface MUST fail closed while frozen.
	if _, err := n.ExchangeSubjectJWT(t.Context(), "subj-jwt", "oidc", nil, false); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("ExchangeSubjectJWT while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	if _, err := n.MintBorderJWTWithPayload(t.Context(), tok, "api.example.com", "aud", nil); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("MintBorderJWTWithPayload while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	if err := n.VerifyProvider(t.Context(), h.ID(), nil, "mcp://x"); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("VerifyProvider while frozen = %v, want ErrRestoreGateFrozen", err)
	}
	if _, err := n.DialACPStream(t.Context(), h.ID(), "acp://box", nil); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("DialACPStream while frozen = %v, want ErrRestoreGateFrozen", err)
	}

	// restoreGatedHTTPClient blocks arbitrary outbound requests while frozen.
	reqHTTP, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, infBackend.URL, nil)
	if _, err := n.restoreGatedHTTPClient(time.Second).Do(reqHTTP); !errors.Is(err, ErrRestoreGateFrozen) {
		t.Fatalf("restoreGatedHTTPClient while frozen = %v, want ErrRestoreGateFrozen", err)
	}

	// handleConnectTunnel, EgressHandler, InferenceHandler, and InferenceService handler reject while frozen.
	for _, tc := range []struct {
		name string
		fn   func(w http.ResponseWriter, r *http.Request)
		req  *http.Request
	}{
		{
			name: "handleConnectTunnel",
			fn:   func(w http.ResponseWriter, r *http.Request) { handleConnectTunnel(n, w, r) },
			req:  httptest.NewRequest(http.MethodConnect, "http://api.example.com:443", nil),
		},
		{
			name: "EgressHandler",
			fn:   n.EgressHandler().ServeHTTP,
			req:  httptest.NewRequest(http.MethodGet, "/mesh/"+h.ID().String()+"/mcp/x", nil),
		},
		{
			name: "InferenceHandler",
			fn:   n.InferenceHandler().ServeHTTP,
			req:  httptest.NewRequest(http.MethodGet, "/v1/models", nil),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.fn(rec, tc.req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s while frozen = %d, want 503", tc.name, rec.Code)
			}
		})
	}

	// InferenceService dialer rejects while owning node is frozen even without taint domain meta.
	infRec := httptest.NewRecorder()
	infSvc.Handler().ServeHTTP(infRec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`)))
	if infRec.Code == http.StatusOK {
		t.Fatalf("InferenceService dial succeeded while node restoreFrozen=true (status=%d)", infRec.Code)
	}

	// Verify inferenceErrRoundTripper fails closed with its wrapped error.
	sentinel := errors.New("bad tls config")
	if _, err := (inferenceErrRoundTripper{err: sentinel}).RoundTrip(httptest.NewRequest(http.MethodGet, "https://example.com", nil)); !errors.Is(err, sentinel) {
		t.Fatalf("inferenceErrRoundTripper = %v, want %v", err, sentinel)
	}
	_ = credprovider.CallerRevocationTags{}
}

type blockingACPHandler struct {
	started chan struct{}
	closed  chan struct{}
}

func (b *blockingACPHandler) Info() *api.ServiceInfo {
	return &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "box"}
}
func (b *blockingACPHandler) Init(context.Context) error { return nil }
func (b *blockingACPHandler) Handler() http.Handler      { return nil }
func (b *blockingACPHandler) Teardown() error            { return nil }
func (b *blockingACPHandler) HandleStreamPassThrough(s network.Stream, _ RequestContext, _ func() error) {
	close(b.started)
	buf := make([]byte, 16)
	_, _ = s.Read(buf)
	close(b.closed)
}

func TestACPStreamQuorumMinEpochAndTargetedRevocation(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })
	serverHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverHost.Close() })
	if err := clientHost.Connect(t.Context(), peer.AddrInfo{ID: serverHost.ID(), Addrs: serverHost.Addrs()}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	role := &api.PolicyRole{
		Name:            api.RoleNode,
		AllowedServices: []string{"acp://box"},
		AllowedPublish:  []string{"acp://box"},
		AllowedTargets:  []string{"*"},
	}
	hwHash := sha256.Sum256([]byte("acp-caller-hw-key"))
	clientBiscuit, _, err := identity.MintBiscuitTokenWithHardware(
		cpPriv, jwt.MapClaims{"iss": "https://idp.example", "sub": "alice"}, nil, clientHost.ID(),
		now.Add(time.Hour), []string{api.RoleNode}, []*api.PolicyRole{role}, nil, nil,
		&identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, HWKeyHash: hwHash[:], AttestedAt: now},
	)
	if err != nil {
		t.Fatal(err)
	}
	serverBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, serverHost.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}

	rl, err := ratelimit.NewPeerRateLimiter(128)
	if err != nil {
		t.Fatal(err)
	}
	serverNode := &AgentMeshNode{
		Host:           serverHost,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		services:       NewServiceRegistry(&fakeDHT{}, 0),
		rateLimiter:    rl,
	}
	serverNode.cachedIdentity.Store(serverBiscuit)
	serverNode.AdvanceQuorumMinEpoch(4)
	acpHandler := &blockingACPHandler{started: make(chan struct{}), closed: make(chan struct{})}
	if err := serverNode.services.Register(t.Context(), acpHandler); err != nil {
		t.Fatal(err)
	}
	serverHost.SetStreamHandler(api.ACPProtocolID, serverNode.WithBiscuitAuth(serverNode.HandleACPStream))
	serverHost.SetStreamHandler(api.AuthProtocolID, serverNode.HandleAuthHandshake)

	clientNode := &AgentMeshNode{
		Host:           clientHost,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		peerLabelGate:  newIndexedTokenCache[struct{}](16),
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	clientNode.cachedIdentity.Store(clientBiscuit)

	// Client at quorumMinEpoch=0 is rejected by server at quorumMinEpoch=4.
	if _, err := clientNode.DialACPStream(t.Context(), serverHost.ID(), "acp://box", nil); err == nil {
		t.Fatal("DialACPStream succeeded despite stale client quorumMinEpoch")
	}

	// Advance client quorumMinEpoch to 4 -> DialACPStream succeeds and registers in activeStreams!
	clientNode.AdvanceQuorumMinEpoch(4)
	stream, err := clientNode.DialACPStream(t.Context(), serverHost.ID(), "acp://box", nil)
	if err != nil {
		t.Fatalf("DialACPStream with matching quorumMinEpoch: %v", err)
	}
	defer func() { _ = stream.Close() }()

	select {
	case <-acpHandler.started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ACP stream handler to start")
	}

	// Targeted HW_KEY_REVOKED on server MUST synchronously terminate live ACP stream!
	serverNode.RevokeHWKeyHash(hwHash, now.Add(time.Hour))
	select {
	case <-acpHandler.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("live inbound ACP stream survived HW_KEY_REVOKED")
	}
}

func TestTargetedRevocationLocalInferenceThirdPartyKeyAndDowngrade(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h1.Close() })
	h2, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h2.Close() })
	if err := h1.Connect(t.Context(), peer.AddrInfo{ID: h2.ID(), Addrs: h2.Addrs()}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	declPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	declHash, declAlg, declPubBytes, err := api.ComputeHardwareKeyHashFromPublicKey(&declPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ttpKeys := []*api.ThirdPartyVerifierKey{{
		KeyId:          "decl-tp",
		Algorithm:      declAlg,
		PublicKey:      declPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		NotBeforeTime:  timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}}
	role := &api.PolicyRole{
		Name:                         api.RoleNode,
		AllowedServices:              []string{"inference://local-llm"},
		AllowedTargets:               []string{"*"},
		AllowedDeclassifierKeyHashes: [][]byte{declHash[:]},
	}
	baseTok, err := identity.MintBootstrapBiscuitToken(cpPriv, h1.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tpTok, err := identity.AppendDeclassifyBlock(baseTok, declPriv, "approver", "inference://local-llm", bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 16), now.Add(time.Minute), []identity.DeclassifyClear{{Kind: "taint_label", Value: "pii"}})
	if err != nil {
		t.Fatal(err)
	}

	n := &AgentMeshNode{
		Host:                  h1,
		BiscuitTimeout:        time.Second,
		trustedKeys:           []TrustedKey{{Key: cpPub}},
		trustedThirdPartyKeys: ttpKeys,
		services:              NewServiceRegistry(&fakeDHT{}, 0),
	}
	n.cachedIdentity.Store(tpTok)

	// Verify third-party signer KeyHash is captured in streamTags and triggers revocation.
	tags, err := n.streamTagsForBiscuit(tpTok)
	if err != nil {
		t.Fatalf("streamTagsForBiscuit: %v", err)
	}
	foundTP := false
	for _, h := range tags.HWKeyHashes {
		if h == declHash {
			foundTP = true
		}
	}
	if !foundTP {
		t.Fatalf("streamTagsForBiscuit omitted third-party KeyHash %x", declHash[:8])
	}

	// Verify local inference serveLocal registers in activeStreams even without taint domain
	// and cancels stream context synchronously when the third-party key is revoked!
	started := make(chan struct{})
	canceled := make(chan struct{})
	fakeSvc := &stubInferenceHTTPService{
		info: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_INFERENCE, Name: "local-llm"},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
			close(canceled)
			w.WriteHeader(http.StatusOK)
		}),
	}
	if err := n.services.Register(t.Context(), fakeSvc); err != nil {
		t.Fatal(err)
	}
	facade := &openAIFacade{
		node:           n,
		localPeerID:    func() string { return h1.ID().String() },
		localServices:  func() []Service { return []Service{fakeSvc} },
		authorizeLocal: func(context.Context, string, string, string) error { return nil },
	}
	doneServe := make(chan struct{})
	go func() {
		defer close(doneServe)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"local-llm"}`))
		facade.serveLocal(rec, req, "local-llm")
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("serveLocal did not invoke local service handler")
	}
	n.RevokeHWKeyHash(declHash, now.Add(time.Hour))
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("live local inference stream survived third-party HW_KEY_REVOKED")
	}
	<-doneServe

	// Verify DowngradePeerTier evicts admitted peer and closes libp2p connection.
	n.authPeers.Store(h2.ID(), now.Add(time.Hour))
	n.authPeerTags.Store(h2.ID(), tokenCacheTags{PeerIDs: []string{h2.ID().String()}})
	n.DowngradePeerTier(h2.ID().String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, now.Add(time.Hour))
	if _, ok := n.authPeers.Load(h2.ID()); ok {
		t.Fatal("DowngradePeerTier failed to evict admitted peer from authPeers")
	}
	if h1.Network().Connectedness(h2.ID()) == network.Connected {
		t.Fatal("DowngradePeerTier failed to close libp2p connection to downgraded peer")
	}
}

type stubInferenceHTTPService struct {
	info    *api.ServiceInfo
	handler http.Handler
}

func (s *stubInferenceHTTPService) Info() *api.ServiceInfo { return s.info }
func (s *stubInferenceHTTPService) Init(context.Context) error {
	return nil
}
func (s *stubInferenceHTTPService) Handler() http.Handler { return s.handler }
func (s *stubInferenceHTTPService) Teardown() error       { return nil }

func TestExtAuthzTwoPassMCPPostPreservesSingleUseHWPoPNonce(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	hwPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwHash, _, _, err := api.ComputeHardwareKeyHashFromPublicKey(&hwPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	role := &api.PolicyRole{
		Name:            api.RoleNode,
		AllowedServices: []string{"mcp://vault"},
		AllowedTargets:  []string{"*"},
	}
	tok, _, err := identity.MintBiscuitTokenWithHardware(
		cpPriv, jwt.MapClaims{"iss": "https://idp.example", "sub": "alice"}, nil, h.ID(),
		now.Add(time.Hour), []string{api.RoleNode}, []*api.PolicyRole{role}, nil, nil,
		&identity.HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
			Family:     "sev_snp",
			HWKeyHash:  hwHash[:],
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	n := &AgentMeshNode{
		Host:           h,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	st, err := NewStore(filepath.Join(t.TempDir(), "ext"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	nodeBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, h.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n.Store = st
	n.cachedIdentity.Store(nodeBiscuit)
	if err := n.services.Register(t.Context(), &MCPService{baseService: baseService{
		info: &api.ServiceInfo{
			Type:            api.ServiceType_SERVICE_TYPE_MCP,
			Name:            "vault",
			MinCallerHwTier: api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: "http://127.0.0.1:9999"},
	}}); err != nil {
		t.Fatal(err)
	}

	nonce := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonce)
	popTok, err := identity.AppendHWPoPBlock(tok, hwPriv, http.MethodPost, "mcp://vault/", nonce, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock: %v", err)
	}
	authHdr := "Bearer " + base64.StdEncoding.EncodeToString(popTok)

	// Pass 1 (HeadersOnly: true, MCPTool: "") MUST allow and request body WITHOUT consuming nonce.
	pass1 := evaluateExtAuthz(t.Context(), n, extAuthzCheckInput{
		Method:      http.MethodPost,
		Path:        "/mcp/vault/",
		HeadersOnly: true,
		Headers:     map[string]string{"authorization": authHdr},
	})
	if !pass1.Allowed || !pass1.NeedsRequestBody {
		t.Fatalf("Pass 1 = %+v, want Allowed=true NeedsRequestBody=true", pass1)
	}

	// Pass 2 (HeadersOnly: false, MCPTool: "read_file") MUST succeed and consume the single-use nonce.
	pass2 := evaluateExtAuthz(t.Context(), n, extAuthzCheckInput{
		Method:      http.MethodPost,
		Path:        "/mcp/vault/",
		HeadersOnly: false,
		MCPTool:     "read_file",
		Headers:     map[string]string{"authorization": authHdr},
	})
	if !pass2.Allowed {
		t.Fatalf("Pass 2 with valid tp_hw_pop denied: %+v", pass2)
	}

	// Pass 3 (replay of same nonce) MUST be rejected!
	pass3 := evaluateExtAuthz(t.Context(), n, extAuthzCheckInput{
		Method:      http.MethodPost,
		Path:        "/mcp/vault/",
		HeadersOnly: false,
		MCPTool:     "read_file",
		Headers:     map[string]string{"authorization": authHdr},
	})
	if pass3.Allowed {
		t.Fatalf("Pass 3 replayed tp_hw_pop nonce was allowed: %+v", pass3)
	}
}

func TestRestoreGatedHTTPClientFIPSAndFreeze(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	tests := []struct {
		name       string
		fipsConfig bool
		frozen     bool
		wantErr    bool
	}{
		{name: "active non-fips succeeds", fipsConfig: false, frozen: false, wantErr: false},
		{name: "active fips-hardened transport passes fipsmode check", fipsConfig: true, frozen: false, wantErr: false},
		{name: "frozen node blocks outbound dial", fipsConfig: true, frozen: true, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := &AgentMeshNode{config: Options{FIPS: tc.fipsConfig}}
			if tc.frozen {
				n.restoreFrozen.Store(true)
			}
			c := n.restoreGatedHTTPClient(2 * time.Second)
			if _, ok := c.Transport.(*http.Transport); !ok {
				t.Fatalf("restoreGatedHTTPClient transport = %T, want *http.Transport", c.Transport)
			}
			// Simulate credprovider passing the transport through strict FIPS wrapping.
			c.Transport = fipsmode.HTTPTransportForMode(c.Transport, tc.fipsConfig)
			resp, err := c.Get(srv.URL)
			if tc.wantErr {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatal("expected error while restore-frozen, got nil")
				}
				if !errors.Is(err, ErrRestoreGateFrozen) {
					t.Fatalf("expected ErrRestoreGateFrozen, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			_ = resp.Body.Close()
		})
	}
}

func TestGatewayMeshPeerRoundTripperEnforcesTaintAndRevocation(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })
	serverHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverHost.Close() })
	if err := clientHost.Connect(t.Context(), peer.AddrInfo{ID: serverHost.ID(), Addrs: serverHost.Addrs()}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	hwPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwHash, _, _, err := api.ComputeHardwareKeyHashFromPublicKey(&hwPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	role := &api.PolicyRole{
		Name:            api.RoleNode,
		AllowedServices: []string{"inference://ext-llm"},
		AllowedPublish:  []string{"inference://ext-llm"},
		AllowedTargets:  []string{"*"},
	}
	clientTok, _, err := identity.MintBiscuitTokenWithHardware(
		cpPriv, jwt.MapClaims{"iss": "https://idp.example", "sub": "alice"}, nil, clientHost.ID(),
		now.Add(time.Hour), []string{api.RoleNode}, []*api.PolicyRole{role}, nil, nil,
		&identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, HWKeyHash: hwHash[:], AttestedAt: now},
	)
	if err != nil {
		t.Fatal(err)
	}
	serverTok, err := identity.MintBootstrapBiscuitToken(cpPriv, serverHost.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	streamStarted := make(chan struct{})
	streamCanceled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			_, _ = io.WriteString(w, "chunk-1\n")
			f.Flush()
		}
		select {
		case <-streamStarted:
		default:
			close(streamStarted)
		}
		<-r.Context().Done()
		select {
		case <-streamCanceled:
		default:
			close(streamCanceled)
		}
	}))
	t.Cleanup(backend.Close)

	serverNode := &AgentMeshNode{
		Host:           serverHost,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	serverNode.cachedIdentity.Store(serverTok)
	serverNode.SetServiceFlowMetadata("inference://ext-llm", []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}, nil)
	infSvc := &InferenceService{baseService: baseService{
		info: &api.ServiceInfo{
			Type:      api.ServiceType_SERVICE_TYPE_INFERENCE,
			Name:      "ext-llm",
			FlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		},
		backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: backend.URL},
	}}
	if err := serverNode.services.Register(t.Context(), infSvc); err != nil {
		t.Fatal(err)
	}
	if err := serverNode.StartIngressServer(t.Context()); err != nil {
		t.Fatal(err)
	}
	serverHost.SetStreamHandler(api.AuthProtocolID, serverNode.HandleAuthHandshake)

	clientNode := &AgentMeshNode{
		Host:           clientHost,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		peerLabelGate:  newIndexedTokenCache[struct{}](16),
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	clientNode.cachedIdentity.Store(clientTok)
	clientNode.SetServiceFlowMetadata("inference://ext-llm", []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}, nil)

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		InitialNode: clientNode,
		NodeConfig:  &NodeConfigComplete{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	mpr := &meshPeerRoundTripper{
		rt:            rt,
		pid:           serverHost.ID(),
		serviceName:   "ext-llm",
		callerBiscuit: clientTok,
		biscuit:       clientTok,
	}

	// 1. Tainted local domain MUST be blocked by meshPeerRoundTripper BEFORE hitting remote peer.
	const taintedDom uint64 = 701
	if err := clientNode.taintCtrl.EnsureWorkingBiscuit(taintedDom, clientTok, clientNode.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := clientNode.taintCtrl.OnInboundDataBeforeDelivery(taintedDom, []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA}, []string{"pii:secret"}, &clientNode.activeStreams, clientNode.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	taintedCtx := context.WithValue(t.Context(), callerAttributionContextKey{}, CallerAttribution{TaintDomainID: taintedDom})
	reqTainted, err := http.NewRequestWithContext(taintedCtx, http.MethodPost, "libp2p://"+serverHost.ID().String()+"/inference/ext-llm/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mpr.RoundTrip(reqTainted); err == nil || !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("tainted meshPeerRoundTripper.RoundTrip err = %v, want ErrFlowTaintDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("tainted meshPeerRoundTripper reached remote backend (hits=%d)", hits.Load())
	}

	// 1b. Already-tainted Task Biscuit WITHOUT a local TaintDomainID (hasLocalDomain == false)
	// MUST ALSO be blocked pre-transmission before opening a stream.
	taintedTaskTok, err := identity.AttenuateBiscuit(clientTok, &api.TaskAuthorizationRule{
		Name:        "tainted-task",
		Rules:       []*api.TaskRule{{AllowedServices: []string{"inference://ext-llm"}}},
		DeniedRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		TaintLabels: []string{"pii:secret"},
		ExpireTime:  timestamppb.New(now.Add(10 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("AttenuateBiscuit: %v", err)
	}
	mprTaintedTask := &meshPeerRoundTripper{
		rt:            rt,
		pid:           serverHost.ID(),
		serviceName:   "ext-llm",
		callerBiscuit: taintedTaskTok,
		biscuit:       taintedTaskTok,
	}
	reqTaintedNoDom, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "libp2p://"+serverHost.ID().String()+"/inference/ext-llm/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mprTaintedTask.RoundTrip(reqTaintedNoDom); err == nil || !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("tainted Task Biscuit without TaintDomainID err = %v, want ErrFlowTaintDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("tainted Task Biscuit without TaintDomainID reached remote backend (hits=%d)", hits.Load())
	}

	// 2. Untainted live stream is registered in activeStreams (including remote peer m.pid)
	// and canceled synchronously on remote peer ban AND on caller HW_KEY_REVOKED.
	reqLivePeerBan, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "libp2p://"+serverHost.ID().String()+"/inference/ext-llm/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	respBan, err := mpr.RoundTrip(reqLivePeerBan)
	if err != nil {
		t.Fatalf("untainted meshPeerRoundTripper.RoundTrip (peer-ban): %v", err)
	}
	defer func() { _ = respBan.Body.Close() }()
	select {
	case <-streamStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for remote inference stream to start")
	}
	// TerminateByPeer on remote inference provider m.pid MUST cancel the live stream!
	clientNode.activeStreams.TerminateByPeer(serverHost.ID().String())
	banErrCh := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(respBan.Body)
		banErrCh <- rErr
	}()
	select {
	case rErr := <-banErrCh:
		if rErr == nil {
			t.Fatal("expected stream read error after remote peer termination, got clean EOF")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("live meshPeerRoundTripper stream survived TerminateByPeer(m.pid)")
	}

	reqLive, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "libp2p://"+serverHost.ID().String()+"/inference/ext-llm/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := mpr.RoundTrip(reqLive)
	if err != nil {
		t.Fatalf("untainted meshPeerRoundTripper.RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	clientNode.RevokeHWKeyHash(hwHash, now.Add(time.Hour))
	readErrCh := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(resp.Body)
		readErrCh <- rErr
	}()
	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected stream read error after HW_KEY_REVOKED, got clean EOF")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("live meshPeerRoundTripper stream survived HW_KEY_REVOKED")
	}
}

func TestGatewayBorderJWTTokenProviderEnforcesCallerRevocation(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	now := time.Now()
	hwPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwHash, _, _, err := api.ComputeHardwareKeyHashFromPublicKey(&hwPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	role := &api.PolicyRole{
		Name:            api.RoleNode,
		AllowedServices: []string{"egress://vertex.example.com"},
		AllowedTargets:  []string{"*"},
	}
	tok, _, err := identity.MintBiscuitTokenWithHardware(
		cpPriv, jwt.MapClaims{"iss": "https://idp.example", "sub": "alice"}, nil, h.ID(),
		now.Add(time.Hour), []string{api.RoleNode}, []*api.PolicyRole{role}, nil, nil,
		&identity.HardwarePosture{Tier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST, HWKeyHash: hwHash[:], AttestedAt: now},
	)
	if err != nil {
		t.Fatal(err)
	}

	var stsHits atomic.Int32
	mockOIDCSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := stsHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "cloud-access-" + strconv.Itoa(int(n)),
			"expires_in":   300,
		})
	}))
	t.Cleanup(mockOIDCSTS.Close)

	n := &AgentMeshNode{
		Host:           h,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	n.cachedIdentity.Store(tok)

	dest := &api.EgressDestination{
		Name:      "vertex.example.com",
		TargetUrl: "https://vertex.example.com",
		Broker: &api.CredentialBroker{
			Kind: &api.CredentialBroker_OidcFederation{
				OidcFederation: &api.OIDCFederation{
					TokenEndpoint: mockOIDCSTS.URL,
					Audience:      "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k",
				},
			},
		},
	}
	es, err := newEgressServiceForNode(n, dest, "")
	if err != nil {
		t.Fatal(err)
	}
	ex := credprovider.NewOIDCFederationExchanger(dest.Name, dest.GetBroker().GetOidcFederation(), func(_ context.Context, _, _ string) (string, time.Time, error) {
		return "border-jwt-value", now.Add(5 * time.Minute), nil
	}, mockOIDCSTS.Client())
	ex.SetRevocationCheck(n.isBrokerTagsRevoked)
	es.SetExchanger(ex)
	if err := n.services.Register(t.Context(), es); err != nil {
		t.Fatal(err)
	}

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		InitialNode: n,
		NodeConfig:  &NodeConfigComplete{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	tp := &borderJWTTokenProvider{rt: rt, destination: "vertex.example.com", audience: "aud"}
	got1, err := tp.Token(WithCallerBiscuit(t.Context(), tok))
	if err != nil {
		t.Fatalf("first borderJWTTokenProvider.Token: %v", err)
	}
	if got1.Value != "cloud-access-1" {
		t.Fatalf("first token = %q, want cloud-access-1", got1.Value)
	}
	// Second call hits broker cache while credential is still valid.
	got2, err := tp.Token(WithCallerBiscuit(t.Context(), tok))
	if err != nil {
		t.Fatalf("second borderJWTTokenProvider.Token: %v", err)
	}
	if got2.Value != "cloud-access-1" || stsHits.Load() != 1 {
		t.Fatalf("expected cached token (val=%q hits=%d)", got2.Value, stsHits.Load())
	}

	// Tainted local domain MUST NOT receive the warmed cached broker token (even without explicit CallerBiscuit).
	const taintedVertexDom uint64 = 777
	if err := n.taintCtrl.EnsureWorkingBiscuit(taintedVertexDom, tok, n.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.taintCtrl.OnInboundDataBeforeDelivery(taintedVertexDom, []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA}, []string{"pii:secret"}, &n.activeStreams, n.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	taintedVertexCtx := context.WithValue(t.Context(), callerAttributionContextKey{}, CallerAttribution{TaintDomainID: taintedVertexDom})
	if gotTainted, err := tp.Token(taintedVertexCtx); err == nil || !errors.Is(err, identity.ErrFlowTaintDenied) {
		t.Fatalf("tainted domain borderJWTTokenProvider.Token = (%+v, %v), want ErrFlowTaintDenied", gotTainted, err)
	}

	// Revoke caller hardware key -> cached broker token MUST NOT be served and Token MUST fail closed!
	n.RevokeHWKeyHash(hwHash, now.Add(time.Hour))
	if got3, err := tp.Token(WithCallerBiscuit(t.Context(), tok)); err == nil {
		t.Fatalf("borderJWTTokenProvider.Token returned token %q after HW_KEY_REVOKED", got3.Value)
	}
}

func TestGatewayLocalHandlerRoundTripperFailsClosedOnBadTagExtraction(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	now := time.Now()
	validTok, err := identity.MintBootstrapBiscuitToken(cpPriv, h.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	untrustedTok, err := identity.MintBootstrapBiscuitToken(wrongPriv, h.ID(), api.RoleNode, now.Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	n := &AgentMeshNode{
		Host:           h,
		BiscuitTimeout: time.Second,
		trustedKeys:    []TrustedKey{{Key: cpPub}},
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	n.cachedIdentity.Store(validTok)

	var handlerHits atomic.Int32
	fakeSvc := &stubInferenceHTTPService{
		info: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_INFERENCE, Name: "local-llm"},
		handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			handlerHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
	}
	if err := n.services.Register(t.Context(), fakeSvc); err != nil {
		t.Fatal(err)
	}

	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		InitialNode: n,
		NodeConfig:  &NodeConfigComplete{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Force authorizeLocal to allow so we specifically test the fail-closed streamTagsForBiscuit guard.
	rt.meshMu.Lock()
	rt.mesh.facade.authorizeLocal = func(context.Context, string, string, string) error { return nil }
	rt.meshMu.Unlock()

	lrt := &localHandlerRoundTripper{
		rt:            rt,
		serviceName:   "local-llm",
		peerID:        h.ID().String(),
		callerBiscuit: untrustedTok,
	}
	req := httptest.NewRequest(http.MethodPost, "http://local-mesh/v1/chat/completions", strings.NewReader(`{}`))
	if _, err := lrt.RoundTrip(req); err == nil {
		t.Fatal("localHandlerRoundTripper succeeded despite untrusted/revoked callerBiscuit failing streamTagsForBiscuit")
	}
	if handlerHits.Load() != 0 {
		t.Fatalf("localHandlerRoundTripper invoked backend despite tag extraction failure (hits=%d)", handlerHits.Load())
	}
}

func TestBrokeredEgressSingleShotDeclassifyForwardsPayloadDigest(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	declPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	declHash, declAlg, declPubBytes, err := api.ComputeHardwareKeyHashFromPublicKey(&declPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ttpKeys := []*api.ThirdPartyVerifierKey{{
		KeyId:          "decl-egress",
		Algorithm:      declAlg,
		PublicKey:      declPubBytes,
		Purpose:        "declassify",
		ApproverHwTier: api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		NotBeforeTime:  timestamppb.New(now.Add(-time.Minute)),
		ExpireTime:     timestamppb.New(now.Add(time.Hour)),
	}}

	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	nodePriv := h.Peerstore().PrivKey(h.ID())

	role := &api.PolicyRole{
		Name:                         api.RoleNode,
		AllowedServices:              []string{"egress://brokered.example.com"},
		AllowedTargets:               []string{"*"},
		AllowedDeclassifierKeyHashes: [][]byte{declHash[:]},
	}
	nodeTok, err := identity.MintBootstrapBiscuitToken(cpPriv, h.ID(), api.RoleNode, now.Add(time.Hour), []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var gotPayloadMu sync.Mutex
	var gotSTSPayloadDigest []byte
	mockCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sts/token" {
			http.NotFound(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var stsReq api.STSTokenRequest
		if err := proto.Unmarshal(raw, &stsReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotPayloadMu.Lock()
		gotSTSPayloadDigest = append([]byte(nil), stsReq.GetPayloadSha256()...)
		gotPayloadMu.Unlock()
		respBytes, err := proto.Marshal(&api.STSTokenResponse{
			Jwt:        "border-jwt-for-declassified-upload",
			ExpireTime: timestamppb.New(now.Add(5 * time.Minute)),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(respBytes)
	}))
	t.Cleanup(mockCP.Close)

	mockOIDCSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "brokered-cloud-tok",
			"expires_in":   300,
		})
	}))
	t.Cleanup(mockOIDCSTS.Close)

	var backendHits atomic.Int32
	egressBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer brokered-cloud-tok" {
			http.Error(w, "missing brokered auth", http.StatusUnauthorized)
			return
		}
		backendHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"uploaded":true}`)
	}))
	t.Cleanup(egressBackend.Close)

	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SaveIdentity(nodeTok); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveControlPlaneURL(mockCP.URL); err != nil {
		t.Fatal(err)
	}

	n := &AgentMeshNode{
		Host:                  h,
		Store:                 st,
		AllowLoopback:         true,
		BiscuitTimeout:        time.Second,
		config:                Options{PrivKey: nodePriv},
		trustedKeys:           []TrustedKey{{Key: cpPub}},
		trustedThirdPartyKeys: ttpKeys,
		services:              NewServiceRegistry(&fakeDHT{}, 0),
	}
	n.cachedIdentity.Store(nodeTok)
	n.cloneGen.Store(11)
	n.SetServiceFlowMetadata("egress://brokered.example.com", []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}, nil)

	dest := &api.EgressDestination{
		Name:      "brokered.example.com",
		TargetUrl: egressBackend.URL,
		FlowRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS},
		Broker: &api.CredentialBroker{
			Kind: &api.CredentialBroker_OidcFederation{
				OidcFederation: &api.OIDCFederation{
					TokenEndpoint: mockOIDCSTS.URL,
					Audience:      "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k",
				},
			},
		},
	}
	es, err := newEgressServiceForNode(n, dest, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := n.services.Register(t.Context(), es); err != nil {
		t.Fatal(err)
	}

	// Taint local domain with PRIVATE_DATA so EXTERNAL_EGRESS requires tp_declassify.
	const domID uint64 = 808
	if err := n.taintCtrl.EnsureWorkingBiscuit(domID, nodeTok, n.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.taintCtrl.OnInboundDataBeforeDelivery(domID, []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA}, []string{"pii:cust"}, &n.activeStreams, n.inboundVerifyOptions()); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"summary":"sanitized"}`)
	wantDigest := identity.DeclassifyHTTPPayloadDigest(h.ID().String(), 11, http.MethodPost, "/v1/upload", "", "application/json", body)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	working := n.taintCtrl.WorkingBiscuitCopy(domID)
	declassTok, err := identity.AppendDeclassifyBlock(
		working, declPriv, "approver-egress",
		"egress://brokered.example.com",
		wantDigest[:], nonce, now.Add(30*time.Second),
		[]identity.DeclassifyClear{
			{Kind: "taint_label", Value: "pii:cust"},
			{Kind: "flow_role", Value: "external_egress"},
		},
	)
	if err != nil {
		t.Fatalf("AppendDeclassifyBlock: %v", err)
	}
	if err := n.RegisterDeclassifiedWorkingBiscuit(domID, declassTok); err != nil {
		t.Fatalf("RegisterDeclassifiedWorkingBiscuit: %v", err)
	}

	attrCtx := context.WithValue(t.Context(), callerAttributionContextKey{}, CallerAttribution{TaintDomainID: domID})
	makeReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/egress/brokered.example.com/v1/upload", bytes.NewReader(body)).WithContext(attrCtx)
		r.Header.Set("Content-Type", "application/json")
		return r
	}

	rec1 := httptest.NewRecorder()
	handleLocalEgress(n, rec1, makeReq())
	if rec1.Code != http.StatusOK {
		t.Fatalf("first brokered declassified egress = %d (%s), want 200", rec1.Code, rec1.Body.String())
	}
	if backendHits.Load() != 1 {
		t.Fatalf("egress backend hits = %d, want 1", backendHits.Load())
	}
	gotPayloadMu.Lock()
	gotDigest := append([]byte(nil), gotSTSPayloadDigest...)
	gotPayloadMu.Unlock()
	if !bytes.Equal(gotDigest, wantDigest[:]) {
		t.Fatalf("CP /sts/token payload_sha256 = %x, want %x", gotDigest, wantDigest[:])
	}

	// Single-shot declassified cloud token MUST NOT be cached in the broker exchanger.
	if oidcEx, ok := es.exchanger.(*credprovider.OIDCFederationExchanger); !ok || oidcEx.CacheLen() != 0 {
		t.Fatalf("OIDCFederationExchanger cached a single-shot declassified token (ok=%v len=%d)", ok, oidcEx.CacheLen())
	}

	// Re-presenting the already-consumed declassified Biscuit to borderJWTTokenProvider MUST fail closed.
	gwRT, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{
		InitialNode: n,
		NodeConfig:  &NodeConfigComplete{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gwRT.Close(context.Background()) })
	tp := &borderJWTTokenProvider{rt: gwRT, destination: "brokered.example.com", audience: "aud"}
	if gotReplay, err := tp.Token(WithCallerBiscuit(t.Context(), declassTok)); err == nil {
		t.Fatalf("borderJWTTokenProvider replayed consumed tp_declassify Biscuit and returned %+v", gotReplay)
	}

	// Replaying the exact same single-shot declassified request MUST fail closed (403).
	rec2 := httptest.NewRecorder()
	handleLocalEgress(n, rec2, makeReq())
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("replayed brokered declassified egress = %d (%s), want 403", rec2.Code, rec2.Body.String())
	}
	if backendHits.Load() != 1 {
		t.Fatalf("replayed request reached egress backend (hits=%d)", backendHits.Load())
	}
}

func TestStratifiedDirectoryRejectsNonEd25519NodeKey(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPriv, _, err := libp2pcrypto.GenerateECDSAKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPriv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stratifiedInfo := &api.ControlPlaneInfoResponse{
		QuorumEpoch:       3,
		KademliaEpochSalt: bytes.Repeat([]byte{0x77}, api.KademliaEpochSaltBytes),
		Directory: &api.DirectoryParameters{
			QuorumW: 2,
			QuorumR: 2,
		},
	}
	if err := api.SignControlPlaneInfo(stratifiedInfo, 0, cpPriv, now); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		priv    libp2pcrypto.PrivKey
		wantErr bool
	}{
		{name: "ECDSA P-256 node rejected in stratified mode", priv: ecdsaPriv, wantErr: true},
		{name: "Ed25519 node accepted in stratified mode", priv: edPriv, wantErr: false},
	}
	for _, tc := range tests {
		t.Run("applyControlPlaneInfo/"+tc.name, func(t *testing.T) {
			n := &AgentMeshNode{
				config:      Options{PrivKey: tc.priv},
				trustedKeys: []TrustedKey{{Key: cpPub}},
			}
			_, err := n.applyControlPlaneInfo(stratifiedInfo, now)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "Ed25519") {
					t.Fatalf("applyControlPlaneInfo err = %v, want Ed25519 stratified-mode error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("applyControlPlaneInfo unexpected error: %v", err)
			}
		})
	}

	t.Run("Start rejects pre-configured stratified node with ECDSA key", func(t *testing.T) {
		n := &AgentMeshNode{
			config: Options{PrivKey: ecdsaPriv},
			directory: api.DirectorySettings{
				QuorumW: 2,
				QuorumR: 2,
			},
		}
		err := n.Start(t.Context())
		if err == nil || !strings.Contains(err.Error(), "Ed25519") {
			t.Fatalf("Start() err = %v, want Ed25519 stratified-mode error", err)
		}
	})
}
