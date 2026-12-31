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
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

type opaqueTestSigner struct {
	inner stdcrypto.Signer
}

func (o *opaqueTestSigner) Public() stdcrypto.PublicKey { return o.inner.Public() }
func (o *opaqueTestSigner) Sign(r io.Reader, d []byte, opts stdcrypto.SignerOpts) ([]byte, error) {
	return o.inner.Sign(r, d, opts)
}

func TestOperatorSocketCustodySeparation(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	defer func() { _ = h.Close() }()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SaveControlPlaneURL("https://cp.example.local"); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}

	nodeBiscuit, _, err := identity.MintBiscuitToken(rootPriv, jwt.MapClaims{"sub": "node"}, nil, h.ID(), time.Now().Add(time.Hour), []string{api.RoleNode}, nil, nil)
	if err != nil {
		t.Fatalf("MintBiscuitToken: %v", err)
	}

	n := &AgentMeshNode{
		Host:           h,
		Directory:      &routerDirectory{host: h, routers: func() []peer.ID { return nil }, addrs: h.Addrs},
		Store:          store,
		BiscuitTimeout: 500 * time.Millisecond,
		services:       NewServiceRegistry(&fakeDHT{}, 0),
		trustedKeys:    []TrustedKey{{Key: rootPub, ReceivedAt: time.Now()}},
	}
	n.SetIdentityCache(nodeBiscuit)

	tmpDir := t.TempDir()
	workloadSock := filepath.Join(tmpDir, "workload.sock")
	opDir := filepath.Join(tmpDir, "op")
	if err := os.Mkdir(opDir, 0700); err != nil {
		t.Fatalf("mkdir opDir: %v", err)
	}
	if err := os.Chmod(opDir, 0700); err != nil {
		t.Fatalf("chmod opDir 0700: %v", err)
	}
	operatorSock := filepath.Join(opDir, "operator.sock")

	// operator socket inside a non-0700 directory MUST be rejected.
	wideDir := filepath.Join(tmpDir, "wide")
	if err := os.Mkdir(wideDir, 0755); err != nil {
		t.Fatalf("mkdir wideDir: %v", err)
	}
	if err := os.Chmod(wideDir, 0755); err != nil {
		t.Fatalf("chmod wideDir: %v", err)
	}
	if _, err := StartSidecarServerWithOptions(n, SidecarOptions{
		SocketPath:         workloadSock,
		OperatorSocketPath: filepath.Join(wideDir, "operator.sock"),
	}); err == nil {
		t.Fatalf("operator socket in mode 0755 directory was accepted")
	}

	// Same path for workload and operator socket MUST be refused.
	if _, err := StartSidecarServerWithOptions(n, SidecarOptions{
		SocketPath:         workloadSock,
		OperatorSocketPath: workloadSock,
	}); err == nil {
		t.Fatalf("expected identical workload and operator socket paths to be rejected")
	}

	const apiToken = "static-sidecar-token"
	srv, err := StartSidecarServerWithOptions(n, SidecarOptions{
		Addr:               "127.0.0.1:0",
		SocketPath:         workloadSock,
		OperatorSocketPath: operatorSock,
		Token:              apiToken,
	})
	if err != nil {
		t.Fatalf("StartSidecarServerWithOptions: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Verify operator socket permissions are strictly 0600.
	info, err := os.Stat(operatorSock)
	if err != nil {
		t.Fatalf("stat operator socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("operator socket mode = %o, want 0600", perm)
	}

	workloadClient := waitForSocket(t, workloadSock)
	operatorClient := waitForSocket(t, operatorSock)

	// 1. Workload Unix socket MUST be denied (403) on ALL operator custody endpoints!
	for _, path := range []string{
		"/mesh/identity",
		"/mesh/identity/",
		"/mesh/peer/" + h.ID().String() + "/evidence",
		"/debug/network-info",
	} {
		resp, err := workloadClient.Get("http://localhost" + path)
		if err != nil {
			t.Fatalf("workload GET %s: %v", path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("workload socket GET %s = %d, want 403 Forbidden", path, resp.StatusCode)
		}
	}

	// 2. Workload Unix socket STILL serves normal health/workload routes.
	healthResp, err := workloadClient.Get("http://localhost/healthz")
	if err != nil {
		t.Fatalf("workload GET /healthz: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("workload socket GET /healthz = %d, want 200", healthResp.StatusCode)
	}

	// 3. Plain TCP WITH the static sidecar API token MUST ALSO be denied (403) on /mesh/identity and /debug/!
	for _, path := range []string{"/mesh/identity", "/debug/network-info"} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+n.BoundHTTPAddr+path, nil)
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+apiToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("TCP GET %s: %v", path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("TCP + static token GET %s = %d, want 403 Forbidden", path, resp.StatusCode)
		}
	}

	// 4. Operator Unix socket succeeds (200) on /mesh/identity and /debug/network-info!
	for _, path := range []string{"/mesh/identity", "/debug/network-info"} {
		resp, err := operatorClient.Get("http://localhost" + path)
		if err != nil {
			t.Fatalf("operator GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("operator socket GET %s = %d (%s), want 200 OK", path, resp.StatusCode, string(body))
		}
	}

	// 5. POST /oauth/token with subject_token=self on workload Unix
	// socket AND TCP+static-token MUST return 403 Forbidden (cannot leak raw node Biscuit!),
	// while operator Unix socket succeeds (200 OK).
	form := url.Values{
		"grant_type":    {api.GrantTypeTokenExchange},
		"subject_token": {"self"},
	}
	wlOAuthResp, err := workloadClient.PostForm("http://localhost/oauth/token", form)
	if err != nil {
		t.Fatalf("workload POST /oauth/token: %v", err)
	}
	_, _ = io.ReadAll(wlOAuthResp.Body)
	_ = wlOAuthResp.Body.Close()
	if wlOAuthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("workload socket POST /oauth/token (subject_token=self) = %d, want 403", wlOAuthResp.StatusCode)
	}
	tcpOAuthReq, _ := http.NewRequest(http.MethodPost, "http://"+n.BoundHTTPAddr+"/oauth/token", strings.NewReader(form.Encode()))
	tcpOAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tcpOAuthReq.Header.Set(api.HeaderMeshAuthentication, "Bearer "+apiToken)
	tcpOAuthResp, err := http.DefaultClient.Do(tcpOAuthReq)
	if err != nil {
		t.Fatalf("TCP POST /oauth/token: %v", err)
	}
	_, _ = io.ReadAll(tcpOAuthResp.Body)
	_ = tcpOAuthResp.Body.Close()
	if tcpOAuthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("TCP+static-token POST /oauth/token (subject_token=self) = %d, want 403", tcpOAuthResp.StatusCode)
	}
	opOAuthResp, err := operatorClient.PostForm("http://localhost/oauth/token", form)
	if err != nil {
		t.Fatalf("operator POST /oauth/token: %v", err)
	}
	opBody, _ := io.ReadAll(opOAuthResp.Body)
	_ = opOAuthResp.Body.Close()
	if opOAuthResp.StatusCode != http.StatusOK {
		t.Fatalf("operator socket POST /oauth/token (subject_token=self) = %d (%s), want 200", opOAuthResp.StatusCode, string(opBody))
	}
}

func TestHelperForkUnixCaller(t *testing.T) {
	sock := os.Getenv("AGENTMESH_TEST_ATTR_SOCKET")
	if sock == "" {
		return
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get("http://localhost/attr")
	if err != nil {
		t.Fatalf("child GET /attr: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("child read body: %v", err)
	}
	fmt.Printf("CHILD_ATTR=%s\n", string(body))
}

func TestLinuxSOPeerPIDFDCgroupAttributionAndForkInheritance(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux SO_PEERPIDFD + cgroup v2 test")
	}
	sockPath := filepath.Join(t.TempDir(), "attr.sock")
	ln, err := listenLocalSocket(sockPath)
	if err != nil {
		t.Fatalf("listenLocalSocket: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		ConnContext: markLocalSocketConn,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attr, ok := CallerAttributionFromContext(r.Context())
			if !ok {
				http.Error(w, "missing attribution", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(attr)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := waitForSocket(t, sockPath)
	resp, err := client.Get("http://localhost/attr")
	if err != nil {
		t.Fatalf("parent GET /attr: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("parent GET /attr = %d: %s", resp.StatusCode, string(body))
	}
	var parentAttr CallerAttribution
	if err := json.NewDecoder(resp.Body).Decode(&parentAttr); err != nil {
		t.Fatalf("decode parent attr: %v", err)
	}
	if !parentAttr.VerifiedByPIDFD {
		t.Fatalf("expected VerifiedByPIDFD=true on Linux 6.12+, got false")
	}
	if parentAttr.PID != os.Getpid() {
		t.Fatalf("parent PID = %d, want %d", parentAttr.PID, os.Getpid())
	}
	if parentAttr.CgroupInode == 0 || parentAttr.TaintDomainID == 0 {
		t.Fatalf("expected non-zero cgroup v2 inode and taint domain ID, got %+v", parentAttr)
	}

	// Fork+exec a child subprocess and prove it inherits the EXACT SAME cgroup v2
	// inode and TaintDomainID (fork()-based taint washing is impossible).
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperForkUnixCaller$", "-test.v")
	cmd.Env = append(os.Environ(), "AGENTMESH_TEST_ATTR_SOCKET="+sockPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child subprocess failed: %v\n%s", err, string(out))
	}
	var childAttr CallerAttribution
	found := false
	for _, line := range splitLines(string(out)) {
		if len(line) > len("CHILD_ATTR=") && line[:len("CHILD_ATTR=")] == "CHILD_ATTR=" {
			if err := json.Unmarshal([]byte(line[len("CHILD_ATTR="):]), &childAttr); err != nil {
				t.Fatalf("unmarshal child attr %q: %v", line, err)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("child did not emit CHILD_ATTR:\n%s", string(out))
	}
	if !childAttr.VerifiedByPIDFD {
		t.Fatalf("child VerifiedByPIDFD = false, want true")
	}
	if childAttr.PID == parentAttr.PID {
		t.Fatalf("expected distinct child PID, both were %d", childAttr.PID)
	}
	if childAttr.CgroupInode != parentAttr.CgroupInode || childAttr.TaintDomainID != parentAttr.TaintDomainID {
		t.Fatalf("forked child did not inherit cgroup taint domain: parent=%+v child=%+v", parentAttr, childAttr)
	}
	t.Logf("SO_PEERPIDFD verified: parent PID=%d, child PID=%d, shared cgroup=%q inode=%d taint_domain=0x%x",
		parentAttr.PID, childAttr.PID, parentAttr.CgroupPath, parentAttr.CgroupInode, parentAttr.TaintDomainID)
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func TestHeaderlessHTTPSTPHWPoPEndToEnd(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	defer func() { _ = h.Close() }()

	_, routerPub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("router key: %v", err)
	}
	routerPeer, err := peer.IDFromPublicKey(routerPub)
	if err != nil {
		t.Fatalf("router peer ID: %v", err)
	}

	callerECDSA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("caller P-256 key: %v", err)
	}
	callerSigner := &opaqueTestSigner{inner: callerECDSA}
	callerHWHash, _, _, err := api.ComputeHardwareKeyHashFromPublicKey(&callerECDSA.PublicKey)
	if err != nil {
		t.Fatalf("ComputeHardwareKeyHashFromPublicKey: %v", err)
	}
	tupleDigest := sha256.Sum256([]byte("enclave-tuple-v1"))
	now := time.Now().UTC().Truncate(time.Second)

	tier2Role := &api.PolicyRole{
		Name:            "vault-client",
		AllowedServices: []string{"a2a://vault"},
		AllowedTargets:  []string{"*"},
		MinHwTier:       api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
		RequiredHwCaps:  api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
	}
	nodeRole := &api.PolicyRole{
		Name: api.RoleNode,
		AllowedIngress: []*api.IngressGrant{{
			Services:         []string{"a2a://vault"},
			AllowedAuthModes: []api.IngressAuthMode{api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE},
		}},
		AllowedTargets: []string{"*"},
	}

	polRules, _ := api.BuildPolicyRules([]*api.PolicyRole{tier2Role, nodeRole}, nil)
	meshRules, err := api.ParseDatalogRules(api.PolicyRuleTexts(polRules))
	if err != nil {
		t.Fatalf("ParseDatalogRules: %v", err)
	}

	nodeBiscuit, _, err := identity.MintBiscuitToken(rootPriv, jwt.MapClaims{"sub": "node"}, nil, h.ID(), now.Add(time.Hour), []string{api.RoleNode}, []*api.PolicyRole{nodeRole}, nil)
	if err != nil {
		t.Fatalf("MintBiscuitToken(node): %v", err)
	}
	routerBiscuit, _, err := identity.MintBiscuitToken(rootPriv, jwt.MapClaims{"sub": "router"}, nil, routerPeer, now.Add(time.Hour), []string{api.RoleRouter}, nil, nil)
	if err != nil {
		t.Fatalf("MintBiscuitToken(router): %v", err)
	}

	// Mint a Tier-1 delegated Biscuit bound to h.ID() (for sidecar TCP + external ingress tests).
	hwPosture := &identity.HardwarePosture{
		Tier:        api.HardwareTier_HARDWARE_TIER_1_SPLIT_ENCLAVE,
		Family:      "sev_snp",
		CapMask:     api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave | api.HWCapMeasuredVsockVerity,
		HWKeyHash:   callerHWHash[:],
		TupleDigest: tupleDigest[:],
		AttestedAt:  now,
	}
	delegatedBiscuit, err := identity.MintDelegatedBiscuitTokenWithHardware(
		rootPriv,
		jwt.MapClaims{"sub": "alice", "iss": "https://idp.example"},
		h.ID(),
		now.Add(time.Hour),
		[]string{"vault-client"},
		[]*api.PolicyRole{tier2Role},
		nil,
		hwPosture, hwPosture,
		nil, false,
	)
	if err != nil {
		t.Fatalf("MintDelegatedBiscuitTokenWithHardware: %v", err)
	}

	n := &AgentMeshNode{
		Host:            h,
		BiscuitTimeout:  time.Second,
		services:        NewServiceRegistry(&fakeDHT{}, 0),
		trustedKeys:     []TrustedKey{{Key: rootPub, ReceivedAt: now}},
		MeshPolicyRules: meshRules,
	}
	n.SetIdentityCache(nodeBiscuit)
	if err := n.services.Register(context.Background(), &fakeService{
		info: &api.ServiceInfo{
			Name:                 "vault",
			Type:                 api.ServiceType_SERVICE_TYPE_A2A,
			MinCallerHwTier:      api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			RequiredCallerHwCaps: api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
			Ingress: &api.ServiceIngress{
				AuthMode: api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE,
				Allow:    []string{api.SystemAuthenticated},
			},
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("vault-ok"))
		}),
	}); err != nil {
		t.Fatalf("Register service: %v", err)
	}

	// Part A: Sidecar TCP withCallerOrTokenAuth enforces tp_hw_pop for Tier <= 3 roles.
	tcpGate := withCallerOrTokenAuth(n, "static-tok", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("sidecar-ok"))
	}))
	doSidecar := func(path string, tok []byte) int {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil)
		req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString(tok))
		rec := httptest.NewRecorder()
		tcpGate.ServeHTTP(rec, req)
		return rec.Code
	}
	if st := doSidecar("/mesh/service/discover", delegatedBiscuit); st != http.StatusForbidden {
		t.Fatalf("sidecar TCP without tp_hw_pop = %d, want 403", st)
	}
	nonceA := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceA)
	sidecarPoP, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodGet, "/mesh/service/discover", nonceA, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(sidecar): %v", err)
	}
	if st := doSidecar("/mesh/service/discover", sidecarPoP); st != http.StatusOK {
		t.Fatalf("sidecar TCP with fresh P-256 tp_hw_pop = %d, want 200", st)
	}
	if st := doSidecar("/mesh/service/discover", sidecarPoP); st != http.StatusForbidden {
		t.Fatalf("sidecar TCP replay of tp_hw_pop = %d, want 403", st)
	}
	nonceWrong := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceWrong)
	wrongTargetPoP, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodGet, "/other/path", nonceWrong, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(wrong target): %v", err)
	}
	if st := doSidecar("/mesh/service/discover", wrongTargetPoP); st != http.StatusForbidden {
		t.Fatalf("sidecar TCP wrong target tp_hw_pop = %d, want 403", st)
	}

	// Part B: External ingress handler enforces ServiceInfo.MinCallerHwTier + tp_hw_pop + dynamic AuditorTierFloor.
	ingHandler := n.externalIngressHandler()
	doIngress := func(callerTok []byte) int {
		req := httptest.NewRequest(http.MethodGet, "http://"+routerPeer.String()+"/a2a/vault/secret", nil)
		req.RemoteAddr = routerPeer.String()
		req.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(routerBiscuit))
		req.Header.Set(api.HeaderMeshIngress, api.IngressAuthModeStringEdge)
		req.Header.Set(api.HeaderMeshIngressCallerBiscuit, base64.StdEncoding.EncodeToString(callerTok))
		rec := httptest.NewRecorder()
		ingHandler.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Missing tp_hw_pop -> 403.
	if st := doIngress(delegatedBiscuit); st != http.StatusForbidden {
		t.Fatalf("external ingress without tp_hw_pop = %d, want 403", st)
	}

	// 2. Fresh P-256 tp_hw_pop matching "a2a://vault/secret" -> 200.
	nonceB := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceB)
	ingPoP, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodGet, "a2a://vault/secret", nonceB, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(ingress): %v", err)
	}
	if st := doIngress(ingPoP); st != http.StatusOK {
		t.Fatalf("external ingress with fresh P-256 tp_hw_pop = %d, want 200", st)
	}

	// 3. Replaying the exact same tp_hw_pop -> 403.
	if st := doIngress(ingPoP); st != http.StatusForbidden {
		t.Fatalf("external ingress replay = %d, want 403", st)
	}

	// 4. Dynamic AuditorTierFloor downgrade (HW_TIER_DOWNGRADED -> Tier 4) blocks even a FRESH tp_hw_pop!
	n.DowngradePeerTier(h.ID().String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, now.Add(time.Hour))
	nonceC := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceC)
	ingPoPAfterDowngrade, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodGet, "a2a://vault/secret", nonceC, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(after downgrade): %v", err)
	}
	if st := doIngress(ingPoPAfterDowngrade); st != http.StatusForbidden {
		t.Fatalf("external ingress after dynamic HW_TIER_DOWNGRADED = %d, want 403", st)
	}

	// Clear downgrade on a fresh node for hardware-tier and proof-of-possession checks.
	n2 := &AgentMeshNode{
		Host:            h,
		BiscuitTimeout:  time.Second,
		services:        NewServiceRegistry(&fakeDHT{}, 0),
		trustedKeys:     []TrustedKey{{Key: rootPub, ReceivedAt: now}},
		MeshPolicyRules: meshRules,
	}
	n2.SetIdentityCache(nodeBiscuit)
	if err := n2.services.Register(context.Background(), &fakeService{
		info: &api.ServiceInfo{
			Name:                 "vault",
			Type:                 api.ServiceType_SERVICE_TYPE_A2A,
			MinCallerHwTier:      api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			RequiredCallerHwCaps: api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
			Ingress: &api.ServiceIngress{
				AuthMode: api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE,
				Allow:    []string{api.SystemAuthenticated},
			},
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}); err != nil {
		t.Fatalf("Register service on n2: %v", err)
	}

	// Part C: POST /oauth/token over TCP with subject_token=<tier1_biscuit> MUST require tp_hw_pop!
	oauthForm := func(tok []byte) *http.Request {
		form := url.Values{
			"grant_type":         {api.GrantTypeTokenExchange},
			"subject_token":      {base64.StdEncoding.EncodeToString(tok)},
			"subject_token_type": {api.TokenTypeBiscuit},
		}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	recNoPoPOAuth := httptest.NewRecorder()
	handleNodeOAuthTokenWithCustody(n2, "static-tok", false, recNoPoPOAuth, oauthForm(delegatedBiscuit))
	if recNoPoPOAuth.Code != http.StatusForbidden {
		t.Fatalf("TCP POST /oauth/token with Tier-1 Biscuit and no tp_hw_pop = %d, want 403", recNoPoPOAuth.Code)
	}
	nonceOAuth := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceOAuth)
	oauthPoP, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodPost, "/oauth/token", nonceOAuth, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(oauth): %v", err)
	}
	recWithPoPOAuth := httptest.NewRecorder()
	handleNodeOAuthTokenWithCustody(n2, "static-tok", false, recWithPoPOAuth, oauthForm(oauthPoP))
	if recWithPoPOAuth.Code != http.StatusOK {
		t.Fatalf("TCP POST /oauth/token with valid tp_hw_pop = %d (%s), want 200", recWithPoPOAuth.Code, recWithPoPOAuth.Body.String())
	}

	// Part D: Envoy ext_authz enforces tp_hw_pop AND query-string binding!
	extNoPoP := evaluateExtAuthz(context.Background(), n2, extAuthzCheckInput{
		Method: http.MethodGet,
		Path:   "/a2a/vault/secret?k=good",
		Headers: map[string]string{
			"authorization": "Bearer " + base64.StdEncoding.EncodeToString(delegatedBiscuit),
		},
	})
	if extNoPoP.Allowed {
		t.Fatalf("ext_authz allowed Tier-1 Biscuit without tp_hw_pop")
	}
	nonceExt := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceExt)
	extPoP, err := identity.AppendHWPoPBlock(delegatedBiscuit, callerSigner, http.MethodGet, "a2a://vault/secret?k=good", nonceExt, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(ext_authz): %v", err)
	}
	// Mutated query string MUST be rejected!
	extMutated := evaluateExtAuthz(context.Background(), n2, extAuthzCheckInput{
		Method: http.MethodGet,
		Path:   "/a2a/vault/secret?k=evil",
		Headers: map[string]string{
			"authorization": "Bearer " + base64.StdEncoding.EncodeToString(extPoP),
		},
	})
	if extMutated.Allowed {
		t.Fatalf("ext_authz allowed mutated query string ?k=evil for tp_hw_pop signed for ?k=good")
	}
	// Exact query string succeeds!
	extOK := evaluateExtAuthz(context.Background(), n2, extAuthzCheckInput{
		Method: http.MethodGet,
		Path:   "/a2a/vault/secret?k=good",
		Headers: map[string]string{
			"authorization": "Bearer " + base64.StdEncoding.EncodeToString(extPoP),
		},
	})
	if !extOK.Allowed {
		t.Fatalf("ext_authz with exact tp_hw_pop + query denied: %s", extOK.Message)
	}

	// Part E: In-mesh /libp2p-http Authorize enforces ServiceInfo.MinCallerHwTier!
	softPeer, err := peer.IDFromPublicKey(routerPub)
	if err != nil {
		t.Fatalf("softPeer: %v", err)
	}
	softRole := &api.PolicyRole{
		Name:            "soft-vault",
		AllowedServices: []string{"a2a://vault"},
		AllowedTargets:  []string{"*"},
	}
	softBiscuit, _, err := identity.MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "soft-peer"}, nil, softPeer, now.Add(time.Hour),
		[]string{"soft-vault"}, []*api.PolicyRole{softRole}, nil, nil,
		&identity.HardwarePosture{
			Tier:       api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
			AttestedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(soft): %v", err)
	}
	if err := n2.VerifyBiscuitToken(softBiscuit, RequestContext{
		PeerID:   softPeer,
		Protocol: "/libp2p-http",
		Target:   "a2a://vault",
		HTTP:     &HTTPRequestFacts{Method: http.MethodGet, Path: "/secret"},
	}); err == nil {
		t.Fatalf("Tier-4 software peer bypassed ServiceInfo.MinCallerHwTier on /libp2p-http")
	}
	// Unknown enum MinCallerHwTier (99) MUST fail closed even for Tier-1 caller!
	if err := n2.services.Register(context.Background(), &fakeService{
		info: &api.ServiceInfo{
			Name:            "unknown-tier",
			Type:            api.ServiceType_SERVICE_TYPE_A2A,
			MinCallerHwTier: api.HardwareTier(99),
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}); err != nil {
		t.Fatalf("Register unknown-tier service: %v", err)
	}
	tier1AnyRole := &api.PolicyRole{
		Name:            "any-a2a",
		AllowedServices: []string{"a2a://*"},
		AllowedTargets:  []string{"*"},
	}
	tier1Biscuit, _, err := identity.MintBiscuitTokenWithHardware(
		rootPriv, jwt.MapClaims{"sub": "t1"}, nil, softPeer, now.Add(time.Hour),
		[]string{"any-a2a"}, []*api.PolicyRole{tier1AnyRole}, nil, nil,
		hwPosture,
	)
	if err != nil {
		t.Fatalf("MintBiscuitTokenWithHardware(t1): %v", err)
	}
	if err := n2.VerifyBiscuitToken(tier1Biscuit, RequestContext{
		PeerID:   softPeer,
		Protocol: "/libp2p-http",
		Target:   "a2a://unknown-tier",
		HTTP:     &HTTPRequestFacts{Method: http.MethodGet, Path: "/"},
	}); err == nil {
		t.Fatalf("unknown ServiceInfo.MinCallerHwTier(99) failed open")
	}

	// Part F: Sidecar TCP CONNECT to an EgressDestination with MinHwTier <= TIER_3
	// MUST enforce tp_hw_pop even when the caller's role itself has MinHwTier == UNSPECIFIED!
	egressOnlyRole := &api.PolicyRole{
		Name:            "egress-no-role-tier",
		AllowedServices: []string{"egress://bigquery.googleapis.com", "a2a://vault"},
		AllowedTargets:  []string{"*"},
	}
	egressDest := &api.EgressDestination{
		Name:      "bigquery.googleapis.com",
		TargetUrl: "https://bigquery.googleapis.com",
		ServedBy:  []string{api.RoleNode},
		MinHwTier: api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
	}
	egPolRules, _ := api.BuildPolicyRules([]*api.PolicyRole{egressOnlyRole}, nil)
	egServingRules := api.BuildEgressServingRules([]*api.EgressDestination{egressDest})
	combinedTexts := append(api.PolicyRuleTexts(egPolRules), api.PolicyRuleTexts(egServingRules)...)
	combinedMeshRules, err := api.ParseDatalogRules(combinedTexts)
	if err != nil {
		t.Fatalf("ParseDatalogRules(combined): %v", err)
	}
	noRoleTierBiscuit, err := identity.MintDelegatedBiscuitTokenWithHardware(
		rootPriv,
		jwt.MapClaims{"sub": "alice", "iss": "https://idp.example"},
		h.ID(),
		now.Add(time.Hour),
		[]string{"egress-no-role-tier"},
		[]*api.PolicyRole{egressOnlyRole},
		nil,
		hwPosture, hwPosture,
		nil, false,
	)
	if err != nil {
		t.Fatalf("MintDelegatedBiscuitTokenWithHardware(noRoleTier): %v", err)
	}
	n3 := &AgentMeshNode{
		Host:            h,
		BiscuitTimeout:  time.Second,
		services:        NewServiceRegistry(&fakeDHT{}, 0),
		trustedKeys:     []TrustedKey{{Key: rootPub, ReceivedAt: now}},
		MeshPolicyRules: combinedMeshRules,
	}
	n3.SetIdentityCache(nodeBiscuit)
	if err := n3.services.Register(context.Background(), &fakeService{
		info: &api.ServiceInfo{
			Name:                 "vault",
			Type:                 api.ServiceType_SERVICE_TYPE_A2A,
			MinCallerHwTier:      api.HardwareTier_HARDWARE_TIER_2_SINGLE_ENCLAVE,
			RequiredCallerHwCaps: api.HWCapHWKeyNonExportable | api.HWCapSplitRingEnclave,
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}); err != nil {
		t.Fatalf("Register vault on n3: %v", err)
	}

	connectGate := withCallerOrTokenAuth(n3, "static-tok", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	doConnect := func(tok []byte) int {
		req := httptest.NewRequest(http.MethodConnect, "http://bigquery.googleapis.com:443", nil)
		req.Host = "bigquery.googleapis.com:443"
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+base64.StdEncoding.EncodeToString(tok))
		rec := httptest.NewRecorder()
		connectGate.ServeHTTP(rec, req)
		return rec.Code
	}
	if st := doConnect(noRoleTierBiscuit); st != http.StatusForbidden {
		t.Fatalf("TCP CONNECT to Tier-2 EgressDestination without tp_hw_pop = %d, want 403", st)
	}
	nonceConn := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceConn)
	connPoP, err := identity.AppendHWPoPBlock(noRoleTierBiscuit, callerSigner, http.MethodConnect, "bigquery.googleapis.com:443", nonceConn, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(connect): %v", err)
	}
	if st := doConnect(connPoP); st != http.StatusOK {
		t.Fatalf("TCP CONNECT with valid tp_hw_pop = %d, want 200", st)
	}
	if st := doConnect(connPoP); st != http.StatusForbidden {
		t.Fatalf("TCP CONNECT replay = %d, want 403", st)
	}

	// Part G: Envoy ext_authz AND sidecar TCP targeting a local ServiceInfo
	// with MinCallerHwTier <= TIER_3 MUST enforce tp_hw_pop even when the role
	// itself has MinHwTier == UNSPECIFIED!
	extSvcNoPoP := evaluateExtAuthz(context.Background(), n3, extAuthzCheckInput{
		Method: http.MethodGet,
		Path:   "/a2a/vault/secret",
		Headers: map[string]string{
			"authorization": "Bearer " + base64.StdEncoding.EncodeToString(noRoleTierBiscuit),
		},
	})
	if extSvcNoPoP.Allowed {
		t.Fatalf("ext_authz bypassed ServiceInfo.MinCallerHwTier tp_hw_pop when role MinHwTier was unset")
	}
	nonceSvcExt := make([]byte, identity.HWPoPNonceBytes)
	_, _ = rand.Read(nonceSvcExt)
	svcExtPoP, err := identity.AppendHWPoPBlock(noRoleTierBiscuit, callerSigner, http.MethodGet, "a2a://vault/secret", nonceSvcExt, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("AppendHWPoPBlock(service-tier): %v", err)
	}
	extSvcOK := evaluateExtAuthz(context.Background(), n3, extAuthzCheckInput{
		Method: http.MethodGet,
		Path:   "/a2a/vault/secret",
		Headers: map[string]string{
			"authorization": "Bearer " + base64.StdEncoding.EncodeToString(svcExtPoP),
		},
	})
	if !extSvcOK.Allowed {
		t.Fatalf("ext_authz with valid tp_hw_pop for ServiceInfo.MinCallerHwTier denied: %s", extSvcOK.Message)
	}

	// Part H: requireStrictUnixAttribution wraps withConnectTunnel and
	// rejects Unix CONNECT when VerifiedByPIDFD is false (or attribution missing).
	strictHandler := requireStrictUnixAttribution(withConnectTunnel(n3, "static-tok", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{
			name: "missing-attribution",
			ctx:  context.WithValue(context.Background(), localSocketContextKey{}, true),
		},
		{
			name: "unverified-pidfd-fallback",
			ctx: context.WithValue(
				context.WithValue(context.Background(), localSocketContextKey{}, true),
				callerAttributionContextKey{},
				CallerAttribution{PID: 1234, TaintDomainID: 42, VerifiedByPIDFD: false},
			),
		},
	} {
		req := httptest.NewRequest(http.MethodConnect, "http://bigquery.googleapis.com:443", nil).WithContext(tc.ctx)
		req.Host = "bigquery.googleapis.com:443"
		rec := httptest.NewRecorder()
		strictHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("FAILED (%s): strict Unix CONNECT returned %d, want 403", tc.name, rec.Code)
		}
	}
}
