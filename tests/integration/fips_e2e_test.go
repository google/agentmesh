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

package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/controlplane"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/router"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/proto"
)

func writeFIPSTestCert(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	return certPath, keyPath, pool
}

func TestFIPSMeshEndToEndJourney(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	if fipsmode.Enforced() && !fipsmode.IsValidatedModuleVersion(fipsmode.ModuleVersion()) {
		t.Fatalf("FIPS enforced but module version %q is not a validated frozen module", fipsmode.ModuleVersion())
	}

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "cp.db")
	store, err := storage.NewSQLStore("sqlite", dbPath)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// Seed mesh policy permitting routers and nodes to publish/call services.
	roles := []*api.PolicyRole{
		{Name: api.RoleRouter, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}},
		{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}, AllowedPublish: []string{"*"}},
	}
	bindings := []*api.PolicyBinding{
		{Role: api.RoleRouter, Members: []string{"group:routers"}},
		{Role: api.RoleNode, Members: []string{"mesh:system:authenticated"}},
	}
	if err := store.SaveMeshPolicy(ctx, roles, bindings); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}

	const (
		routerBootToken = "fips-e2e-router-bootstrap-token"
		nodeBootToken   = "fips-e2e-node-bootstrap-token"
	)
	for _, tok := range []struct {
		plain string
		role  string
	}{
		{plain: routerBootToken, role: api.RoleRouter},
		{plain: nodeBootToken, role: api.RoleNode},
	} {
		h := fmt.Sprintf("%x", sha256.Sum256([]byte(tok.plain)))
		if err := store.SaveBootstrapToken(ctx, &storage.BootstrapToken{
			ID:        h,
			TokenHash: h,
			Role:      tok.role,
			MaxUsages: 10,
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("SaveBootstrapToken(%s): %v", tok.role, err)
		}
	}

	// 1. Start FIPS Control Plane.
	cpSrv, err := controlplane.NewServer(controlplane.Options{
		ListenAddr:            "127.0.0.1:0",
		DriverName:            "sqlite",
		DataSourceName:        dbPath,
		LeaseDuration:         30 * time.Second,
		BiscuitTimeout:        5 * time.Second,
		AutoApproveEnrollment: true,
		FIPS:                  true,
	}, store)
	if err != nil {
		t.Fatalf("controlplane.NewServer: %v", err)
	}
	if err := cpSrv.Start(); err != nil {
		t.Fatalf("controlplane.Start: %v", err)
	}
	t.Cleanup(func() { _ = cpSrv.Close() })
	cpURL := "http://" + cpSrv.Addr()

	// Verify /metrics exposes agentmesh_fips_info.
	resp, err := http.Get(cpURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(metricsBody), "agentmesh_fips_info{") {
		t.Fatalf("control plane /metrics missing agentmesh_fips_info")
	}

	// Negative check: Control Plane rejects secp256k1 enrollment in FIPS mode.
	secpPriv, secpPub, err := crypto.GenerateKeyPair(crypto.Secp256k1, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair(Secp256k1): %v", err)
	}
	secpPeerID, err := peer.IDFromPublicKey(secpPub)
	if err != nil {
		t.Fatalf("IDFromPublicKey(Secp256k1): %v", err)
	}
	secpPubBytes, err := crypto.MarshalPublicKey(secpPub)
	if err != nil {
		t.Fatalf("MarshalPublicKey(Secp256k1): %v", err)
	}
	ts := time.Now().UnixMilli()
	secpSig, err := secpPriv.Sign(api.EnrollChallenge(secpPeerID.String(), ts))
	if err != nil {
		t.Fatalf("Sign(Secp256k1): %v", err)
	}
	secpReq, _ := proto.Marshal(&api.BootstrapEnrollRequest{
		PeerId:             secpPeerID.String(),
		PublicKey:          secpPubBytes,
		BootstrapToken:     nodeBootToken,
		RequestedRole:      api.RoleNode,
		ChallengeUnixMs:    ts,
		ChallengeSignature: secpSig,
	})
	secpResp, err := http.Post(cpURL+"/enroll", "application/x-protobuf", bytes.NewReader(secpReq))
	if err != nil {
		t.Fatalf("POST /enroll (secp256k1): %v", err)
	}
	secpBody, _ := io.ReadAll(secpResp.Body)
	_ = secpResp.Body.Close()
	var secpEnroll api.BootstrapEnrollResponse
	if err := proto.Unmarshal(secpBody, &secpEnroll); err != nil {
		t.Fatalf("unmarshal secp256k1 BootstrapEnrollResponse: %v", err)
	}
	if secpEnroll.Status != api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED || !strings.Contains(secpEnroll.ErrorMessage, "FIPS 140-3") {
		t.Fatalf("secp256k1 enrollment = (%v, %q), want REJECTED with FIPS 140-3 reason", secpEnroll.Status, secpEnroll.ErrorMessage)
	}

	// 2. Start FIPS Router (TCP + QUIC over libp2ptls, Noise disabled).
	rtr, err := router.NewRouter(ctx, router.Options{
		ControlPlaneURL: cpURL,
		ListenAddrs:     []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"},
		BootstrapToken:  routerBootToken,
		KeysDBPath:      filepath.Join(tmpDir, "router.key"),
		AllowLoopback:   true,
		FIPS:            true,
	})
	if err != nil {
		t.Fatalf("router.NewRouter: %v", err)
	}
	if err := rtr.Start(); err != nil {
		t.Fatalf("router.Start: %v", err)
	}
	t.Cleanup(func() { _ = rtr.Close() })

	var routerAddrs []multiaddr.Multiaddr
	p2pSuffix := multiaddr.StringCast("/p2p/" + rtr.Host.ID().String())
	for _, a := range rtr.Host.Addrs() {
		routerAddrs = append(routerAddrs, a.Encapsulate(p2pSuffix))
	}

	// Negative check: true Noise-only peer (TCP/WS with Noise only, no QUIC TLS 1.3)
	// MUST be rejected by the FIPS router and FIPS nodes.
	noiseDialer, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(ws.New),
		libp2p.Security(noise.ID, noise.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(noise): %v", err)
	}
	t.Cleanup(func() { _ = noiseDialer.Close() })
	if err := noiseDialer.Connect(ctx, peer.AddrInfo{ID: rtr.Host.ID(), Addrs: rtr.Host.Addrs()}); err == nil {
		t.Fatal("Noise-only peer connected to FIPS router; expected rejection")
	}

	// 3. Start local backend for Node A's service.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"fips-ok"}`)
	}))
	t.Cleanup(backend.Close)

	// Helper to enroll and start a FIPS node.
	startFIPSNode := func(name string, svcCfg *node.NodeConfigComplete) (*node.AgentMeshNode, *http.Server, *x509.CertPool) {
		t.Helper()
		dir := filepath.Join(tmpDir, name)
		nodeStore, err := node.NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore(%s): %v", name, err)
		}
		t.Cleanup(func() { _ = nodeStore.Close() })

		priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		if err != nil {
			t.Fatalf("GenerateKeyPair(%s): %v", name, err)
		}
		privBytes, err := crypto.MarshalPrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalPrivateKey(%s): %v", name, err)
		}
		if err := nodeStore.SaveKey(privBytes); err != nil {
			t.Fatalf("SaveKey(%s): %v", name, err)
		}

		// Enroll against the FIPS control plane (RouterAddrs is nil until
		// EnrollBootstrap persists the Biscuit identity and mesh config).
		enrollNode, err := node.NewAgentMeshNode(node.Options{
			PrivKey:                  priv,
			Store:                    nodeStore,
			ListenAddrs:              []string{"/ip4/127.0.0.1/tcp/0"},
			AllowLoopback:            true,
			ControlPlaneSyncInterval: -1,
			DisableFatalExit:         true,
			FIPS:                     true,
		})
		if err != nil {
			t.Fatalf("NewAgentMeshNode(%s enroll): %v", name, err)
		}
		if err := enrollNode.Start(ctx); err != nil {
			t.Fatalf("Start(%s enroll): %v", name, err)
		}
		if err := enrollNode.EnrollBootstrap(ctx, cpURL, nodeBootToken); err != nil {
			_ = enrollNode.Teardown()
			t.Fatalf("EnrollBootstrap(%s): %v", name, err)
		}
		if err := nodeStore.SaveControlPlaneURL(cpURL); err != nil {
			t.Fatalf("SaveControlPlaneURL(%s): %v", name, err)
		}
		_ = enrollNode.Teardown()

		cpPub, _, err := nodeStore.LoadMeshConfig()
		if err != nil {
			t.Fatalf("LoadMeshConfig(%s): %v", name, err)
		}
		n, err := node.NewAgentMeshNode(node.Options{
			PrivKey:                  priv,
			ControlPlanePubKey:       cpPub,
			RouterAddrs:              routerAddrs,
			Store:                    nodeStore,
			ListenAddrs:              []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"},
			DiscoveryInterval:        "100ms",
			AllowLoopback:            true,
			NodeConfig:               svcCfg,
			ControlPlaneSyncInterval: -1,
			DisableFatalExit:         true,
			FIPS:                     true,
		})
		if err != nil {
			t.Fatalf("NewAgentMeshNode(%s): %v", name, err)
		}
		if err := n.Start(ctx); err != nil {
			t.Fatalf("Start(%s): %v", name, err)
		}
		t.Cleanup(func() { _ = n.Teardown() })

		if svcCfg != nil && len(svcCfg.Services) > 0 {
			if err := n.RegisterStaticServices(ctx, svcCfg.Services); err != nil {
				t.Fatalf("RegisterStaticServices(%s): %v", name, err)
			}
		}

		certPath, keyPath, pool := writeFIPSTestCert(t, dir)
		srv, err := node.StartSidecarServer(n, "127.0.0.1:0", "", "fips-api-token", certPath, keyPath, "")
		if err != nil {
			t.Fatalf("StartSidecarServer(%s): %v", name, err)
		}
		t.Cleanup(func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer shutCancel()
			_ = srv.Shutdown(shutCtx)
		})
		return n, srv, pool
	}

	nodeA, _, poolA := startFIPSNode("node-a", &node.NodeConfigComplete{
		Services: []api.ServiceConfig{
			{
				Type:      "mcp",
				Name:      "fips-echo",
				TargetURL: backend.URL,
			},
		},
	})
	nodeB, _, poolB := startFIPSNode("node-b", nil)

	// Verify both nodes negotiated FIPS TLS 1.3 (libp2ptls on TCP/WS or native
	// TLS 1.3 on QUIC, never Noise) with the FIPS router.
	for name, n := range map[string]*node.AgentMeshNode{"node-a": nodeA, "node-b": nodeB} {
		conns := n.Host.Network().ConnsToPeer(rtr.Host.ID())
		if len(conns) == 0 {
			t.Fatalf("%s has no connection to FIPS router", name)
		}
		st := conns[0].ConnState()
		if st.Security == noise.ID {
			t.Fatalf("%s router security negotiated forbidden Noise (%q)", name, st.Security)
		}
		if st.Security != libp2ptls.ID && st.Transport != "quic-v1" {
			t.Fatalf("%s router conn state = (transport=%q, security=%q), want libp2ptls or quic-v1", name, st.Transport, st.Security)
		}
	}

	// Verify explicit TCP libp2ptls handshake against the FIPS router.
	tcpTLSPeer, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
	)
	if err != nil {
		t.Fatalf("libp2p.New(tcp-tls): %v", err)
	}
	t.Cleanup(func() { _ = tcpTLSPeer.Close() })
	if err := tcpTLSPeer.Connect(ctx, peer.AddrInfo{ID: rtr.Host.ID(), Addrs: rtr.Host.Addrs()}); err != nil {
		t.Fatalf("TCP libp2ptls peer failed to connect to FIPS router: %v", err)
	}
	tcpConns := tcpTLSPeer.Network().ConnsToPeer(rtr.Host.ID())
	if len(tcpConns) == 0 || tcpConns[0].ConnState().Security != libp2ptls.ID {
		t.Fatalf("TCP libp2ptls peer security = %v, want %q", tcpConns, libp2ptls.ID)
	}

	// Negative check: Noise-only peer MUST be rejected by FIPS Node A.
	if err := noiseDialer.Connect(ctx, peer.AddrInfo{ID: nodeA.Host.ID(), Addrs: nodeA.Host.Addrs()}); err == nil {
		t.Fatal("Noise-only peer connected to FIPS Node A; expected rejection")
	}

	// Verify Node A's TLS sidecar negotiates TLS 1.3 AES-GCM (never ChaCha20)
	// and rejects TLS 1.2 clients.
	tlsCfgA, err := fipsmode.TLSConfigForMode(&tls.Config{RootCAs: poolA, ServerName: "localhost"}, true)
	if err != nil {
		t.Fatalf("TLSConfigForMode: %v", err)
	}
	rawConn, err := tls.Dial("tcp", nodeA.BoundHTTPAddr, tlsCfgA)
	if err != nil {
		t.Fatalf("tls.Dial(Node A sidecar): %v", err)
	}
	state := rawConn.ConnectionState()
	_ = rawConn.Close()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("Node A sidecar TLS Version = %#04x, want TLS 1.3", state.Version)
	}
	if state.CipherSuite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("Node A sidecar negotiated forbidden ChaCha20 suite")
	}
	if state.CipherSuite != tls.TLS_AES_128_GCM_SHA256 && state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("Node A sidecar negotiated unexpected suite %s", tls.CipherSuiteName(state.CipherSuite))
	}
	if tls12Conn, err := tls.Dial("tcp", nodeA.BoundHTTPAddr, &tls.Config{
		RootCAs:    poolA,
		ServerName: "localhost",
		MaxVersion: tls.VersionTLS12,
	}); err == nil {
		_ = tls12Conn.Close()
		t.Fatal("TLS 1.2-only client succeeded against FIPS Node A sidecar")
	}

	// 4. End-to-end mesh data transfer: Node B -> FIPS mesh (libp2ptls) -> Node A -> backend.
	tlsCfgB, err := fipsmode.TLSConfigForMode(&tls.Config{RootCAs: poolB, ServerName: "localhost"}, true)
	if err != nil {
		t.Fatalf("TLSConfigForMode(Node B): %v", err)
	}
	httpClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfgB},
	}

	callURL := fmt.Sprintf("https://%s/mesh/%s/mcp/fips-echo/", nodeB.BoundHTTPAddr, nodeA.Host.ID().String())
	var lastErr error
	var body []byte
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, callURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer fips-api-token")
		callResp, err := httpClient.Do(req)
		if err == nil {
			body, _ = io.ReadAll(callResp.Body)
			_ = callResp.Body.Close()
			if callResp.StatusCode == http.StatusOK {
				lastErr = nil
				break
			}
			lastErr = fmt.Errorf("status %d: %s", callResp.StatusCode, string(body))
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			t.Fatalf("context canceled waiting for FIPS mesh call: %v", lastErr)
		case <-time.After(150 * time.Millisecond):
		}
	}
	if lastErr != nil {
		t.Fatalf("FIPS end-to-end mesh call failed: %v", lastErr)
	}
	if !strings.Contains(string(body), `"fips-ok"`) {
		t.Fatalf("unexpected FIPS mesh response body: %q", string(body))
	}

	// Verify Node B -> Node A peer connection also uses libp2ptls (never Noise).
	if p2pConns := nodeB.Host.Network().ConnsToPeer(nodeA.Host.ID()); len(p2pConns) > 0 {
		for _, c := range p2pConns {
			sec := c.ConnState().Security
			if sec == noise.ID {
				t.Fatalf("Node B -> Node A connection negotiated Noise (%q) in FIPS mode", sec)
			}
		}
	}
}

func TestFIPSCLIFailClosedWithoutValidatedRuntime(t *testing.T) {
	if fipsmode.Enforced() {
		// Under GODEBUG=fips140=only + GOFIPS140=v1.26.0, also verify that a
		// non-FIPS build invoked with --fips and GODEBUG=fips140=off fails closed.
		dir := t.TempDir()
		binPath := filepath.Join(dir, "agentmesh-node-nofips")
		buildCmd := exec.Command("go", "build", "-o", binPath, ".")
		buildCmd.Dir = filepath.Join(repoRoot(t), "cmd/agentmesh-node")
		buildCmd.Env = append(os.Environ(), "GOFIPS140=off")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build non-fips binary: %v\n%s", err, out)
		}
		runCmd := exec.Command(binPath, "--fips", "run", "--bind-addr=127.0.0.1:0", "--socket-path=")
		runCmd.Env = append(os.Environ(), "GODEBUG=fips140=off")
		out, err := runCmd.CombinedOutput()
		if err == nil {
			t.Fatalf("non-FIPS binary with --fips succeeded unexpectedly:\n%s", out)
		}
		if !strings.Contains(string(out), "GODEBUG=fips140=only") {
			t.Fatalf("error output missing GODEBUG=fips140=only guidance:\n%s", out)
		}
		return
	}

	nodeBin := buildBinary(t, "./cmd/agentmesh-node")
	for _, tc := range []struct {
		name string
		args []string
		env  []string
	}{
		{name: "flag --fips", args: []string{"--fips", "run", "--bind-addr=127.0.0.1:0", "--socket-path="}},
		{name: "env AGENTMESH_FIPS=true", args: []string{"run", "--bind-addr=127.0.0.1:0", "--socket-path="}, env: []string{"AGENTMESH_FIPS=true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(nodeBin, tc.args...)
			cmd.Env = append(os.Environ(), tc.env...)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit when FIPS is requested on non-FIPS runtime; output:\n%s", out)
			}
			if !strings.Contains(string(out), "GOFIPS140=v1.26.0") || !strings.Contains(string(out), "GODEBUG=fips140=only") {
				t.Fatalf("error output missing build/run guidance:\n%s", out)
			}
		})
	}
}
