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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/controlplane"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/router"
	"github.com/google/agentmesh/internal/standalone"
	"github.com/google/agentmesh/internal/storage"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/google/agentmesh/sdk/meshnet"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

type integrationPKI struct {
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPath   string
	certPath string
	keyPath  string
}

func newIntegrationPKI(t *testing.T, initialSerial int64) *integrationPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentmesh-integration-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	pki := &integrationPKI{
		caCert:   caCert,
		caKey:    caKey,
		caPath:   caPath,
		certPath: filepath.Join(dir, "server.pem"),
		keyPath:  filepath.Join(dir, "server.key"),
	}
	pki.rotateLeaf(t, initialSerial)
	return pki
}

func (p *integrationPKI) rotateLeaf(t *testing.T, serial int64) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "agentmesh-integration-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	if err := os.WriteFile(p.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write server.pem: %v", err)
	}
	if err := os.WriteFile(p.keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write server.key: %v", err)
	}
}

func waitForHTTPSActiveRouters(t *testing.T, baseURL, caPath string, want int, timeout time.Duration) *api.ControlPlaneInfoResponse {
	t.Helper()
	tlsCfg, err := tlsconfig.ClientTLSConfig(caPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get(baseURL + "/info")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var info api.ControlPlaneInfoResponse
				if proto.Unmarshal(body, &info) == nil && len(info.GetRouters()) >= want {
					return &info
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d active router(s) on %s/info", want, baseURL)
	return nil
}

func fetchHTTPSCertSerial(t *testing.T, baseURL, caPath string) int64 {
	t.Helper()
	tlsCfg, err := tlsconfig.ClientTLSConfig(caPath)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET %s/healthz: %v", baseURL, err)
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("GET %s/healthz: missing TLS peer certificates", baseURL)
	}
	return resp.TLS.PeerCertificates[0].SerialNumber.Int64()
}

func newTLSTestNode(t *testing.T, ctx context.Context, caPath string) *node.AgentMeshNode {
	t.Helper()
	nodeStore, err := node.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("node.NewStore: %v", err)
	}
	t.Cleanup(func() { _ = nodeStore.Close() })

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	n, err := node.NewAgentMeshNode(node.Options{
		PrivKey:                   priv,
		Store:                     nodeStore,
		ListenAddrs:               []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:             true,
		RequiredRole:              api.RoleNode,
		AllowInsecureControlPlane: false,
		CACertPath:                caPath,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode: %v", err)
	}
	if err := n.Start(ctx); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	t.Cleanup(func() { _ = n.Teardown() })
	return n
}

// TestAgentMeshOneNativeTLS verifies the end-to-end private-CA pilot journey
// against agentmesh-one: single-port HTTPS + /tls/ws without
// --insecure-control-plane, rejection of clients without --ca-cert, config sync,
// sdk/meshnet join, and live certificate hot-reload without restarting.
func TestAgentMeshOneNativeTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pki := newIntegrationPKI(t, 101)
	srv, err := standalone.New(standalone.Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
		TLSCertPath: pki.certPath,
		TLSKeyPath:  pki.keyPath,
	})
	if err != nil {
		t.Fatalf("standalone.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("standalone.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if !strings.HasPrefix(srv.PublicURL(), "https://") {
		t.Fatalf("srv.PublicURL() = %q, want https://", srv.PublicURL())
	}

	info := waitForHTTPSActiveRouters(t, srv.PublicURL(), pki.caPath, 1, 10*time.Second)
	var hasTLSWS bool
	for _, a := range info.GetRouterAddresses() {
		if strings.Contains(a, "/tls/ws") {
			hasTLSWS = true
		}
	}
	if !hasTLSWS {
		t.Fatalf("router_addresses = %v, want /tls/ws address", info.GetRouterAddresses())
	}

	// A node without --ca-cert must fail TLS verification against the private CA.
	untrustedNode := newTLSTestNode(t, ctx, "")
	if err := untrustedNode.EnrollBootstrap(ctx, srv.PublicURL(), srv.JoinToken()); err == nil {
		t.Fatal("node without --ca-cert enrolled against private-CA agentmesh-one, want TLS error")
	}

	// A node with --ca-cert (and AllowInsecureControlPlane=false) enrolls over
	// HTTPS, connects to the embedded router over /tls/ws, and runs SyncControlPlane.
	nodeA := newTLSTestNode(t, ctx, pki.caPath)
	if err := nodeA.EnrollBootstrap(ctx, srv.PublicURL(), srv.JoinToken()); err != nil {
		t.Fatalf("nodeA EnrollBootstrap over HTTPS: %v", err)
	}
	if err := nodeA.Store.SaveControlPlaneURL(srv.PublicURL()); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}
	routerID, err := peer.Decode(srv.PeerID())
	if err != nil {
		t.Fatalf("decode router peer ID: %v", err)
	}
	if got := nodeA.Host.Network().Connectedness(routerID); got != network.Connected {
		t.Fatalf("nodeA connectedness to /tls/ws router = %s, want Connected", got)
	}
	if err := nodeA.SyncControlPlane(ctx); err != nil {
		t.Fatalf("nodeA SyncControlPlane over HTTPS: %v", err)
	}

	// Embedded Go SDK (sdk/meshnet) with CACertPath joins over HTTPS + /tls/ws.
	sdkSrv := &meshnet.Server{
		ControlPlaneURL: srv.PublicURL(),
		BootstrapToken:  srv.JoinToken(),
		CACertPath:      pki.caPath,
		ListenAddrs:     []string{"/ip4/127.0.0.1/tcp/0"},
		AllowInsecure:   false,
	}
	if _, err := sdkSrv.Up(ctx); err != nil {
		t.Fatalf("meshnet.Server.Up with CACertPath: %v", err)
	}
	t.Cleanup(func() { _ = sdkSrv.Close() })

	// Hot-reload the server leaf certificate without restarting agentmesh-one.
	pki.rotateLeaf(t, 202)
	if err := srv.ReloadTLSCertificate(); err != nil {
		t.Fatalf("ReloadTLSCertificate: %v", err)
	}
	if got := fetchHTTPSCertSerial(t, srv.PublicURL(), pki.caPath); got != 202 {
		t.Fatalf("served cert serial after reload = %d, want 202", got)
	}

	// Existing node continues syncing over HTTPS, and a fresh node connects over
	// /tls/ws against the rotated certificate.
	if err := nodeA.SyncControlPlane(ctx); err != nil {
		t.Fatalf("nodeA SyncControlPlane after cert rotation: %v", err)
	}
	nodeB := newTLSTestNode(t, ctx, pki.caPath)
	if err := nodeB.EnrollBootstrap(ctx, srv.PublicURL(), srv.JoinToken()); err != nil {
		t.Fatalf("nodeB EnrollBootstrap after cert rotation: %v", err)
	}
	if got := nodeB.Host.Network().Connectedness(routerID); got != network.Connected {
		t.Fatalf("nodeB connectedness after cert rotation = %s, want Connected", got)
	}
}

// TestStandaloneControlPlaneNativeTLS verifies the separated-component topology:
// agentmesh-control-plane (--tls-cert/--tls-key) + agentmesh-router (--ca-cert)
// + agentmesh-node (--ca-cert), all with AllowInsecureControlPlane=false, plus
// live server certificate hot-reload.
func TestStandaloneControlPlaneNativeTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pki := newIntegrationPKI(t, 303)
	store, err := storage.NewSQLStore("sqlite", filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cpSrv, err := controlplane.NewServer(controlplane.Options{
		ListenAddr:            "127.0.0.1:0",
		TLSCertPath:           pki.certPath,
		TLSKeyPath:            pki.keyPath,
		AutoApproveEnrollment: true,
	}, store)
	if err != nil {
		t.Fatalf("controlplane.NewServer: %v", err)
	}
	if err := cpSrv.Start(); err != nil {
		t.Fatalf("controlplane.Start: %v", err)
	}
	t.Cleanup(func() { _ = cpSrv.Close() })

	// Seed roles and bootstrap tokens directly in the store.
	if err := store.SavePolicyDocument(ctx, []*api.PolicyRole{
		{Name: api.RoleRouter, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}},
		{Name: api.RoleNode, AllowedServices: []string{"*"}, AllowedTargets: []string{"*"}, AllowedPublish: []string{"*"}},
	}, nil, nil); err != nil {
		t.Fatalf("SavePolicyDocument: %v", err)
	}
	seedToken := func(plain, role string) {
		sum := sha256.Sum256([]byte(plain))
		h := hex.EncodeToString(sum[:])
		if err := store.SaveBootstrapToken(ctx, &storage.BootstrapToken{
			ID:        h,
			TokenHash: h,
			Role:      role,
			MaxUsages: 10,
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("SaveBootstrapToken(%s): %v", role, err)
		}
	}
	const (
		routerTok = "mesh_tok_tls_router"
		nodeTok   = "mesh_tok_tls_node"
	)
	seedToken(routerTok, api.RoleRouter)
	seedToken(nodeTok, api.RoleNode)

	cpURL := "https://" + cpSrv.Addr()

	// Router enrolls, leases, and syncs against private-CA HTTPS without --insecure-control-plane.
	rtr, err := router.NewRouter(ctx, router.Options{
		ControlPlaneURL:           cpURL,
		CACertPath:                pki.caPath,
		AllowInsecureControlPlane: false,
		ListenAddrs:               []string{"/ip4/127.0.0.1/tcp/0"},
		AllowLoopback:             true,
		KeysDBPath:                filepath.Join(t.TempDir(), "router.key"),
		BootstrapToken:            routerTok,
	})
	if err != nil {
		t.Fatalf("router.NewRouter: %v", err)
	}
	if err := rtr.Start(); err != nil {
		t.Fatalf("router.Start: %v", err)
	}
	t.Cleanup(func() { _ = rtr.Close() })

	waitForHTTPSActiveRouters(t, cpURL, pki.caPath, 1, 10*time.Second)

	// Node enrolls, connects to router, and syncs over HTTPS without --insecure-control-plane.
	n := newTLSTestNode(t, ctx, pki.caPath)
	if err := n.EnrollBootstrap(ctx, cpURL, nodeTok); err != nil {
		t.Fatalf("node EnrollBootstrap: %v", err)
	}
	if err := n.Store.SaveControlPlaneURL(cpURL); err != nil {
		t.Fatalf("SaveControlPlaneURL: %v", err)
	}
	if got := n.Host.Network().Connectedness(rtr.Host.ID()); got != network.Connected {
		t.Fatalf("node connectedness to router = %s, want Connected", got)
	}
	if err := n.SyncControlPlane(ctx); err != nil {
		t.Fatalf("node SyncControlPlane: %v", err)
	}

	// Rotate control-plane TLS leaf certificate and confirm live sync continues.
	pki.rotateLeaf(t, 404)
	if err := cpSrv.ReloadTLSCertificate(); err != nil {
		t.Fatalf("cpSrv.ReloadTLSCertificate: %v", err)
	}
	if got := fetchHTTPSCertSerial(t, cpURL, pki.caPath); got != 404 {
		t.Fatalf("served cert serial after reload = %d, want 404", got)
	}
	if err := n.SyncControlPlane(ctx); err != nil {
		t.Fatalf("node SyncControlPlane after cert rotation: %v", err)
	}
}
