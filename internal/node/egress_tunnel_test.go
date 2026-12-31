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
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p"
	gostream "github.com/libp2p/go-libp2p-gostream"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/multiformats/go-multiaddr"
)

func startTestTLSServer(t *testing.T, dnsName string, upstreamHits *atomic.Int32) (string, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if line == "PING\n" {
					_, _ = io.WriteString(conn, "PONG\n")
				}
			}(c)
		}
	}()

	return ln.Addr().String(), pool
}

func TestEgressTCPTunnelEndToEnd(t *testing.T) {
	var upstreamHits atomic.Int32
	tlsAddr, rootPool := startTestTLSServer(t, "pg.internal.example", &upstreamHits)

	svc, err := newEgressService(&api.EgressDestination{
		Name:      "pg.internal.example",
		Mode:      api.EgressMode_EGRESS_MODE_TCP,
		Ports:     []uint32{5432},
		TargetUrl: "https://" + tlsAddr,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("newEgressService: %v", err)
	}

	t.Run("disallowed port is rejected before hijacking or dialing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodConnect, "http://pg.internal.example:6379", nil)
		rec := httptest.NewRecorder()
		svc.ServeTunnel(context.Background(), rec, req, 6379)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d, want 403", rec.Code)
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("upstream should not have been dialed on disallowed port")
		}
	})

	t.Run("HTTP-mode destination rejects TCP tunnel", func(t *testing.T) {
		httpSvc, err := newEgressService(&api.EgressDestination{
			Name:      "api.internal.example",
			Mode:      api.EgressMode_EGRESS_MODE_HTTP,
			TargetUrl: "https://" + tlsAddr,
		}, t.TempDir())
		if err != nil {
			t.Fatalf("newEgressService: %v", err)
		}
		req := httptest.NewRequest(http.MethodConnect, "http://api.internal.example:443", nil)
		rec := httptest.NewRecorder()
		httpSvc.ServeTunnel(context.Background(), rec, req, 443)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d, want 403", rec.Code)
		}
	})

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		svc.ServeTunnel(r.Context(), w, r, 5432)
	}))
	defer proxySrv.Close()
	proxyHostPort := strings.TrimPrefix(proxySrv.URL, "http://")

	dialTunnel := func(t *testing.T) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", proxyHostPort, 5*time.Second)
		if err != nil {
			t.Fatalf("Dial proxy: %v", err)
		}
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: "pg.internal.example:5432"},
			Host:   "pg.internal.example:5432",
			Header: make(http.Header),
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			t.Fatalf("Write CONNECT: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			t.Fatalf("CONNECT status = %d", resp.StatusCode)
		}
		return conn
	}

	t.Run("mismatched SNI is refused before dialing upstream", func(t *testing.T) {
		before := upstreamHits.Load()
		conn := dialTunnel(t)
		defer func() { _ = conn.Close() }()

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: "wrong.internal.example",
			RootCAs:    rootPool,
		})
		if err := tlsConn.Handshake(); err == nil {
			t.Fatalf("expected TLS handshake with mismatched SNI to fail")
		}
		if upstreamHits.Load() != before {
			t.Fatalf("upstream should not have been dialed when SNI mismatches")
		}
	})

	t.Run("matching SNI splices TLS stream end-to-end", func(t *testing.T) {
		conn := dialTunnel(t)
		defer func() { _ = conn.Close() }()

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: "pg.internal.example",
			RootCAs:    rootPool,
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("TLS handshake failed: %v", err)
		}
		if _, err := io.WriteString(tlsConn, "PING\n"); err != nil {
			t.Fatalf("Write PING: %v", err)
		}
		reply, err := bufio.NewReader(tlsConn).ReadString('\n')
		if err != nil {
			t.Fatalf("Read PONG: %v", err)
		}
		if reply != "PONG\n" {
			t.Fatalf("got reply %q, want PONG\\n", reply)
		}
	})
}

func TestIsForbiddenEgressAddrRanges(t *testing.T) {
	forbidden := []string{
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.1.2.3",
		"192.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"240.0.0.1",
		"::1",
		"fe80::1",
		"64:ff9b::a9fe:a9fe",
		"2001:db8::1",
		"2002:7f00:0001::1",
	}
	for _, s := range forbidden {
		ip := netip.MustParseAddr(s)
		if !isForbiddenEgressAddr(ip, false) {
			t.Errorf("expected %s to be forbidden when allowLocal=false", s)
		}
	}
	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if isForbiddenEgressAddr(ip, false) {
			t.Errorf("expected %s to be allowed when allowLocal=false", s)
		}
	}
}

func TestHandleConnectTunnelRequiredLabels(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://pg.internal.example:5432", nil)
	req.Host = "pg.internal.example:5432"
	req.Header.Set(api.HeaderMeshRequiredLabels, ",,")
	handleConnectTunnel(nil, rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed X-Mesh-Required-Labels on CONNECT: got %d, want 400", rec.Code)
	}
}

// A CONNECT tries every provider of the destination, so its answer weighs
// the label gate's error for each. It answers as the egress proxy does for
// one: a refusal names the check that failed, an authorizer that stopped at
// a run limit is not reported as a denial, and a provider that never
// answered decides the answer only when no provider did.
func TestConnectRefusalAnswersLikeTheEgressProxy(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := peer.ID("provider-peer-id")
	const service = "egress://pg.example"
	mint := func(roles []*api.PolicyRole, region string) []byte {
		t.Helper()
		b, err := identity.MintBootstrapBiscuitToken(cpPriv, provider, api.RoleNode, time.Now().Add(time.Hour), roles, map[string]string{"region": region})
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		return b
	}
	grant := []*api.PolicyRole{{Name: api.RoleNode, AllowedPublish: []string{service}}}
	required := map[string]string{"region": "eu"}
	trusted := []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}}
	refusal := func(n *AgentMeshNode, providerBiscuit []byte, want error) error {
		t.Helper()
		err := n.checkProvider(providerBiscuit, provider, required, service)
		if !errors.Is(err, want) {
			t.Fatalf("checkProvider = %v, want an error wrapping %v", err, want)
		}
		return err
	}
	node := &AgentMeshNode{trustedKeys: trusted, BiscuitTimeout: 500 * time.Millisecond}
	notGranted := refusal(node, mint(nil, "eu"), ErrProviderNotGranted)
	labelsMissing := refusal(node, mint(grant, "na"), ErrLabelsNotSatisfied)
	timedOut := refusal(&AgentMeshNode{trustedKeys: trusted, BiscuitTimeout: time.Nanosecond}, mint(grant, "eu"), datalog.ErrWorldRunLimitTimeout)
	overLimit := refusal(&AgentMeshNode{trustedKeys: trusted, BiscuitTimeout: 500 * time.Millisecond, MeshPolicyRules: authorizerFactLimitRules()}, mint(grant, "eu"), datalog.ErrWorldRunLimitMaxFacts)
	unreachable := fmt.Errorf("provider %s labels unverifiable: %w: %w", provider, ErrProviderUnreachable, errors.New("no addresses"))

	tests := []struct {
		name      string
		errs      []error
		status    int
		text      string
		errorType string
	}{
		{"provider not granted the destination", []error{notGranted}, http.StatusForbidden, "Forbidden: provider is not granted egress://pg.example", proxyStatusDenied},
		{"required label not attested", []error{labelsMissing}, http.StatusForbidden, "Required labels not attested by provider", proxyStatusDenied},
		{"authorizer timed out", []error{timedOut}, http.StatusGatewayTimeout, "Gateway Timeout: the provider's credential was not checked in time", proxyStatusInternalError},
		{"authorizer over its facts limit", []error{overLimit}, http.StatusInternalServerError, "Internal Server Error: the provider's credential exceeds the authorizer's limits", proxyStatusInternalError},
		{"a timeout, which a retry may pass, outranks the facts limit", []error{overLimit, timedOut}, http.StatusGatewayTimeout, "Gateway Timeout: the provider's credential was not checked in time", proxyStatusInternalError},
		{"a refusal outranks a timeout and a silent provider", []error{unreachable, timedOut, labelsMissing}, http.StatusForbidden, "Required labels not attested by provider", proxyStatusDenied},
		{"providers refused for different checks", []error{notGranted, labelsMissing}, http.StatusForbidden, "Forbidden: no provider of egress://pg.example passed the label gate", proxyStatusDenied},
		{"no provider answered", []error{unreachable, unreachable}, http.StatusBadGateway, "Bad Gateway: no provider answered", proxyStatusDestinationUnreachable},
		{"no provider could be tried", nil, http.StatusBadGateway, "Bad Gateway: no provider answered", proxyStatusDestinationUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, text, errorType := connectRefusal(tt.errs, required, nil, service)
			if status != tt.status || text != tt.text || errorType != tt.errorType {
				t.Errorf("connectRefusal = %d %q %s, want %d %q %s", status, text, errorType, tt.status, tt.text, tt.errorType)
			}
		})
	}
}

func TestForwardConnectTunnelOverLimitedRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	relayHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.DisableRelay())
	if err != nil {
		t.Fatalf("relay host: %v", err)
	}
	t.Cleanup(func() { _ = relayHost.Close() })
	if _, err := relay.New(relayHost); err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	relayInfo := peer.AddrInfo{ID: relayHost.ID(), Addrs: relayHost.Addrs()}

	// Provider and consumer connect exclusively via the circuit relay (Limited conn),
	// mirroring NAT / Cloud Run deployments with no direct peer-to-peer route.
	providerHost, err := libp2p.New(libp2p.NoListenAddrs, libp2p.EnableRelay())
	if err != nil {
		t.Fatalf("provider host: %v", err)
	}
	t.Cleanup(func() { _ = providerHost.Close() })
	if err := providerHost.Connect(ctx, relayInfo); err != nil {
		t.Fatalf("provider connect relay: %v", err)
	}
	if _, err := client.Reserve(ctx, providerHost, relayInfo); err != nil {
		t.Fatalf("provider reserve relay: %v", err)
	}

	consumerHost, err := libp2p.New(libp2p.NoListenAddrs, libp2p.EnableRelay())
	if err != nil {
		t.Fatalf("consumer host: %v", err)
	}
	t.Cleanup(func() { _ = consumerHost.Close() })
	if err := consumerHost.Connect(ctx, relayInfo); err != nil {
		t.Fatalf("consumer connect relay: %v", err)
	}
	circuitMA, err := multiaddr.NewMultiaddr("/p2p/" + relayHost.ID().String() + "/p2p-circuit")
	if err != nil {
		t.Fatalf("circuit multiaddr: %v", err)
	}
	if err := consumerHost.Connect(ctx, peer.AddrInfo{
		ID:    providerHost.ID(),
		Addrs: []multiaddr.Multiaddr{relayHost.Addrs()[0].Encapsulate(circuitMA)},
	}); err != nil {
		t.Fatalf("consumer connect provider via relay: %v", err)
	}
	if got := consumerHost.Network().Connectedness(providerHost.ID()); got != network.Limited {
		t.Fatalf("connectedness = %v, want Limited (relayed)", got)
	}

	var upstreamHits atomic.Int32
	tlsAddr, rootPool := startTestTLSServer(t, "pg.internal.example", &upstreamHits)
	tcpSvc, err := newEgressService(&api.EgressDestination{
		Name:      "pg.internal.example",
		Mode:      api.EgressMode_EGRESS_MODE_TCP,
		Ports:     []uint32{5432},
		TargetUrl: "https://" + tlsAddr,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("newEgressService: %v", err)
	}

	meshLn, err := gostream.Listen(providerHost, "/libp2p-http")
	if err != nil {
		t.Fatalf("gostream.Listen: %v", err)
	}
	t.Cleanup(func() { _ = meshLn.Close() })

	providerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/egress/github.com" {
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			if r.URL.Path == "/egress/pg.internal.example" && strings.EqualFold(r.Header.Get("Upgrade"), HeaderMeshTunnelUpgrade) {
				tcpSvc.ServeTunnel(r.Context(), w, r, 5432)
				return
			}
			http.NotFound(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = providerSrv.Serve(meshLn) }()
	t.Cleanup(func() { _ = providerSrv.Close() })

	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	consumerBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, consumerHost.ID(), api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken: %v", err)
	}
	consumerNode := &AgentMeshNode{
		Host:        consumerHost,
		trustedKeys: []TrustedKey{{Key: cpPub}},
	}

	t.Run("relayed policy denial returns 403 with Proxy-Status", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "http://github.com:443", nil)
		req.Host = "github.com:443"
		forwardConnectTunnelToPeer(consumerNode, rec, req, providerHost.ID(), "github.com", 443, consumerBiscuit)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d (%q), want 403", rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		if ps := rec.Header().Get("Proxy-Status"); !strings.Contains(ps, "agentmesh-node; error=http_request_denied") {
			t.Fatalf("Proxy-Status = %q, want agentmesh-node; error=http_request_denied", ps)
		}
	})

	t.Run("relayed allowed TCP tunnel splices TLS end-to-end", func(t *testing.T) {
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwardConnectTunnelToPeer(consumerNode, w, r, providerHost.ID(), "pg.internal.example", 5432, consumerBiscuit)
		}))
		defer proxySrv.Close()

		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 5*time.Second)
		if err != nil {
			t.Fatalf("Dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: "pg.internal.example:5432"},
			Host:   "pg.internal.example:5432",
			Header: make(http.Header),
		}
		if err := req.Write(conn); err != nil {
			t.Fatalf("Write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: "pg.internal.example",
			RootCAs:    rootPool,
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("TLS handshake over relayed tunnel failed: %v", err)
		}
		if _, err := io.WriteString(tlsConn, "PING\n"); err != nil {
			t.Fatalf("Write PING: %v", err)
		}
		reply, err := bufio.NewReader(tlsConn).ReadString('\n')
		if err != nil {
			t.Fatalf("Read PONG: %v", err)
		}
		if reply != "PONG\n" {
			t.Fatalf("got reply %q, want PONG\\n", reply)
		}
	})
}

func TestStartIngressServer_PreservesEgressTunnelPortAcrossHeaderStrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	provider, cleanupProvider := startBareNode(t, ctx)
	defer cleanupProvider()
	caller, cleanupCaller := startBareNode(t, ctx)
	defer cleanupCaller()

	enrollUnderRoot(t, provider, caller)

	if err := caller.Host.Connect(ctx, peer.AddrInfo{ID: provider.Host.ID(), Addrs: provider.Host.Addrs()}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := caller.VerifyProvider(ctx, provider.Host.ID(), nil, ""); err != nil {
		t.Fatalf("VerifyProvider handshake: %v", err)
	}

	var upstreamHits atomic.Int32
	tlsAddr, rootPool := startTestTLSServer(t, "t3-devbox.internal", &upstreamHits)
	tcpSvc, err := newEgressServiceForNode(provider, &api.EgressDestination{
		Name:      "t3-devbox.internal",
		Mode:      api.EgressMode_EGRESS_MODE_TCP,
		Ports:     []uint32{8443},
		TargetUrl: "https://" + tlsAddr,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("newEgressServiceForNode: %v", err)
	}
	if err := tcpSvc.Init(ctx); err != nil {
		t.Fatalf("tcpSvc.Init: %v", err)
	}
	provider.services.insertService(tcpSvc)

	callerBiscuit, err := caller.Store.LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}

	t.Run("allowed logical port succeeds even when target_url uses a different local port", func(t *testing.T) {
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwardConnectTunnelToPeer(caller, w, r, provider.Host.ID(), "t3-devbox.internal", 8443, callerBiscuit)
		}))
		defer proxySrv.Close()

		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 5*time.Second)
		if err != nil {
			t.Fatalf("Dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: "t3-devbox.internal:8443"},
			Host:   "t3-devbox.internal:8443",
			Header: make(http.Header),
		}
		if err := req.Write(conn); err != nil {
			t.Fatalf("Write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: "t3-devbox.internal",
			RootCAs:    rootPool,
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("TLS handshake failed: %v", err)
		}
		if _, err := io.WriteString(tlsConn, "PING\n"); err != nil {
			t.Fatalf("Write PING: %v", err)
		}
		reply, err := bufio.NewReader(tlsConn).ReadString('\n')
		if err != nil {
			t.Fatalf("Read PONG: %v", err)
		}
		if reply != "PONG\n" {
			t.Fatalf("got reply %q, want PONG\\n", reply)
		}
	})

	t.Run("disallowed logical port is rejected with 403", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "http://t3-devbox.internal:3773", nil)
		req.Host = "t3-devbox.internal:3773"
		forwardConnectTunnelToPeer(caller, rec, req, provider.Host.ID(), "t3-devbox.internal", 3773, callerBiscuit)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d (%q), want 403", rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	})

	t.Run("missing X-Mesh-Egress-Port header is rejected with 400", func(t *testing.T) {
		meshConn, err := gostream.Dial(ctx, caller.Host, provider.Host.ID(), "/libp2p-http")
		if err != nil {
			t.Fatalf("gostream.Dial: %v", err)
		}
		defer func() { _ = meshConn.Close() }()

		rawReq := fmt.Sprintf("GET /egress/t3-devbox.internal HTTP/1.1\r\nHost: t3-devbox.internal:8443\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n\r\n",
			HeaderMeshTunnelUpgrade,
			api.HeaderMeshBiscuit,
			base64.StdEncoding.EncodeToString(callerBiscuit),
		)
		if _, err := io.WriteString(meshConn, rawReq); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(meshConn), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("got status %d, want 400", resp.StatusCode)
		}
	})
}

func TestEgressTunnelSmugglingRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var upstreamHits atomic.Int32
	tlsAddr, _ := startTestTLSServer(t, "pg.internal.example", &upstreamHits)
	tcpSvc, err := newEgressService(&api.EgressDestination{
		Name:      "pg.internal.example",
		Mode:      api.EgressMode_EGRESS_MODE_TCP,
		Ports:     []uint32{5432},
		TargetUrl: "https://" + tlsAddr,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("newEgressService: %v", err)
	}
	if err := tcpSvc.Init(ctx); err != nil {
		t.Fatalf("tcpSvc.Init: %v", err)
	}

	t.Run("EgressService handler refuses Upgrade without authorized tunnel context", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("Upgrade", HeaderMeshTunnelUpgrade)
		req.Header.Set(HeaderMeshEgressPort, "5432")
		tcpSvc.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("handleLocalEgress refuses Upgrade: mesh-tcp-tunnel smuggling", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/egress/pg.internal.example/query", nil)
		req.Header.Set("Upgrade", HeaderMeshTunnelUpgrade)
		req.Header.Set(HeaderMeshEgressPort, "5432")
		handleLocalEgress(&AgentMeshNode{}, rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestForwardConnectTunnelHalfCloseAndHandshakeTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	callerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("callerHost: %v", err)
	}
	t.Cleanup(func() { _ = callerHost.Close() })

	providerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("providerHost: %v", err)
	}
	t.Cleanup(func() { _ = providerHost.Close() })

	if err := callerHost.Connect(ctx, peer.AddrInfo{ID: providerHost.ID(), Addrs: providerHost.Addrs()}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	callerBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, callerHost.ID(), api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken: %v", err)
	}
	callerNode := &AgentMeshNode{
		Host:        callerHost,
		trustedKeys: []TrustedKey{{Key: cpPub}},
	}

	t.Run("client half-close preserves streaming server response without RST", func(t *testing.T) {
		providerHost.SetStreamHandler("/libp2p-http", func(s network.Stream) {
			defer func() { _ = s.Close() }()
			br := bufio.NewReader(s)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(s, "HTTP/1.1 200 Connection Established\r\n\r\n")
			// Wait until the client sends its payload AND half-closes (EOF).
			reqBody, err := io.ReadAll(br)
			if err != nil || string(reqBody) != "REQUEST-PAYLOAD" {
				return
			}
			// Stream response chunks AFTER receiving client FIN.
			for i := range 4 {
				time.Sleep(15 * time.Millisecond)
				_, _ = fmt.Fprintf(s, "chunk-%d\n", i)
			}
			_ = s.CloseWrite()
		})
		t.Cleanup(func() { providerHost.RemoveStreamHandler("/libp2p-http") })

		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwardConnectTunnelToPeer(callerNode, w, r, providerHost.ID(), "stream.internal.example", 443, callerBiscuit)
		}))
		defer proxySrv.Close()

		rawConn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = rawConn.Close() }()
		tcpConn := rawConn.(*net.TCPConn)

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: "stream.internal.example:443"},
			Host:   "stream.internal.example:443",
			Header: make(http.Header),
		}
		if err := req.Write(tcpConn); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(tcpConn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatalf("read CONNECT response: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}

		if _, err := io.WriteString(tcpConn, "REQUEST-PAYLOAD"); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		if err := tcpConn.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}

		_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read streaming response after half-close: %v", err)
		}
		want := "chunk-0\nchunk-1\nchunk-2\nchunk-3\n"
		if string(got) != want {
			t.Fatalf("got response %q, want %q", string(got), want)
		}
	})

	t.Run("stalled tunnel handshake times out with 502", func(t *testing.T) {
		origTimeout := tunnelHandshakeTimeout
		tunnelHandshakeTimeout = 150 * time.Millisecond
		t.Cleanup(func() { tunnelHandshakeTimeout = origTimeout })

		hangDone := make(chan struct{})
		t.Cleanup(func() { close(hangDone) })
		providerHost.SetStreamHandler("/libp2p-http", func(s network.Stream) {
			defer func() { _ = s.Reset() }()
			<-hangDone
		})
		t.Cleanup(func() { providerHost.RemoveStreamHandler("/libp2p-http") })

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "http://hang.internal.example:443", nil)
		req.Host = "hang.internal.example:443"
		start := time.Now()
		forwardConnectTunnelToPeer(callerNode, rec, req, providerHost.ID(), "hang.internal.example", 443, callerBiscuit)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled handshake took %v, expected prompt timeout", elapsed)
		}
	})
}
