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
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"
)

// TestFakeNodeACPCommandHelper echoes line-delimited JSON-RPC lines on stdin/stdout
// to exercise command-backed /mesh/acp/1.0.0 pass-through without absorbing protocol logic.
func TestFakeNodeACPCommandHelper(t *testing.T) {
	mode := os.Getenv("GO_WANT_FAKE_NODE_ACP_CMD")
	if mode == "" {
		return
	}
	if mode == "burst-exit" {
		_, _ = io.WriteString(os.Stdout, `{"ready":true}`+"\n")
		os.Exit(0)
	}
	if mode != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		_, _ = fmt.Fprintf(os.Stdout, `{"echo":%q,"env":%q}`+"\n", line, os.Getenv("ACP_TEST_TAG"))
	}
	os.Exit(0)
}

func TestACPService_CommandPassThroughAndTypeConfusion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	prov := r.startNode(t, ctx, r.routerAddrs)

	// Register an MCP service named "devbox" (NOT ACP).
	mcpSvc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_MCP, Name: "devbox"},
		Backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: "http://127.0.0.1:9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := prov.Services().Register(ctx, mcpSvc); err != nil {
		t.Fatal(err)
	}

	callerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = callerHost.Close() })
	if err := callerHost.Connect(ctx, peer.AddrInfo{ID: prov.Host.ID(), Addrs: prov.Host.Addrs()}); err != nil {
		t.Fatal(err)
	}

	mintCaller := func(svcType, svcName string) []byte {
		b := biscuit.NewBuilder(r.cpPriv)
		for _, f := range []biscuit.Fact{
			{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
			{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleNode)}}},
			{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}},
			api.MarkerFact(api.FactTargetUnrestricted),
			{Predicate: biscuit.Predicate{Name: api.FactGrantedServiceExact, IDs: []biscuit.Term{biscuit.String(svcType), biscuit.String(svcName)}}},
		} {
			if err := b.AddAuthorityFact(f); err != nil {
				t.Fatal(err)
			}
		}
		tok, err := b.Build()
		if err != nil {
			t.Fatal(err)
		}
		out, err := tok.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Unauthorized caller for acp://devbox MUST be refused at WithBiscuitAuth.
	sUnauth, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatalf("open unauth ACP stream: %v", err)
	}
	unauthBytes, _ := proto.Marshal(&api.AuthFrame{
		Biscuit:       mintCaller("mcp", "devbox"),
		TargetService: "acp://devbox",
	})
	_ = msgio.NewVarintWriter(sUnauth).WriteMsg(unauthBytes)
	unauthAckBytes, err := msgio.NewVarintReaderSize(sUnauth, 64*1024).ReadMsg()
	if err != nil {
		t.Fatalf("read unauth auth response: %v", err)
	}
	var unauthAck api.AuthResponse
	if err := proto.Unmarshal(unauthAckBytes, &unauthAck); err != nil || unauthAck.Success {
		t.Fatalf("expected unauthorized acp://devbox refused, got err=%v ack=%+v", err, &unauthAck)
	}
	_ = sUnauth.Close()

	// 2. Presenting valid mcp://devbox Biscuit over /mesh/acp/1.0.0 MUST reset stream (no type confusion).
	sTypeConf, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatalf("open type-confusion ACP stream: %v", err)
	}
	defer func() { _ = sTypeConf.Close() }()
	tcAuth, _ := proto.Marshal(&api.AuthFrame{
		Biscuit:       mintCaller("mcp", "devbox"),
		TargetService: "mcp://devbox",
	})
	_ = msgio.NewVarintWriter(sTypeConf).WriteMsg(tcAuth)
	_ = sTypeConf.SetReadDeadline(time.Now().Add(3 * time.Second))
	tcRd := msgio.NewVarintReaderSize(sTypeConf, 64*1024)
	if ackBytes, err := tcRd.ReadMsg(); err == nil {
		var ack api.AuthResponse
		if uErr := proto.Unmarshal(ackBytes, &ack); uErr != nil || !ack.Success {
			t.Fatalf("unexpected auth ack: %v %+v", uErr, &ack)
		}
		if _, err := tcRd.ReadMsg(); err == nil {
			t.Fatal("expected stream reset/EOF on non-ACP target over /mesh/acp/1.0.0")
		}
	}

	// 3. Register a command-backed ACPService ("mybox") and verify raw bidirectional NDJSON pass-through.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmdSvc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "mybox"},
		Backend: &api.RegisterServiceRequest_Command{
			Command: &api.CommandBackend{
				Command: []string{exe, "-test.run=TestFakeNodeACPCommandHelper"},
				Env:     map[string]string{"GO_WANT_FAKE_NODE_ACP_CMD": "1", "ACP_TEST_TAG": "passthrough-ok"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServiceFromRequest(ACP command): %v", err)
	}
	acpCmdSvc := cmdSvc.(*ACPService)
	if acpCmdSvc.ExternalIngressAllowed() {
		t.Fatal("ACPService.ExternalIngressAllowed() = true, want false")
	}
	if err := prov.Services().Register(ctx, cmdSvc); err != nil {
		t.Fatalf("Register(ACP command): %v", err)
	}

	// HTTP requests to a command-backed ACPService return 405 Method Not Allowed.
	rec := httptest.NewRecorder()
	cmdSvc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/acp", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HTTP to command-backed ACPService status = %d, want 405", rec.Code)
	}

	// Open authenticated /mesh/acp/1.0.0 stream and exchange raw JSON-RPC lines.
	sOK, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatalf("open valid ACP stream: %v", err)
	}
	defer func() { _ = sOK.Close() }()
	_ = sOK.SetDeadline(time.Now().Add(5 * time.Second))
	okAuth, _ := proto.Marshal(&api.AuthFrame{
		Biscuit:       mintCaller("acp", "mybox"),
		TargetService: "acp://mybox",
	})
	if err := msgio.NewVarintWriter(sOK).WriteMsg(okAuth); err != nil {
		t.Fatal(err)
	}
	okAckBytes, err := msgio.NewVarintReaderSize(sOK, 64*1024).ReadMsg()
	if err != nil {
		t.Fatalf("read valid ACP auth ack: %v", err)
	}
	var okAck api.AuthResponse
	if err := proto.Unmarshal(okAckBytes, &okAck); err != nil || !okAck.Success {
		t.Fatalf("valid ACP auth failed: %v %q", err, okAck.GetError())
	}

	if _, err := io.WriteString(sOK, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"); err != nil {
		t.Fatalf("write raw ACP line: %v", err)
	}
	line, err := bufio.NewReader(sOK).ReadString('\n')
	if err != nil {
		t.Fatalf("read echoed ACP line: %v", err)
	}
	if !strings.Contains(line, "initialize") || !strings.Contains(line, "passthrough-ok") {
		t.Fatalf("unexpected pass-through response: %q", line)
	}
	_ = sOK.CloseWrite()
}

func TestACPService_URLPassThroughAndConfigValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. CompleteNodeConfig permits type: acp without ingress, and refuses external ingress on acp.
	if _, err := CompleteNodeConfig(api.NodeConfig{
		Services: []api.ServiceConfig{{Type: "acp", Name: "devbox", TargetURL: "http://127.0.0.1:9999"}},
	}); err != nil {
		t.Fatalf("CompleteNodeConfig rejected valid private ACP service: %v", err)
	}
	if _, err := CompleteNodeConfig(api.NodeConfig{
		Services: []api.ServiceConfig{{
			Type:      "acp",
			Name:      "devbox",
			TargetURL: "http://127.0.0.1:9999",
			Ingress:   &api.IngressConfig{AuthMode: "edge"},
		}},
	}); err == nil {
		t.Fatal("CompleteNodeConfig must refuse external ingress on type: acp")
	}

	// 2. URL-backed ACPService reverse-proxies HTTP + SSE cleanly with immediate flushing.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"session/update\"}\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}`)
	}))
	defer backend.Close()

	svc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "devbox"},
		Backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: backend.URL},
	})
	if err != nil {
		t.Fatalf("NewServiceFromRequest(ACP URL): %v", err)
	}
	if err := svc.Init(ctx); err != nil {
		t.Fatalf("ACPService.Init: %v", err)
	}
	if svc.(*ACPService).ExternalIngressAllowed() {
		t.Fatal("URL-backed ACPService.ExternalIngressAllowed() = true, want false")
	}

	proxySrv := httptest.NewServer(svc.Handler())
	defer proxySrv.Close()

	resp, err := proxySrv.Client().Post(proxySrv.URL+"/acp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatalf("POST /acp: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"protocolVersion":1`) {
		t.Fatalf("POST /acp = (%d, %q), want (200, protocolVersion:1)", resp.StatusCode, string(body))
	}

	sseResp, err := proxySrv.Client().Get(proxySrv.URL + "/events")
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "session/update") {
		t.Fatalf("GET /events = (%d, %q), want (200, session/update)", sseResp.StatusCode, string(sseBody))
	}
}

func TestGatewayMCP_RestrictRemoteMCPAndWorkspaceLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	n := r.startNode(t, ctx, r.routerAddrs)

	lockedDir := t.TempDir()
	freeDir := t.TempDir()
	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		NodeConfig: &NodeConfigComplete{
			Gateway:    api.GatewayConfig{Mode: "both"},
			Workspaces: []api.WorkspaceRule{{Path: lockedDir, Mode: "mesh"}},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()
	rt.AttachNode(n, api.GatewayMode_GATEWAY_MODE_BOTH)

	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", "", "", "static-tok", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	defer func() {
		_ = agentSrv.Close()
		if opSrv != nil {
			_ = opSrv.Close()
		}
	}()

	// 1. Workspace lock blocks loosening in both CreateWrapSession and UpdateSessionRoute.
	if _, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude", Cwd: lockedDir, Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}); err == nil {
		t.Fatal("expected workspace-locked CreateWrapSession(public) to fail")
	}
	lockedSess, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude", Cwd: lockedDir, Mode: api.GatewayMode_GATEWAY_MODE_MESH, RestrictRemoteMcp: true,
	})
	if err != nil {
		t.Fatalf("CreateWrapSession(mesh): %v", err)
	}
	defer rt.RevokeWrapSession(lockedSess.GetSessionId())
	if err := rt.UpdateSessionRoute(&api.SetGatewayRouteRequest{
		SessionId: lockedSess.GetSessionId(), Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC,
	}); err == nil {
		t.Fatal("expected workspace-locked UpdateSessionRoute(public) to fail")
	}

	// 2. RestrictRemoteMcp=true hides remote mesh MCP tools even in both mode; false exposes them.
	listTools := func(llmToken string) map[string]bool {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:   "http://" + rt.BoundHTTPAddr + "/mcp",
			HTTPClient: &http.Client{Transport: &authHeaderTransport{base: http.DefaultTransport, token: llmToken}},
		}, nil)
		if err != nil {
			t.Fatalf("MCP connect: %v", err)
		}
		defer func() { _ = sess.Close() }()
		res, err := sess.ListTools(ctx, &mcp.ListToolsParams{})
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		out := make(map[string]bool, len(res.Tools))
		for _, tl := range res.Tools {
			out[tl.Name] = true
		}
		return out
	}

	roSess, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude", Cwd: freeDir, Mode: api.GatewayMode_GATEWAY_MODE_BOTH, RestrictRemoteMcp: true,
	})
	if err != nil {
		t.Fatalf("CreateWrapSession(restrict): %v", err)
	}
	defer rt.RevokeWrapSession(roSess.GetSessionId())
	roTools := listTools(roSess.GetLlmToken())
	for _, want := range []string{"get_gateway_status", "list_inference_providers", "get_usage_stats"} {
		if !roTools[want] {
			t.Errorf("restricted MCP session missing read-only tool %q", want)
		}
	}
	for _, forbidden := range []string{"call_remote_tool", "discover_remote_services"} {
		if roTools[forbidden] {
			t.Errorf("restricted MCP session MUST NOT expose remote mesh tool %q", forbidden)
		}
	}

	fullSess, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{
		Client: "claude", Cwd: freeDir, Mode: api.GatewayMode_GATEWAY_MODE_BOTH, RestrictRemoteMcp: false,
	})
	if err != nil {
		t.Fatalf("CreateWrapSession(full): %v", err)
	}
	defer rt.RevokeWrapSession(fullSess.GetSessionId())
	fullTools := listTools(fullSess.GetLlmToken())
	if !fullTools["call_remote_tool"] {
		t.Errorf("unrestricted MCP session missing call_remote_tool (got %v)", fullTools)
	}
}

func TestCheckCallerRevokedEnforcesBiscuitRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	prov := r.startNode(t, ctx, r.routerAddrs)

	callerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = callerHost.Close() })

	b := biscuit.NewBuilder(r.cpPriv)
	for _, f := range []biscuit.Fact{
		{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
		{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
		{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleNode)}}},
		{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}},
		api.MarkerFact(api.FactTargetUnrestricted),
		{Predicate: biscuit.Predicate{Name: api.FactGrantedServiceExact, IDs: []biscuit.Term{biscuit.String("acp"), biscuit.String("devbox")}}},
	} {
		if err := b.AddAuthorityFact(f); err != nil {
			t.Fatal(err)
		}
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	rawTok, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	reqCtx := RequestContext{
		PeerID:   callerHost.ID(),
		Protocol: string(api.ACPProtocolID),
		Target:   "acp://devbox",
	}
	verified, err := prov.verifyBiscuitTokenDetailed(rawTok, reqCtx)
	if err != nil {
		t.Fatalf("verifyBiscuitTokenDetailed failed: %v", err)
	}
	if len(verified.revocationIDs) == 0 {
		t.Fatal("expected verified.revocationIDs to be populated")
	}
	if err := prov.checkCallerRevoked(callerHost.ID(), verified.actorNode, verified.revocationIDs); err != nil {
		t.Fatalf("checkCallerRevoked before revocation = %v, want nil", err)
	}

	// Revoke ONLY the Biscuit token (do NOT ban callerHost in revokedPeers).
	if _, err := prov.RevokeBiscuitToken(rawTok, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("RevokeBiscuitToken: %v", err)
	}
	if err := prov.checkCallerRevoked(callerHost.ID(), verified.actorNode, verified.revocationIDs); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("checkCallerRevoked after biscuit revocation = %v, want revoked error", err)
	}
}

func TestACPService_TeardownCancelsActivePassThroughAndReleasesSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	prov := r.startNode(t, ctx, r.routerAddrs)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rawSvc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "tdbox"},
		Backend: &api.RegisterServiceRequest_Command{
			Command: &api.CommandBackend{
				Command: []string{exe, "-test.run=TestFakeNodeACPCommandHelper"},
				Env:     map[string]string{"GO_WANT_FAKE_NODE_ACP_CMD": "1", "ACP_TEST_TAG": "td"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	acpSvc := rawSvc.(*ACPService)
	if err := prov.Services().Register(ctx, acpSvc); err != nil {
		t.Fatal(err)
	}

	callerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = callerHost.Close() })
	if err := callerHost.Connect(ctx, peer.AddrInfo{ID: prov.Host.ID(), Addrs: prov.Host.Addrs()}); err != nil {
		t.Fatal(err)
	}

	b := biscuit.NewBuilder(r.cpPriv)
	for _, f := range []biscuit.Fact{
		{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
		{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(callerHost.ID().String())}}},
		{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(api.RoleNode)}}},
		{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}},
		api.MarkerFact(api.FactTargetUnrestricted),
		{Predicate: biscuit.Predicate{Name: api.FactGrantedServiceExact, IDs: []biscuit.Term{biscuit.String("acp"), biscuit.String("tdbox")}}},
	} {
		if err := b.AddAuthorityFact(f); err != nil {
			t.Fatal(err)
		}
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	s, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	authBytes, _ := proto.Marshal(&api.AuthFrame{Biscuit: tokBytes, TargetService: "acp://tdbox"})
	if err := msgio.NewVarintWriter(s).WriteMsg(authBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := msgio.NewVarintReaderSize(s, 64*1024).ReadMsg(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(s, `{"ping":1}`+"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(s).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	// Teardown must cancel the active pass-through stream and release the slot promptly.
	if err := acpSvc.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if got := len(acpSvc.sessionSlots()); got != 0 {
		t.Fatalf("session slots still occupied after Teardown: %d, want 0", got)
	}
}

type blockingACPStream struct {
	network.Stream
	blockWrite bool
	blockRead  bool
	resetOnce  sync.Once
	resetCh    chan struct{}
}

func newBlockingACPStream(blockRead, blockWrite bool) *blockingACPStream {
	return &blockingACPStream{
		blockRead:  blockRead,
		blockWrite: blockWrite,
		resetCh:    make(chan struct{}),
	}
}

func (s *blockingACPStream) Read(_ []byte) (int, error) {
	if !s.blockRead {
		return 0, io.EOF
	}
	<-s.resetCh
	return 0, network.ErrReset
}

func (s *blockingACPStream) Write(p []byte) (int, error) {
	if !s.blockWrite {
		return len(p), nil
	}
	<-s.resetCh
	return 0, network.ErrReset
}

func (s *blockingACPStream) Close() error      { return nil }
func (s *blockingACPStream) CloseWrite() error { return nil }
func (s *blockingACPStream) Reset() error {
	s.resetOnce.Do(func() { close(s.resetCh) })
	return nil
}

func TestACPService_TeardownWaitGroupRaceAndStalledDrain(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("concurrent HandleStreamPassThrough and Teardown", func(t *testing.T) {
		for range 10 {
			rawSvc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
				Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "racebox"},
				Backend: &api.RegisterServiceRequest_Command{
					Command: &api.CommandBackend{
						Command: []string{exe, "-test.run=TestFakeNodeACPCommandHelper"},
						Env:     map[string]string{"GO_WANT_FAKE_NODE_ACP_CMD": "burst-exit"},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			svc := rawSvc.(*ACPService)

			var wg sync.WaitGroup
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					st := newBlockingACPStream(true, false)
					svc.HandleStreamPassThrough(st, RequestContext{}, nil)
				}()
			}
			if err := svc.Teardown(); err != nil {
				t.Fatalf("Teardown: %v", err)
			}
			wg.Wait()
			if got := len(svc.sessionSlots()); got != 0 {
				t.Fatalf("occupied slots after Teardown = %d, want 0", got)
			}
		}
	})

	t.Run("stalled write and unclosed client read unblock and free slot", func(t *testing.T) {
		origTimeout := acpStreamDrainTimeout
		acpStreamDrainTimeout = 50 * time.Millisecond
		t.Cleanup(func() { acpStreamDrainTimeout = origTimeout })

		rawSvc, err := NewServiceFromRequest(&api.RegisterServiceRequest{
			Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "stallbox"},
			Backend: &api.RegisterServiceRequest_Command{
				Command: &api.CommandBackend{
					Command: []string{exe, "-test.run=TestFakeNodeACPCommandHelper"},
					Env:     map[string]string{"GO_WANT_FAKE_NODE_ACP_CMD": "burst-exit"},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		svc := rawSvc.(*ACPService)
		t.Cleanup(func() { _ = svc.Teardown() })

		// Stream whose Write() stalls on full yamux window and whose Read() never gets FIN on Close().
		st := newBlockingACPStream(true, true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			svc.HandleStreamPassThrough(st, RequestContext{}, nil)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = st.Reset()
			t.Fatal("HandleStreamPassThrough deadlocked on stalled stream write/read")
		}
		if got := len(svc.sessionSlots()); got != 0 {
			t.Fatalf("occupied slots after stalled stream = %d, want 0", got)
		}
	})
}
