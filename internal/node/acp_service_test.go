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
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestHandleACPStream_TypeConfusionRefused(t *testing.T) {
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
	if err := prov.RegisterServiceInstance(ctx, mcpSvc); err != nil {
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
	unauthRd := msgio.NewVarintReaderSize(sUnauth, 64*1024)
	unauthAckBytes, err := unauthRd.ReadMsg()
	if err != nil {
		t.Fatalf("read unauth auth response: %v", err)
	}
	var unauthAck api.AuthResponse
	if err := proto.Unmarshal(unauthAckBytes, &unauthAck); err != nil || unauthAck.Success {
		t.Fatalf("expected unauthorized acp://devbox refused, got err=%v ack=%+v", err, &unauthAck)
	}
	_ = sUnauth.Close()

	// 2. Present a valid Biscuit authorizing mcp://devbox over /mesh/acp/1.0.0.
	// HandleACPStream MUST reset the stream instead of dispatching to MCP.
	// Over QUIC/yamux, s.Reset() immediately after AuthResponse may discard the
	// buffered AuthResponse frame too, so either the first or second read must fail.
	s, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatalf("open ACP stream: %v", err)
	}
	defer func() { _ = s.Close() }()

	authBytes, _ := proto.Marshal(&api.AuthFrame{
		Biscuit:       mintCaller("mcp", "devbox"),
		TargetService: "mcp://devbox",
	})
	w := msgio.NewVarintWriter(s)
	if err := w.WriteMsg(authBytes); err != nil {
		t.Fatal(err)
	}
	rd := msgio.NewVarintReaderSize(s, 64*1024)
	_ = s.SetReadDeadline(time.Now().Add(3 * time.Second))
	ackBytes, err := rd.ReadMsg()
	if err == nil {
		var ack api.AuthResponse
		if uErr := proto.Unmarshal(ackBytes, &ack); uErr != nil || !ack.Success {
			t.Fatalf("auth ack failed: %v %q", uErr, ack.GetError())
		}
		if _, err := rd.ReadMsg(); err == nil {
			t.Fatal("expected stream reset/EOF on non-ACP target over /mesh/acp/1.0.0")
		}
	}

	// 3. Positive control: a registered acp://mybox service answers ACPGetInfoRequest
	// cleanly over /mesh/acp/1.0.0 for an authorized caller (explicitly allowed on a node-only host).
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName: "mybox",
		PeerID:      prov.Host.ID().String(),
		Config: api.ACPConfig{
			Enabled:           true,
			AllowedRoots:      []string{t.TempDir()},
			AllowedPrincipals: []string{"node:" + callerHost.ID().String()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sup.Close() })
	if err := prov.RegisterServiceInstance(ctx, NewACPService(sup, "test acp")); err != nil {
		t.Fatal(err)
	}
	sOK, err := callerHost.NewStream(ctx, prov.Host.ID(), api.ACPProtocolID)
	if err != nil {
		t.Fatalf("open valid ACP stream: %v", err)
	}
	defer func() { _ = sOK.Close() }()
	okAuthBytes, _ := proto.Marshal(&api.AuthFrame{
		Biscuit:       mintCaller("acp", "mybox"),
		TargetService: "acp://mybox",
	})
	okW := msgio.NewVarintWriter(sOK)
	if err := okW.WriteMsg(okAuthBytes); err != nil {
		t.Fatal(err)
	}
	okR := msgio.NewVarintReaderSize(sOK, acp.MaxStreamFrameBytes)
	okAckBytes, err := okR.ReadMsg()
	if err != nil {
		t.Fatalf("read valid ACP auth ack: %v", err)
	}
	var okAck api.AuthResponse
	if err := proto.Unmarshal(okAckBytes, &okAck); err != nil || !okAck.Success {
		t.Fatalf("valid ACP auth failed: %v %q", err, okAck.GetError())
	}
	getInfoBytes, _ := proto.Marshal(&api.ACPStreamClientFrame{
		RequestId: "info-1",
		Payload:   &api.ACPStreamClientFrame_GetInfo{GetInfo: &api.ACPGetInfoRequest{}},
	})
	if err := okW.WriteMsg(getInfoBytes); err != nil {
		t.Fatal(err)
	}
	infoBytes, err := okR.ReadMsg()
	if err != nil {
		t.Fatalf("read ACP info frame: %v", err)
	}
	var srvFrame api.ACPStreamServerFrame
	if err := proto.Unmarshal(infoBytes, &srvFrame); err != nil {
		t.Fatalf("unmarshal server frame: %v", err)
	}
	if srvFrame.GetInfo().GetServiceName() != "mybox" {
		t.Fatalf("info.service_name = %q, want mybox", srvFrame.GetInfo().GetServiceName())
	}
}

func TestGatewayOperatorSocket_ACPServePairAndStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dataDir := t.TempDir()
	repoDir := filepath.Join(t.TempDir(), "myrepo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	opSock := filepath.Join(dataDir, "operator.sock")

	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: dataDir,
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "public"},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, "test-api-token", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	defer func() {
		_ = agentSrv.Close()
		if opSrv != nil {
			_ = opSrv.Close()
		}
	}()

	opClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, "unix", opSock)
			},
		},
	}

	// 1. Register an ad-hoc directory-scoped ACP service via operator.sock.
	serveBody, _ := protojson.Marshal(&api.ACPServeRequest{
		ServiceName:     "myrepo",
		Dir:             repoDir,
		RequirePairCode: true,
	})
	resp, err := opClient.Post("http://localhost/acp/serve", "application/json", bytes.NewReader(serveBody))
	if err != nil {
		t.Fatalf("POST /acp/serve: %v", err)
	}
	rawServe, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /acp/serve status=%d body=%s", resp.StatusCode, string(rawServe))
	}
	var serveResp api.ACPServeResponse
	if err := protojson.Unmarshal(rawServe, &serveResp); err != nil {
		t.Fatalf("unmarshal ACPServeResponse: %v", err)
	}
	if serveResp.GetServiceName() != "myrepo" {
		t.Fatalf("service_name = %q, want myrepo", serveResp.GetServiceName())
	}

	// 2. Check GET /acp/status lists the registered service.
	stResp, err := opClient.Get("http://localhost/acp/status")
	if err != nil {
		t.Fatalf("GET /acp/status: %v", err)
	}
	rawSt, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /acp/status status=%d body=%s", stResp.StatusCode, string(rawSt))
	}
	var acpSt api.ACPStatusResponse
	if err := protojson.Unmarshal(rawSt, &acpSt); err != nil {
		t.Fatalf("unmarshal ACPStatusResponse: %v", err)
	}
	if !acpSt.GetEnabled() || len(acpSt.GetServices()) != 1 {
		t.Fatalf("expected 1 enabled ACP service, got %+v", &acpSt)
	}

	// 3. Mint a pairing link + one-time pair code via POST /acp/pair.
	pairBody, _ := protojson.Marshal(&api.ACPPairRequest{
		ServiceName:     "myrepo",
		RequirePairCode: true,
		WebappUrl:       "https://connect.sam-mesh.dev",
	})
	pResp, err := opClient.Post("http://localhost/acp/pair", "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatalf("POST /acp/pair: %v", err)
	}
	rawPair, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /acp/pair status=%d body=%s", pResp.StatusCode, string(rawPair))
	}
	var pairResp api.ACPPairResponse
	if err := protojson.Unmarshal(rawPair, &pairResp); err != nil {
		t.Fatalf("unmarshal ACPPairResponse: %v", err)
	}
	if pairResp.GetPairCode() == "" || !strings.Contains(pairResp.GetDeepLinkUrl(), "pair_code=") {
		t.Fatalf("expected pair_code in ACPPairResponse, got %+v", &pairResp)
	}

	// 4. Cleanly unregister the ad-hoc service via DELETE /acp/serve/myrepo.
	delReq, _ := http.NewRequest(http.MethodDelete, "http://localhost/acp/serve/myrepo", nil)
	delResp, err := opClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /acp/serve/myrepo: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /acp/serve/myrepo status=%d, want 204", delResp.StatusCode)
	}

	// Verify BuildWrapEnv scrubs sidecar/provider secrets for ACP children.
	env := BuildWrapEnv([]string{
		"PATH=/usr/bin",
		"AGENTMESH_API_TOKEN=super-secret-daemon-token",
		"ANTHROPIC_API_KEY=sk-ant-raw",
		"OPENAI_API_KEY=sk-openai-raw",
	}, "claude", "http://127.0.0.1:9999", "ws_1", "amw_llm_abc", "", false)
	envStr := strings.Join(env, "\n")
	for _, leaked := range []string{"super-secret-daemon-token", "sk-ant-raw", "sk-openai-raw"} {
		if strings.Contains(envStr, leaked) {
			t.Fatalf("BuildWrapEnv leaked secret %q", leaked)
		}
	}
	if !strings.Contains(envStr, "ANTHROPIC_BASE_URL=http://127.0.0.1:9999") {
		t.Fatalf("BuildWrapEnv missing ANTHROPIC_BASE_URL: %s", envStr)
	}
	_ = acp.StoreFile // verify package linkage
}

func TestACPService_SurvivesDetachMeshAndHotAttach(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	n1 := r.startNode(t, ctx, r.routerAddrs)
	n2 := r.startNode(t, ctx, r.routerAddrs)

	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "both"},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	rt.AttachNode(n1, api.GatewayMode_GATEWAY_MODE_BOTH)

	autoDetect := false
	svc, err := rt.RegisterACPService(ctx, api.ACPConfig{
		Enabled:          true,
		ServiceName:      "devbox",
		AllowedRoots:     []string{t.TempDir()},
		AutoDetectAgents: &autoDetect,
	}, nil)
	if err != nil {
		t.Fatalf("RegisterACPService: %v", err)
	}
	if svc.ExternalIngressAllowed() {
		t.Fatal("ACPService.ExternalIngressAllowed() = true, want false")
	}
	if got := svc.Supervisor().PeerID(); got != n1.Host.ID().String() {
		t.Fatalf("initial PeerID = %q, want %q", got, n1.Host.ID().String())
	}

	// DetachMesh calls n1.Teardown() -> ServiceRegistry.TeardownAll() -> ACPService.Teardown()
	// which MUST be a no-op so live ACP supervisors survive mesh disconnects and re-attachments.
	if err := rt.DetachMesh(ctx); err != nil {
		t.Fatalf("DetachMesh: %v", err)
	}
	stAfterDetach := rt.ACPStatus(ctx)
	if len(stAfterDetach.GetServices()) != 1 || stAfterDetach.GetServices()[0].GetServiceName() != "devbox" {
		t.Fatalf("ACP service vanished after DetachMesh: %+v", stAfterDetach)
	}
	// Verify supervisor itself is still live (not closed).
	if _, err := svc.Supervisor().FormatPairResponse(&api.ACPPairRequest{ServiceName: "devbox"}, "https://hub.example.com"); err != nil {
		t.Fatalf("supervisor unexpectedly closed after DetachMesh: %v", err)
	}

	// Re-attaching a new mesh node re-registers the same live supervisor with the new peer ID.
	rt.AttachNode(n2, api.GatewayMode_GATEWAY_MODE_BOTH)
	if got := svc.Supervisor().PeerID(); got != n2.Host.ID().String() {
		t.Fatalf("re-attached PeerID = %q, want %q", got, n2.Host.ID().String())
	}
	if _, ok := n2.services.Get("devbox"); !ok {
		t.Fatal("ACP service was not re-registered on n2 after HotAttach/AttachNode")
	}

	// Explicit UnregisterACPService closes and removes it.
	if err := rt.UnregisterACPService(ctx, "devbox"); err != nil {
		t.Fatalf("UnregisterACPService: %v", err)
	}
	if got := len(rt.ACPStatus(ctx).GetServices()); got != 0 {
		t.Fatalf("services after UnregisterACPService = %d, want 0", got)
	}
}

func TestGatewayRuntime_ACPWorkspaceLockDaemonCeilingAndHoldCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. CompleteNodeConfig rejects type: acp under services:.
	if _, err := CompleteNodeConfig(api.NodeConfig{
		Services: []api.ServiceConfig{{Type: "acp", Name: "bad"}},
	}); err == nil || !strings.Contains(err.Error(), "top-level acp") {
		t.Fatalf("expected CompleteNodeConfig to reject type: acp in services:, got %v", err)
	}

	// 2. Workspace rule (mesh) locks both CreateSession and UpdateRoute against loosening.
	lockedDir := t.TempDir()
	freeDir := t.TempDir()

	dataDir := t.TempDir()
	opSock := filepath.Join(dataDir, "operator.sock")
	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: dataDir,
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "both"},
			Workspaces: []api.WorkspaceRule{
				{Path: lockedDir, Mode: "mesh"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	hook := &gatewayACPHook{rt: rt}
	if _, err := hook.CreateSession(ctx, "claude", lockedDir, api.GatewayMode_GATEWAY_MODE_PUBLIC, "", "", false); err == nil {
		t.Fatal("expected workspace-locked CreateSession(public) to fail")
	}
	ws, err := hook.CreateSession(ctx, "claude", lockedDir, api.GatewayMode_GATEWAY_MODE_MESH, "", "", false)
	if err != nil {
		t.Fatalf("CreateSession(mesh) in mesh-locked workspace failed: %v", err)
	}
	defer hook.RevokeSession(ws.WrapSessionID)

	if _, _, _, err := hook.UpdateRoute(ws.WrapSessionID, api.GatewayMode_GATEWAY_MODE_PUBLIC, "", "", false); err == nil {
		t.Fatal("expected workspace-locked UpdateRoute(public) to fail")
	}
	if _, _, _, err := hook.UpdateRoute(ws.WrapSessionID, api.GatewayMode_GATEWAY_MODE_BOTH, "", "", false); err == nil {
		t.Fatal("expected workspace-locked UpdateRoute(both) to fail")
	}
	// Narrowing mesh -> offline IS allowed under a mesh lock.
	effMode, _, _, err := hook.UpdateRoute(ws.WrapSessionID, api.GatewayMode_GATEWAY_MODE_OFFLINE, "", "", false)
	if err != nil || effMode != api.GatewayMode_GATEWAY_MODE_OFFLINE {
		t.Fatalf("narrowing mesh -> offline failed: mode=%v err=%v", effMode, err)
	}

	// 3. Daemon in mesh mode refuses CreateSession loosening to public even in an unlocked workspace.
	if err := rt.gateway.SetRoute(&api.SetGatewayRouteRequest{Mode: api.GatewayMode_GATEWAY_MODE_MESH}); err != nil {
		t.Fatal(err)
	}
	if _, err := hook.CreateSession(ctx, "claude", freeDir, api.GatewayMode_GATEWAY_MODE_PUBLIC, "", "", false); err == nil {
		t.Fatal("expected daemon-mesh CreateSession(public) to fail")
	}

	// 4. ACPServe fail-fast on uninstalled --agent, collision rejection, GatewayMode propagation, and /hold cleanup.
	if _, err := rt.ACPServe(ctx, &api.ACPServeRequest{
		ServiceName: "missing-agent",
		Dir:         freeDir,
		Agents:      []string{"definitely-not-installed-agent-xyz"},
	}); err == nil {
		t.Fatal("expected ACPServe to fail fast on uninstalled explicit agent")
	}

	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, "tok", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	defer func() {
		_ = agentSrv.Close()
		if opSrv != nil {
			_ = opSrv.Close()
		}
	}()

	opClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, "unix", opSock)
			},
		},
	}

	serveResp, err := rt.ACPServe(ctx, &api.ACPServeRequest{
		ServiceName: "repo1",
		Dir:         freeDir,
		GatewayMode: api.GatewayMode_GATEWAY_MODE_MESH,
	})
	if err != nil {
		t.Fatalf("ACPServe repo1: %v", err)
	}
	if serveResp.GetServiceName() != "repo1" {
		t.Fatalf("service_name = %q, want repo1", serveResp.GetServiceName())
	}

	// Duplicate service name MUST fail without overwriting the running service.
	if _, err := rt.ACPServe(ctx, &api.ACPServeRequest{
		ServiceName: "repo1",
		Dir:         freeDir,
	}); err == nil {
		t.Fatal("expected duplicate ACPServe name collision to fail")
	}

	// Open GET /acp/serve/repo1/hold, read the ready line, then abort to simulate SIGKILL/SSH drop.
	holdCtx, holdCancel := context.WithCancel(ctx)
	holdReq, _ := http.NewRequestWithContext(holdCtx, http.MethodGet, "http://localhost/acp/serve/repo1/hold", nil)
	holdResp, err := opClient.Do(holdReq)
	if err != nil {
		holdCancel()
		t.Fatalf("GET /acp/serve/repo1/hold: %v", err)
	}
	if holdResp.StatusCode != http.StatusOK {
		_ = holdResp.Body.Close()
		holdCancel()
		t.Fatalf("hold status = %d, want 200", holdResp.StatusCode)
	}
	line, err := bufio.NewReader(holdResp.Body).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "held" {
		_ = holdResp.Body.Close()
		holdCancel()
		t.Fatalf("hold initial line = %q, err = %v", line, err)
	}
	// Disconnect hold stream -> server MUST unregister repo1 automatically.
	holdCancel()
	_ = holdResp.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(rt.ACPStatus(ctx).GetServices()) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("repo1 still registered after /hold client disconnected: %+v", rt.ACPStatus(ctx))
}

func TestGatewayMCP_ACPChildReadOnlyVsAllowRemoteMCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	r := newFakeRouter(t, "/ip4/127.0.0.1/tcp/0")
	n := r.startNode(t, ctx, r.routerAddrs)

	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: t.TempDir(),
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "both"},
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

	hook := &gatewayACPHook{rt: rt}
	listTools := func(llmToken string) map[string]bool {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "acp-child", Version: "1.0"}, nil)
		httpClient := &http.Client{
			Transport: &authHeaderTransport{
				base:  http.DefaultTransport,
				token: llmToken,
			},
		}
		sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:   rt.GatewayBaseURL() + "/mcp",
			HTTPClient: httpClient,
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

	// Default ACP child (allowRemoteMCPTools=false): read-only local gateway tools ONLY.
	roSess, err := hook.CreateSession(ctx, "claude", t.TempDir(), api.GatewayMode_GATEWAY_MODE_BOTH, "", "", false)
	if err != nil {
		t.Fatalf("CreateSession(read-only MCP): %v", err)
	}
	defer hook.RevokeSession(roSess.WrapSessionID)

	roTools := listTools(roSess.LLMToken)
	for _, want := range []string{"get_gateway_status", "list_inference_providers", "get_usage_stats"} {
		if !roTools[want] {
			t.Errorf("read-only ACP session missing tool %q (got %v)", want, roTools)
		}
	}
	for _, forbidden := range []string{"call_remote_tool", "discover_remote_services", "find_remote_tools", "list_local_services"} {
		if roTools[forbidden] {
			t.Errorf("read-only ACP session MUST NOT expose remote mesh tool %q (got %v)", forbidden, roTools)
		}
	}

	// Opt-in ACP child (allowRemoteMCPTools=true): remote mesh tools ARE mounted when mesh is connected in both mode.
	rwSess, err := hook.CreateSession(ctx, "claude", t.TempDir(), api.GatewayMode_GATEWAY_MODE_BOTH, "", "", true)
	if err != nil {
		t.Fatalf("CreateSession(allow remote MCP): %v", err)
	}
	defer hook.RevokeSession(rwSess.WrapSessionID)

	rwTools := listTools(rwSess.LLMToken)
	for _, want := range []string{"get_gateway_status", "call_remote_tool", "discover_remote_services"} {
		if !rwTools[want] {
			t.Errorf("opt-in ACP session missing tool %q (got %v)", want, rwTools)
		}
	}
}

func TestGatewayOperatorSocket_SpawnGuardAndPIDGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dataDir := t.TempDir()
	opSock := filepath.Join(dataDir, "operator.sock")
	rt, err := NewGatewayRuntime(ctx, GatewayRuntimeOptions{
		DataDir: dataDir,
		NodeConfig: &NodeConfigComplete{
			Gateway: api.GatewayConfig{Mode: "public"},
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	agentSrv, opSrv, err := StartGatewaySidecarServer(rt, "127.0.0.1:0", "", opSock, "tok", "", "", "")
	if err != nil {
		t.Fatalf("StartGatewaySidecarServer: %v", err)
	}
	defer func() {
		_ = agentSrv.Close()
		if opSrv != nil {
			_ = opSrv.Close()
		}
	}()

	getStatus := func() int {
		t.Helper()
		// Use a fresh client per check so Unix socket peer credentials are always re-evaluated.
		c := &http.Client{
			Transport: &http.Transport{
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, "unix", opSock)
				},
			},
		}
		resp, err := c.Get("http://localhost/acp/status")
		if err != nil {
			t.Fatalf("GET /acp/status: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := getStatus(); code != http.StatusOK {
		t.Fatalf("baseline GET /acp/status = %d, want 200", code)
	}

	// 1. Active spawn window blocks operator.sock with 403 until released.
	release := rt.beginWrapSpawn()
	if code := getStatus(); code != http.StatusForbidden {
		release()
		t.Fatalf("GET /acp/status during spawn window = %d, want 403", code)
	}
	release()
	if code := getStatus(); code != http.StatusOK {
		t.Fatalf("GET /acp/status after spawn release = %d, want 200", code)
	}

	// 2. Process whose PID is bound to a wrap session is blocked with 403.
	ws, err := rt.CreateWrapSession(&api.CreateWrapSessionRequest{Client: "claude", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("CreateWrapSession: %v", err)
	}
	if err := rt.BindWrapSessionPID(ws.GetSessionId(), os.Getpid()); err != nil {
		t.Fatalf("BindWrapSessionPID: %v", err)
	}
	if code := getStatus(); code != http.StatusForbidden {
		rt.RevokeWrapSession(ws.GetSessionId())
		t.Fatalf("GET /acp/status from wrapped PID = %d, want 403", code)
	}
	rt.RevokeWrapSession(ws.GetSessionId())
	if code := getStatus(); code != http.StatusOK {
		t.Fatalf("GET /acp/status after revoking wrap PID = %d, want 200", code)
	}
}
