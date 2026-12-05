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

package acp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestSupervisorTransport_StreamSecurityExpiryAndCommands(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Gateway:     newFakeGatewayHook(),
		Config: api.ACPConfig{
			Enabled:            true,
			AllowedRoots:       []string{dir},
			DefaultGatewayMode: "mesh",
			AutoDetectAgents:   &autoDetect,
			Agents:             []api.ACPAgentConfig{specialAgentConfig(t, "echo_session_id")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	// 1. Verify BuildPairDeepLink defaults to <cp>/node/#... and FormatPairResponse refuses false --require-pair-code.
	link := BuildPairDeepLink("", "https://hub.sam-mesh.dev", "12D3KooWBox", "devbox", "acp_1", "")
	if !strings.HasPrefix(link, "https://hub.sam-mesh.dev/node/#") {
		t.Fatalf("BuildPairDeepLink = %q, want prefix https://hub.sam-mesh.dev/node/#", link)
	}
	if _, err := sup.FormatPairResponse(&api.ACPPairRequest{RequirePairCode: true}, "https://hub.sam-mesh.dev"); err == nil {
		t.Fatal("expected FormatPairResponse to refuse RequirePairCode=true when supervisor does not enforce pair codes")
	}

	// 2. Unauthorized caller closes stream immediately (no retry loop).
	cUnauth, sUnauth := net.Pipe()
	go sup.HandleStream(context.Background(), sUnauth, CallerIdentity{PeerID: "12D3KooWEve", Email: "eve@example.com"})
	wu := msgio.NewVarintWriter(cUnauth)
	ru := msgio.NewVarintReaderSize(cUnauth, MaxStreamFrameBytes)
	bPing, _ := proto.Marshal(&api.ACPStreamClientFrame{RequestId: "p1", Payload: &api.ACPStreamClientFrame_Ping{Ping: &api.ACPPing{}}})
	_ = wu.WriteMsg(bPing)
	rawErr, err := ru.ReadMsg()
	if err != nil {
		t.Fatalf("expected unauthorized error frame, got err=%v", err)
	}
	var errFrame api.ACPStreamServerFrame
	_ = proto.Unmarshal(rawErr, &errFrame)
	if errFrame.GetError().GetCode() != "unauthorized" {
		t.Fatalf("error code = %q, want unauthorized", errFrame.GetError().GetCode())
	}
	// Next read must hit EOF/closed because server closed stream on auth refusal.
	_ = cUnauth.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ru.ReadMsg(); err == nil {
		t.Fatal("expected stream closed after unauthorized frame")
	}
	_ = cUnauth.Close()

	// 3. Authorized stream exercises Ping, GetUsage, CreateSession ceiling, SetRoute ceiling, and post-handshake revocation!
	var revoked atomic.Bool
	cOK, sOK := net.Pipe()
	go sup.HandleStream(context.Background(), sOK, CallerIdentity{
		PeerID:    "12D3KooWAlice",
		Email:     "alice@example.com",
		ExpiresAt: time.Now().UTC().Add(time.Minute),
		CheckRevoked: func() error {
			if revoked.Load() {
				return errors.New("peer banned")
			}
			return nil
		},
	})
	defer func() { _ = cOK.Close() }()
	w := msgio.NewVarintWriter(cOK)
	r := msgio.NewVarintReaderSize(cOK, MaxStreamFrameBytes)
	roundTrip := func(f *api.ACPStreamClientFrame) *api.ACPStreamServerFrame {
		t.Helper()
		b, _ := proto.Marshal(f)
		if err := w.WriteMsg(b); err != nil {
			t.Fatalf("write: %v", err)
		}
		raw, err := r.ReadMsg()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var out api.ACPStreamServerFrame
		if err := proto.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return &out
	}

	if pong := roundTrip(&api.ACPStreamClientFrame{RequestId: "1", Payload: &api.ACPStreamClientFrame_Ping{Ping: &api.ACPPing{}}}); pong.GetPong() == nil {
		t.Fatalf("expected Pong, got %+v", pong)
	}
	if usage := roundTrip(&api.ACPStreamClientFrame{RequestId: "2", Payload: &api.ACPStreamClientFrame_GetUsage{GetUsage: &api.ACPGetUsageRequest{Window: "24h"}}}); usage.GetUsage().GetTotals().GetRequests() != 3 {
		t.Fatalf("unexpected GetUsage response: %+v", usage)
	}
	// Supervisor defaultGatewayMode=mesh must reject CreateSession trying to loosen to PUBLIC.
	if denied := roundTrip(&api.ACPStreamClientFrame{
		RequestId: "3",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir, GatewayMode: api.GatewayMode_GATEWAY_MODE_PUBLIC},
		},
	}); denied.GetError() == nil {
		t.Fatalf("expected error loosening mesh supervisor to public, got %+v", denied)
	}

	created := roundTrip(&api.ACPStreamClientFrame{
		RequestId: "4",
		Payload: &api.ACPStreamClientFrame_CreateSession{
			CreateSession: &api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir},
		},
	})
	sid := created.GetSessionCreated().GetSession().GetSessionId()
	if sid == "" {
		t.Fatalf("expected session created, got %+v", created)
	}

	// SetRoute attempting to loosen mesh -> public MUST be denied.
	if routeDenied := roundTrip(&api.ACPStreamClientFrame{
		RequestId: "5",
		Payload: &api.ACPStreamClientFrame_SetRoute{
			SetRoute: &api.ACPSetSessionRouteRequest{SessionId: sid, Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC},
		},
	}); routeDenied.GetError().GetCode() != "route_denied" {
		t.Fatalf("expected route_denied, got %+v", routeDenied)
	}

	// Simulate mid-stream revocation -> next frame MUST be refused as unauthorized!
	revoked.Store(true)
	if revResp := roundTrip(&api.ACPStreamClientFrame{RequestId: "6", Payload: &api.ACPStreamClientFrame_Ping{Ping: &api.ACPPing{}}}); revResp.GetError().GetCode() != "unauthorized" {
		t.Fatalf("expected unauthorized after mid-stream revocation, got %+v", revResp)
	}
}

func TestSupervisorHTTPHandler_FailClosedContextPairCodeHeaderAndEndpoints(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Gateway:     newFakeGatewayHook(),
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			RequirePairCode:  true,
			AutoDetectAgents: &autoDetect,
			Agents:           []api.ACPAgentConfig{specialAgentConfig(t, "echo_session_id")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	// 1. Handler without WithCallerIdentity MUST fail closed (403) even with forged X-Mesh-* headers.
	rawSrv := httptest.NewServer(sup.Handler())
	defer rawSrv.Close()
	forgedReq, _ := http.NewRequest(http.MethodGet, rawSrv.URL+"/acp/v1/info", nil)
	forgedReq.Header.Set(api.HeaderPeerID, "12D3KooWAlice")
	forgedReq.Header.Set(api.HeaderMeshPrincipal, "alice@example.com")
	forgedResp, err := http.DefaultClient.Do(forgedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing caller context status = %d, want 403", forgedResp.StatusCode)
	}

	// 2. Verified caller with RequirePairCode=true: query param ?pair_code= MUST be ignored,
	// while X-AgentMesh-Pair-Code redeems once and authorizes subsequent HTTP requests!
	code, _, err := sup.MintPairCode("", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	authedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithCallerIdentity(r.Context(), CallerIdentity{PeerID: "12D3KooWAlicePhone", Email: "alice@example.com"})
		sup.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	defer authedSrv.Close()

	qResp, err := http.Get(authedSrv.URL + "/acp/v1/info?pair_code=" + code)
	if err != nil {
		t.Fatal(err)
	}
	_ = qResp.Body.Close()
	if qResp.StatusCode != http.StatusForbidden {
		t.Fatalf("query param pair_code status = %d, want 403 (must not read secrets from query string)", qResp.StatusCode)
	}

	hdrReq, _ := http.NewRequest(http.MethodGet, authedSrv.URL+"/acp/v1/info", nil)
	hdrReq.Header.Set(HeaderPairCode, code)
	hdrResp, err := http.DefaultClient.Do(hdrReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = hdrResp.Body.Close()
	if hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("header pair_code GET /info status = %d, want 200", hdrResp.StatusCode)
	}

	// Subsequent request WITHOUT header succeeds because peer grant was persisted!
	usageResp, err := http.Get(authedSrv.URL + "/acp/v1/usage?window=1h")
	if err != nil {
		t.Fatal(err)
	}
	usageBody, _ := io.ReadAll(usageResp.Body)
	_ = usageResp.Body.Close()
	if usageResp.StatusCode != http.StatusOK || !strings.Contains(string(usageBody), `"requests":"3"`) {
		t.Fatalf("GET /usage = (%d, %s)", usageResp.StatusCode, string(usageBody))
	}

	// Create session, verify disallowed RPC method returns 403, then DELETE session -> 204.
	createBody, _ := protojson.Marshal(&api.ACPCreateSessionRequest{AgentId: "claude", Cwd: dir})
	cResp, err := http.Post(authedSrv.URL+"/acp/v1/sessions", "application/json", bytes.NewReader(createBody))
	if err != nil {
		t.Fatal(err)
	}
	cRaw, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /sessions = (%d, %s)", cResp.StatusCode, string(cRaw))
	}
	var created api.ACPCreateSessionResponse
	_ = protojson.Unmarshal(cRaw, &created)
	sid := created.GetSession().GetSessionId()

	badRPCResp, err := http.Post(authedSrv.URL+"/acp/v1/sessions/"+sid+"/rpc", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/"}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = badRPCResp.Body.Close()
	if badRPCResp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed RPC method status = %d, want 403", badRPCResp.StatusCode)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, authedSrv.URL+"/acp/v1/sessions/"+sid, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /sessions status = %d, want 204", delResp.StatusCode)
	}
}
