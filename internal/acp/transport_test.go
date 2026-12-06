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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func postJSONRPC(t *testing.T, url string, payload any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal JSON-RPC response (%d): %v (body=%q)", resp.StatusCode, err, string(raw))
		}
	}
	return resp.StatusCode, out
}

func TestSupervisorHTTP_StandardACPJSONRPCAndSSE(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	var revoked atomic.Bool

	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "devbox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Gateway:     newFakeGatewayHook(),
		CallerExtractor: func(r *http.Request) (CallerIdentity, bool) {
			if r.Header.Get("X-Test-Auth") == "alice" {
				return CallerIdentity{
					PeerID:    "12D3KooWAlicePhone",
					Email:     "alice@example.com",
					ExpiresAt: time.Now().UTC().Add(time.Minute),
					CheckRevoked: func() error {
						if revoked.Load() {
							return errors.New("peer banned")
						}
						return nil
					},
				}, true
			}
			if r.Header.Get("X-Test-Auth") == "eve" {
				return CallerIdentity{
					PeerID: "12D3KooWEve",
					Email:  "eve@example.com",
				}, true
			}
			return CallerIdentity{}, false
		},
		Config: api.ACPConfig{
			Enabled:            true,
			AllowedRoots:       []string{dir},
			DefaultGatewayMode: "mesh",
			AutoDetectAgents:   &autoDetect,
			Agents:             []api.ACPAgentConfig{fakeAgentConfig(t)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	// Verify BuildPairDeepLink defaults to <cp>/node/#... and FormatPairResponse refuses false --require-pair-code.
	link := BuildPairDeepLink("", "https://hub.sam-mesh.dev", "12D3KooWBox", "devbox", "acp_1", "")
	if !strings.HasPrefix(link, "https://hub.sam-mesh.dev/node/#") {
		t.Fatalf("BuildPairDeepLink = %q, want prefix https://hub.sam-mesh.dev/node/#", link)
	}
	if _, err := sup.FormatPairResponse(&api.ACPPairRequest{RequirePairCode: true}, "https://hub.sam-mesh.dev"); err == nil {
		t.Fatal("expected FormatPairResponse to refuse RequirePairCode=true when supervisor does not enforce pair codes")
	}

	srv := httptest.NewServer(sup.Handler())
	defer srv.Close()

	// 1. Missing verified caller context MUST fail closed (403) even with forged X-Mesh-* headers.
	st, _ := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": 1},
	}, map[string]string{
		api.HeaderPeerID:        "12D3KooWAlice",
		api.HeaderMeshPrincipal: "alice@example.com",
	})
	if st != http.StatusForbidden {
		t.Fatalf("missing caller context status = %d, want 403", st)
	}

	// 2. Foreign owner MUST get 403.
	st, _ = postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": map[string]any{"protocolVersion": 1},
	}, map[string]string{"X-Test-Auth": "eve"})
	if st != http.StatusForbidden {
		t.Fatalf("foreign owner status = %d, want 403", st)
	}

	aliceHdr := map[string]string{"X-Test-Auth": "alice"}

	// 3. Standard ACP initialize returns capabilities + _meta.agentmesh box metadata.
	st, initResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": map[string]any{"protocolVersion": 1},
	}, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("initialize status = %d", st)
	}
	initResult, _ := initResp["result"].(map[string]any)
	meta, _ := initResult["_meta"].(map[string]any)
	amMeta, _ := meta["agentmesh"].(map[string]any)
	if amMeta["serviceName"] != "devbox" {
		t.Fatalf("initialize _meta.agentmesh = %#v", amMeta)
	}

	// 4. agentmesh/usage returns gateway stats.
	st, usageResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "u-1", "method": "agentmesh/usage", "params": map[string]any{"window": "24h"},
	}, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("usage status = %d", st)
	}
	usageRes, _ := usageResp["result"].(map[string]any)
	totals, _ := usageRes["totals"].(map[string]any)
	if totals["requests"] != "3" {
		t.Fatalf("unexpected usage totals: %#v", totals)
	}

	// 5. session/new loosening mesh ceiling -> public MUST return JSON-RPC error.
	st, deniedNew := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "n-deny", "method": "session/new",
		"params": map[string]any{"cwd": dir, "_meta": map[string]any{"agentId": "claude", "gatewayMode": "public"}},
	}, aliceHdr)
	if st != http.StatusOK || deniedNew["error"] == nil {
		t.Fatalf("expected JSON-RPC error loosening mesh ceiling, got (%d, %#v)", st, deniedNew)
	}

	// 6. session/new succeeds and exposes agentmesh_gateway_mode / agentmesh_provider configOptions.
	st, newResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "n-ok", "method": "session/new",
		"params": map[string]any{"cwd": dir, "_meta": map[string]any{"agentId": "claude"}},
	}, aliceHdr)
	if st != http.StatusOK || newResp["error"] != nil {
		t.Fatalf("session/new failed: (%d, %#v)", st, newResp)
	}
	newRes, _ := newResp["result"].(map[string]any)
	sid, _ := newRes["sessionId"].(string)
	if sid == "" {
		t.Fatalf("missing sessionId in session/new result: %#v", newRes)
	}

	// 7. session/set_config_option trying to loosen mesh -> public is refused, while provider switch succeeds.
	_, setDeny := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "cfg-deny", "method": "session/set_config_option",
		"params": map[string]any{"sessionId": sid, "configId": ConfigOptionGatewayMode, "value": "public"},
	}, aliceHdr)
	if setDeny["error"] == nil {
		t.Fatalf("expected error loosening gateway mode via set_config_option, got %#v", setDeny)
	}
	_, setOK := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "cfg-ok", "method": "session/set_config_option",
		"params": map[string]any{"sessionId": sid, "configId": ConfigOptionProvider, "value": "gemini"},
	}, aliceHdr)
	if setOK["error"] != nil {
		t.Fatalf("set_config_option provider failed: %#v", setOK)
	}

	// 8. Open two concurrent SSE streams (Phone A & Laptop B), trigger session/prompt,
	// receive standard session/request_permission over SSE, resolve via standard JSON-RPC
	// response on POST /acp, verify 409 on second resolve, and verify Laptop B receives $/cancel_request!
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()

	openSSE := func(afterSeq string) (*http.Response, chan map[string]any) {
		u := srv.URL + "/acp?sessionId=" + sid
		if afterSeq != "" {
			u += "&afterSeq=" + afterSeq
		}
		req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, u, nil)
		req.Header.Set("X-Test-Auth", "alice")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET SSE: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET SSE status = %d, want 200", resp.StatusCode)
		}
		ch := make(chan map[string]any, 64)
		go func() {
			defer close(ch)
			sc := bufio.NewScanner(resp.Body)
			sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
			for sc.Scan() {
				line := sc.Text()
				if strings.HasPrefix(line, "data: ") {
					var m map[string]any
					if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &m) == nil {
						ch <- m
					}
				}
			}
		}()
		return resp, ch
	}

	sseA, chA := openSSE("0")
	defer func() { _ = sseA.Body.Close() }()
	sseB, chB := openSSE("0")
	defer func() { _ = sseB.Body.Close() }()

	// Fire prompt in background (blocks until permission resolved).
	promptDone := make(chan map[string]any, 1)
	go func() {
		_, pResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
			"jsonrpc": "2.0", "id": "p-1", "method": "session/prompt",
			"params": map[string]any{
				"sessionId": sid,
				"prompt":    []map[string]any{{"type": "text", "text": "run tests"}},
			},
		}, aliceHdr)
		promptDone <- pResp
	}()

	// Wait for standard session/request_permission JSON-RPC request on Phone A's SSE stream.
	var permRPCID string
	deadline := time.After(5 * time.Second)
	for permRPCID == "" {
		select {
		case msg := <-chA:
			if msg["method"] == "session/request_permission" {
				permRPCID, _ = msg["id"].(string)
				params, _ := msg["params"].(map[string]any)
				if params["sessionId"] != sid {
					t.Fatalf("permission sessionId = %v, want %q", params["sessionId"], sid)
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for session/request_permission on SSE")
		}
	}
	if !strings.HasPrefix(permRPCID, PermissionRPCIDPrefix) {
		t.Fatalf("permission id = %q, want prefix %q", permRPCID, PermissionRPCIDPrefix)
	}

	// Phone A replies with standard ACP RequestPermissionResponse on POST /acp!
	st, resolveResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0",
		"id":      permRPCID,
		"result": map[string]any{
			"outcome": map[string]any{"outcome": "selected", "optionId": "allow_once"},
		},
	}, aliceHdr)
	if st != http.StatusOK || resolveResp["error"] != nil {
		t.Fatalf("permission response failed: (%d, %#v)", st, resolveResp)
	}

	// Second concurrent/duplicate resolve MUST return 409 Conflict!
	stDup, _ := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0",
		"id":      permRPCID,
		"result": map[string]any{
			"outcome": map[string]any{"outcome": "cancelled"},
		},
	}, aliceHdr)
	if stDup != http.StatusConflict {
		t.Fatalf("duplicate permission resolve status = %d, want 409", stDup)
	}

	// Laptop B MUST observe $/cancel_request for permRPCID so its modal dismisses!
	sawCancel := false
	deadline = time.After(5 * time.Second)
	for !sawCancel {
		select {
		case msg := <-chB:
			if msg["method"] == "$/cancel_request" {
				params, _ := msg["params"].(map[string]any)
				if params["requestId"] == permRPCID {
					sawCancel = true
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for $/cancel_request on second SSE client")
		}
	}

	// Prompt POST completes with stopReason=end_turn!
	select {
	case pResp := <-promptDone:
		res, _ := pResp["result"].(map[string]any)
		if res["stopReason"] != "end_turn" {
			t.Fatalf("prompt result = %#v, want stopReason=end_turn", pResp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for session/prompt response")
	}

	// 9. Reconnecting SSE replay from afterSeq=0 MUST suppress already-resolved
	// session/request_permission while replaying user_message_chunk and agent_message_chunk!
	sseReplayCtx, sseReplayCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sseReplayCancel()
	replayReq, _ := http.NewRequestWithContext(sseReplayCtx, http.MethodGet, srv.URL+"/acp?sessionId="+sid+"&afterSeq=0", nil)
	replayReq.Header.Set("X-Test-Auth", "alice")
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replayResp.Body.Close() }()

	sawUserChunk := false
	sawTurnComplete := false
	sc := bufio.NewScanner(replayResp.Body)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &m) != nil {
			continue
		}
		if m["method"] == "session/request_permission" {
			t.Fatalf("replay emitted already-resolved historical permission: %#v", m)
		}
		if params, ok := m["params"].(map[string]any); ok {
			if upd, ok := params["update"].(map[string]any); ok {
				if upd["sessionUpdate"] == "user_message_chunk" {
					sawUserChunk = true
				}
				if upd["sessionUpdate"] == "agentmesh_turn_complete" {
					sawTurnComplete = true
					break
				}
			}
		}
	}
	if !sawUserChunk || !sawTurnComplete {
		t.Fatalf("replay missing events: sawUserChunk=%v sawTurnComplete=%v", sawUserChunk, sawTurnComplete)
	}

	// 10. session/close shuts down the session cleanly.
	st, closeResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "c-1", "method": "session/close", "params": map[string]any{"sessionId": sid},
	}, aliceHdr)
	if st != http.StatusOK || closeResp["error"] != nil {
		t.Fatalf("session/close failed: (%d, %#v)", st, closeResp)
	}

	// 11. Mid-session revocation -> next request MUST return 403 Forbidden.
	revoked.Store(true)
	st, _ = postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": "rev-1", "method": "initialize", "params": map[string]any{"protocolVersion": 1},
	}, aliceHdr)
	if st != http.StatusForbidden {
		t.Fatalf("post-revocation status = %d, want 403", st)
	}
}

func TestSupervisorHTTP_PairCodeHeaderOnlyAndScopedSessionFilter(t *testing.T) {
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

	// Create two sessions as host owner directly.
	c1, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: dir})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: dir})
	if err != nil {
		t.Fatal(err)
	}

	code, _, err := sup.MintPairCode(c1.Session.SessionID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithCallerIdentity(r.Context(), CallerIdentity{PeerID: "12D3KooWAlicePhone", Email: "alice@example.com"})
		sup.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	defer srv.Close()

	// 1. Query param ?pair_code= MUST be ignored (403).
	st, _ := postJSONRPC(t, srv.URL+"/acp?pair_code="+code, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "session/load", "params": map[string]any{"sessionId": c1.Session.SessionID},
	}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("query param pair_code status = %d, want 403", st)
	}

	// 2. X-AgentMesh-Pair-Code header redeems single-use session-scoped code for c1.
	st, loadResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "session/load", "params": map[string]any{"sessionId": c1.Session.SessionID},
	}, map[string]string{HeaderPairCode: code})
	if st != http.StatusOK || loadResp["error"] != nil {
		t.Fatalf("header pair_code session/load failed: (%d, %#v)", st, loadResp)
	}

	// 3. Subsequent session/list WITHOUT header succeeds and ONLY shows c1 (hides c2!).
	st, listResp := postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "session/list",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("session/list status = %d", st)
	}
	res, _ := listResp["result"].(map[string]any)
	sessions, _ := res["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("expected 1 scoped session in session/list, got %d (%#v)", len(sessions), sessions)
	}
	s0, _ := sessions[0].(map[string]any)
	if s0["sessionId"] != c1.Session.SessionID {
		t.Fatalf("scoped session/list returned %v, want %q", s0["sessionId"], c1.Session.SessionID)
	}

	// 4. Attempting to access c2 or call session/new MUST fail with 403!
	st, _ = postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "session/load", "params": map[string]any{"sessionId": c2.Session.SessionID},
	}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("scoped caller loading c2 status = %d, want 403", st)
	}
	st, _ = postJSONRPC(t, srv.URL+"/acp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "session/new", "params": map[string]any{"cwd": dir},
	}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("scoped caller calling session/new status = %d, want 403", st)
	}
}

func TestHandleGetSSE_RejectsOverflowAfterSeqAndChecksRevocationDuringReplay(t *testing.T) {
	dir := t.TempDir()
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "ssebox",
		PeerID:      "12D3KooWBox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	if err := sup.store.UpsertSession(&SessionSummary{
		SessionID:   "acp_hist_1",
		ServiceName: "ssebox",
		AgentID:     "claude",
		CWD:         dir,
		Status:      SessionStatusExited,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sup.store.AppendEvent(&Event{
		SessionID:      "acp_hist_1",
		Kind:           EventKindSessionUpdate,
		JSONRPCPayload: []byte(`{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp_hist_1","update":{"sessionUpdate":"agent_message_chunk"}}}`),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. afterSeq > math.MaxInt64 must return 400 Bad Request (no infinite replay loop).
	req := httptest.NewRequest(http.MethodGet, "/acp?sessionId=acp_hist_1&afterSeq=18446744073709551615", nil)
	req = req.WithContext(WithCallerIdentity(req.Context(), CallerIdentity{PeerID: "12D3KooWPhone", Email: "alice@example.com"}))
	rec := httptest.NewRecorder()
	sup.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("afterSeq=MaxUint64 status = %d, want 400", rec.Code)
	}

	// 2. Last-Event-ID > math.MaxInt64 must also return 400 Bad Request.
	req2 := httptest.NewRequest(http.MethodGet, "/acp?sessionId=acp_hist_1", nil)
	req2.Header.Set("Last-Event-ID", "18446744073709551615")
	req2 = req2.WithContext(WithCallerIdentity(req2.Context(), CallerIdentity{PeerID: "12D3KooWPhone", Email: "alice@example.com"}))
	rec2 := httptest.NewRecorder()
	sup.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("Last-Event-ID=MaxUint64 status = %d, want 400", rec2.Code)
	}

	// 3. Revocation triggered after authorizeHTTP stops replay before writing events.
	checks := 0
	req3 := httptest.NewRequest(http.MethodGet, "/acp?sessionId=acp_hist_1&afterSeq=0", nil)
	req3 = req3.WithContext(WithCallerIdentity(req3.Context(), CallerIdentity{
		PeerID: "12D3KooWPhone",
		Email:  "alice@example.com",
		CheckRevoked: func() error {
			checks++
			if checks >= 2 {
				return errors.New("revoked mid-replay")
			}
			return nil
		},
	}))
	rec3 := httptest.NewRecorder()
	sup.Handler().ServeHTTP(rec3, req3)
	if rec3.Body.Len() != 0 {
		t.Fatalf("expected revoked replay to emit 0 events, got %q", rec3.Body.String())
	}
}
