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
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore_DiskPermsPersistencePruningAndPagination(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir, 50)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	now := time.Now().UTC()
	if err := st.UpsertSession(&SessionSummary{
		SessionID:    "acp_persist_1",
		ACPSessionID: "child_1",
		AgentID:      "claude",
		CWD:          "/work/repo",
		Title:        "Claude · repo",
		Status:       SessionStatusRunning,
		CreateTime:   now,
		UpdateTime:   now,
	}); err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}
	if err := st.UpdateSessionHandshake("acp_persist_1", `{"protocolVersion":1}`, `{"sessionId":"child_1","modes":[]}`); err != nil {
		t.Fatalf("UpdateSessionHandshake: %v", err)
	}

	// Append 260 events so periodic pruning (every 256 events) trims below maxEventsPerSession=50.
	for i := 0; i < 260; i++ {
		seq, err := st.AppendEvent(&Event{
			SessionID:      "acp_persist_1",
			Kind:           EventKindSessionUpdate,
			JSONRPCPayload: []byte(`{"n":1}`),
		})
		if err != nil {
			t.Fatalf("AppendEvent(%d): %v", i, err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("seq = %d, want %d", seq, i+1)
		}
	}

	// Verify 0600 permissions on acp.db and any WAL/SHM sidecar files.
	for _, name := range []string{StoreFile, StoreFile + "-wal", StoreFile + "-shm"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil {
			if perm := fi.Mode().Perm(); perm != 0600 {
				t.Errorf("%s perms = %o, want 0600", name, perm)
			}
		}
	}

	// Paginate remaining events cleanly via EventsAfterPage.
	page1, hasMore, err := st.EventsAfterPage("acp_persist_1", 0, 20)
	if err != nil {
		t.Fatalf("EventsAfterPage(page1): %v", err)
	}
	if len(page1) != 20 || !hasMore {
		t.Fatalf("page1 len=%d hasMore=%v, want 20 true", len(page1), hasMore)
	}
	if page1[0].Seq <= 200 {
		t.Fatalf("expected pruning of oldest events, got earliest seq=%d", page1[0].Seq)
	}

	// AppendEvent without prior UpsertSession must still assign monotonic seqs without PK collision.
	s1, err := st.AppendEvent(&Event{SessionID: "orphan_sess", Kind: EventKindStderr, StderrLine: "a"})
	if err != nil || s1 != 1 {
		t.Fatalf("orphan AppendEvent #1 = (%d, %v), want (1, nil)", s1, err)
	}
	s2, err := st.AppendEvent(&Event{SessionID: "orphan_sess", Kind: EventKindStderr, StderrLine: "b"})
	if err != nil || s2 != 2 {
		t.Fatalf("orphan AppendEvent #2 = (%d, %v), want (2, nil)", s2, err)
	}

	// Inject a corrupted permission_json string to verify graceful warn + decode survival.
	if _, err := st.writeDB.Exec(`INSERT INTO acp_events (session_id, seq, kind, event_time_ns, permission_json) VALUES (?, ?, ?, ?, ?)`,
		"corrupt_sess", 1, int(EventKindPermissionRequested), now.UnixNano(), "{not-json"); err != nil {
		t.Fatalf("insert corrupt row: %v", err)
	}
	corruptEvs, err := st.EventsAfter("corrupt_sess", 0, 10)
	if err != nil || len(corruptEvs) != 1 || corruptEvs[0].Permission != nil {
		t.Fatalf("corrupt permission decode = (%v, %v), want 1 event with nil permission", corruptEvs, err)
	}

	// Close and reopen store: active session reconciles to EXITED while handshake & history persist.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := OpenStore(dir, 50)
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if err := st2.MarkActiveSessionsExited(); err != nil {
		t.Fatalf("MarkActiveSessionsExited: %v", err)
	}
	gotSess, err := st2.GetSession("acp_persist_1")
	if err != nil {
		t.Fatalf("GetSession after reopen: %v", err)
	}
	if gotSess.Status != SessionStatusExited || gotSess.ErrorMessage != "supervisor restarted" {
		t.Fatalf("reconciled session = (%v, %q), want (EXITED, supervisor restarted)", gotSess.Status, gotSess.ErrorMessage)
	}
	initJSON, newJSON, err := st2.GetSessionHandshake("acp_persist_1")
	if err != nil || initJSON != `{"protocolVersion":1}` || newJSON != `{"sessionId":"child_1","modes":[]}` {
		t.Fatalf("GetSessionHandshake = (%q, %q, %v)", initJSON, newJSON, err)
	}
}

func TestStore_InMemoryIsolationAndPairedPeers(t *testing.T) {
	t.Parallel()
	stA, err := OpenStore("", 100)
	if err != nil {
		t.Fatalf("OpenStore A: %v", err)
	}
	defer func() { _ = stA.Close() }()

	stB, err := OpenStore("", 100)
	if err != nil {
		t.Fatalf("OpenStore B: %v", err)
	}
	defer func() { _ = stB.Close() }()

	if err := stA.UpsertSession(&SessionSummary{
		SessionID: "only_in_a",
		AgentID:   "claude",
		CWD:       "/a",
		Status:    SessionStatusIdle,
	}); err != nil {
		t.Fatalf("UpsertSession A: %v", err)
	}
	if _, err := stB.GetSession("only_in_a"); err == nil {
		t.Fatal("in-memory stores leaked state across instances")
	}

	future := time.Now().UTC().Add(time.Hour)
	past := time.Now().UTC().Add(-time.Minute)
	if err := stA.RecordPairedPeer("devbox", "peer-full", "email:alice@example.com", "", future); err != nil {
		t.Fatal(err)
	}
	if err := stA.RecordPairedPeer("devbox", "peer-scoped", "email:alice@example.com", "acp_42", future); err != nil {
		t.Fatal(err)
	}
	if err := stA.RecordPairedPeer("devbox", "peer-expired", "email:alice@example.com", "", past); err != nil {
		t.Fatal(err)
	}

	if !stA.IsPeerPaired("devbox", "peer-full", "email:alice@example.com", "") || !stA.IsPeerPaired("devbox", "peer-full", "email:alice@example.com", "acp_any") {
		t.Fatal("service-wide paired peer should match both empty and specific session")
	}
	if stA.IsPeerPaired("devbox", "peer-full", "email:bob@example.com", "") {
		t.Fatal("different principal sharing peer-full must NOT inherit pairing grant")
	}
	if stA.IsPeerPaired("devbox", "peer-scoped", "email:alice@example.com", "") {
		t.Fatal("session-scoped paired peer must NOT match unscoped service grant")
	}
	if !stA.IsPeerPaired("devbox", "peer-scoped", "email:alice@example.com", "acp_42") {
		t.Fatal("session-scoped paired peer should match its target session")
	}
	if stA.IsPeerPaired("devbox", "peer-scoped", "email:alice@example.com", "acp_other") {
		t.Fatal("session-scoped paired peer must NOT match a different session")
	}
	if stA.IsPeerPaired("devbox", "peer-expired", "email:alice@example.com", "") {
		t.Fatal("expired paired peer must not match")
	}
}

func TestStore_ServiceNameIsolation(t *testing.T) {
	t.Parallel()
	st, err := OpenStore(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.UpsertSession(&SessionSummary{
		SessionID:   "acp_svc_a",
		ServiceName: "svc-a",
		AgentID:     "claude",
		CWD:         "/repo-a",
		Status:      SessionStatusExited,
	}); err != nil {
		t.Fatalf("UpsertSession svc-a: %v", err)
	}
	if err := st.UpdateSessionHandshake("acp_svc_a", `{"a":1}`, `{"sessionId":"a"}`); err != nil {
		t.Fatalf("UpdateSessionHandshake: %v", err)
	}
	if _, err := st.AppendEvent(&Event{
		SessionID:      "acp_svc_a",
		Kind:           EventKindSessionUpdate,
		JSONRPCPayload: []byte(`{"jsonrpc":"2.0","method":"session/update","params":{"secret":"a"}}`),
	}); err != nil {
		t.Fatalf("AppendEvent svc-a: %v", err)
	}

	if err := st.UpsertSession(&SessionSummary{
		SessionID:   "acp_svc_b",
		ServiceName: "svc-b",
		AgentID:     "claude",
		CWD:         "/repo-b",
		Status:      SessionStatusExited,
	}); err != nil {
		t.Fatalf("UpsertSession svc-b: %v", err)
	}

	// Service B must NOT see Service A's session, handshake, or events.
	listB, err := st.ListSessionsForService("svc-b", 100)
	if err != nil {
		t.Fatalf("ListSessionsForService: %v", err)
	}
	if len(listB) != 1 || listB[0].SessionID != "acp_svc_b" {
		t.Fatalf("ListSessionsForService(svc-b) = %+v, want only acp_svc_b", listB)
	}
	if _, err := st.GetSessionForService("svc-b", "acp_svc_a"); err == nil {
		t.Fatal("GetSessionForService(svc-b, acp_svc_a) succeeded, want error")
	}
	if _, _, err := st.GetSessionHandshakeForService("svc-b", "acp_svc_a"); err == nil {
		t.Fatal("GetSessionHandshakeForService(svc-b, acp_svc_a) succeeded, want error")
	}
	evs, _, err := st.EventsAfterPageForService("svc-b", "acp_svc_a", 0, 100)
	if err != nil {
		t.Fatalf("EventsAfterPageForService: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("EventsAfterPageForService(svc-b, acp_svc_a) returned %d events, want 0", len(evs))
	}

	// Service A still sees its own session and event.
	evsA, _, err := st.EventsAfterPageForService("svc-a", "acp_svc_a", 0, 100)
	if err != nil || len(evsA) != 1 {
		t.Fatalf("EventsAfterPageForService(svc-a, acp_svc_a) = (%d, %v), want (1, nil)", len(evsA), err)
	}

	// Overflowing afterSeq (> math.MaxInt64) must fail closed instead of wrapping to negative int64.
	if _, _, err := st.EventsAfterPage("acp_svc_a", math.MaxUint64, 10); err == nil {
		t.Fatal("EventsAfterPage(MaxUint64) succeeded, want error")
	}
}

func TestStore_EventsAfterPageByteBudgetAndDeletePairedPeers(t *testing.T) {
	st, err := OpenStore(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.UpsertSession(&SessionSummary{
		SessionID:   "acp_big",
		ServiceName: "svc-big",
		AgentID:     "claude",
		CWD:         "/repo",
		Status:      SessionStatusRunning,
	}); err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}

	payload := make([]byte, 1024*1024)
	for i := range payload {
		payload[i] = 'a'
	}
	for i := 0; i < 5; i++ {
		if _, err := st.AppendEvent(&Event{
			SessionID:      "acp_big",
			Kind:           EventKindSessionUpdate,
			JSONRPCPayload: payload,
		}); err != nil {
			t.Fatalf("AppendEvent %d: %v", i, err)
		}
	}

	origBudget := defaultReplayByteBudget
	defaultReplayByteBudget = 2 * 1024 * 1024
	t.Cleanup(func() { defaultReplayByteBudget = origBudget })

	var gotSeqs []uint64
	var cursor uint64
	for pages := 0; pages < 10; pages++ {
		evs, hasMore, err := st.EventsAfterPage("acp_big", cursor, 1000)
		if err != nil {
			t.Fatalf("EventsAfterPage(cursor=%d): %v", cursor, err)
		}
		if len(evs) > 2 {
			t.Fatalf("page returned %d events, want <= 2 under 2 MiB budget", len(evs))
		}
		for _, ev := range evs {
			gotSeqs = append(gotSeqs, ev.Seq)
			cursor = ev.Seq
		}
		if !hasMore {
			break
		}
	}
	if len(gotSeqs) != 5 {
		t.Fatalf("paged %d events, want 5 (%v)", len(gotSeqs), gotSeqs)
	}

	// Verify DeletePairedPeersForService removes only the target service's grants.
	exp := time.Now().UTC().Add(time.Hour)
	if err := st.RecordPairedPeer("svc-a", "peer-1", "email:a@example.com", "", exp); err != nil {
		t.Fatalf("RecordPairedPeer svc-a: %v", err)
	}
	if err := st.RecordPairedPeer("svc-b", "peer-1", "email:a@example.com", "", exp); err != nil {
		t.Fatalf("RecordPairedPeer svc-b: %v", err)
	}
	if err := st.DeletePairedPeersForService("svc-a"); err != nil {
		t.Fatalf("DeletePairedPeersForService: %v", err)
	}
	if st.IsPeerPaired("svc-a", "peer-1", "email:a@example.com", "") {
		t.Fatal("svc-a paired grant still present after DeletePairedPeersForService")
	}
	if !st.IsPeerPaired("svc-b", "peer-1", "email:a@example.com", "") {
		t.Fatal("svc-b paired grant was unexpectedly deleted")
	}
}
