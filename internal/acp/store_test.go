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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestStore_DiskPermsPersistencePruningAndPagination(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir, 50)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	now := time.Now().UTC()
	if err := st.UpsertSession(&api.ACPSessionSummary{
		SessionId:    "acp_persist_1",
		AcpSessionId: "child_1",
		AgentId:      "claude",
		Cwd:          "/work/repo",
		Title:        "Claude · repo",
		Status:       api.ACPSessionStatus_ACP_SESSION_STATUS_RUNNING,
		CreateTime:   timestamppb.New(now),
		UpdateTime:   timestamppb.New(now),
	}); err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}
	if err := st.UpdateSessionHandshake("acp_persist_1", `{"protocolVersion":1}`, `{"sessionId":"child_1","modes":[]}`); err != nil {
		t.Fatalf("UpdateSessionHandshake: %v", err)
	}

	// Append 260 events so periodic pruning (every 256 events) trims below maxEventsPerSession=50.
	for i := 0; i < 260; i++ {
		seq, err := st.AppendEvent(&api.ACPEvent{
			SessionId:      "acp_persist_1",
			Kind:           api.ACPEventKind_ACP_EVENT_KIND_SESSION_UPDATE,
			JsonrpcPayload: []byte(`{"n":1}`),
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
	// Because seq <= 206 was pruned at seq 256, oldest retained seq must be > 200.
	if page1[0].GetSeq() <= 200 {
		t.Fatalf("expected pruning of oldest events, got earliest seq=%d", page1[0].GetSeq())
	}

	// AppendEvent without prior UpsertSession must still assign monotonic seqs without PK collision.
	s1, err := st.AppendEvent(&api.ACPEvent{SessionId: "orphan_sess", Kind: api.ACPEventKind_ACP_EVENT_KIND_STDERR, StderrLine: "a"})
	if err != nil || s1 != 1 {
		t.Fatalf("orphan AppendEvent #1 = (%d, %v), want (1, nil)", s1, err)
	}
	s2, err := st.AppendEvent(&api.ACPEvent{SessionId: "orphan_sess", Kind: api.ACPEventKind_ACP_EVENT_KIND_STDERR, StderrLine: "b"})
	if err != nil || s2 != 2 {
		t.Fatalf("orphan AppendEvent #2 = (%d, %v), want (2, nil)", s2, err)
	}

	// Inject a corrupted permission_proto blob to verify graceful warn + decode survival.
	if _, err := st.writeDB.Exec(`INSERT INTO acp_events (session_id, seq, kind, event_time_ns, permission_proto) VALUES (?, ?, ?, ?, ?)`,
		"corrupt_sess", 1, int(api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED), now.UnixNano(), []byte{0xff, 0xff, 0xff}); err != nil {
		t.Fatalf("insert corrupt row: %v", err)
	}
	corruptEvs, err := st.EventsAfter("corrupt_sess", 0, 10)
	if err != nil || len(corruptEvs) != 1 || corruptEvs[0].GetPermission() != nil {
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
	if gotSess.GetStatus() != api.ACPSessionStatus_ACP_SESSION_STATUS_EXITED || gotSess.GetErrorMessage() != "supervisor restarted" {
		t.Fatalf("reconciled session = (%v, %q), want (EXITED, supervisor restarted)", gotSess.GetStatus(), gotSess.GetErrorMessage())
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

	if err := stA.UpsertSession(&api.ACPSessionSummary{
		SessionId: "only_in_a",
		AgentId:   "claude",
		Cwd:       "/a",
		Status:    api.ACPSessionStatus_ACP_SESSION_STATUS_IDLE,
	}); err != nil {
		t.Fatalf("UpsertSession A: %v", err)
	}
	if _, err := stB.GetSession("only_in_a"); err == nil {
		t.Fatal("in-memory stores leaked state across instances")
	}

	// Paired peer grants: service-wide vs session-scoped vs expired.
	future := time.Now().UTC().Add(time.Hour)
	past := time.Now().UTC().Add(-time.Minute)
	if err := stA.RecordPairedPeer("devbox", "peer-full", "", future); err != nil {
		t.Fatal(err)
	}
	if err := stA.RecordPairedPeer("devbox", "peer-scoped", "acp_42", future); err != nil {
		t.Fatal(err)
	}
	if err := stA.RecordPairedPeer("devbox", "peer-expired", "", past); err != nil {
		t.Fatal(err)
	}

	if !stA.IsPeerPaired("devbox", "peer-full", "") || !stA.IsPeerPaired("devbox", "peer-full", "acp_any") {
		t.Fatal("service-wide paired peer should match both empty and specific session")
	}
	if stA.IsPeerPaired("devbox", "peer-scoped", "") {
		t.Fatal("session-scoped paired peer must NOT match unscoped service grant")
	}
	if !stA.IsPeerPaired("devbox", "peer-scoped", "acp_42") {
		t.Fatal("session-scoped paired peer should match its target session")
	}
	if stA.IsPeerPaired("devbox", "peer-scoped", "acp_other") {
		t.Fatal("session-scoped paired peer must NOT match a different session")
	}
	if stA.IsPeerPaired("devbox", "peer-expired", "") {
		t.Fatal("expired paired peer must not match")
	}
}
