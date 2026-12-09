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
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const (
	// StoreFile is the SQLite database name inside the node data directory,
	// isolated from agent.db and usage.db.
	StoreFile = "acp.db"

	defaultReplayLimit = 1000
	pruneEveryNEvents  = 256
)

var defaultReplayByteBudget = 16 * 1024 * 1024

var acpStoreErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "agentmesh_acp_store_errors_total",
	Help: "Total ACP SQLite storage decode or persistence errors by operation.",
}, []string{"op"})

// Store persists ACP session metadata, ordered session/update event logs, and
// paired peer grants into a 0600 SQLite WAL database so reconnecting clients
// can replay missed events from any monotonic afterSeq cursor.
type Store struct {
	path                string
	writeDB             *sql.DB
	readDB              *sql.DB
	maxEventsPerSession int

	writeMu sync.Mutex
	closed  bool
}

// OpenStore opens (or creates) acp.db under dir with 0600 permissions.
// If dir is empty, a strictly isolated in-memory SQLite store is opened (for tests).
func OpenStore(dir string, maxEventsPerSession int) (*Store, error) {
	if maxEventsPerSession <= 0 {
		maxEventsPerSession = api.DefaultACPMaxEventsPerSession
	}

	var writeDSN, readDSN, dbPath string
	if dir == "" {
		// Plain ":memory:" with a single connection keeps every test store
		// strictly isolated (unlike file::memory:?cache=shared).
		writeDSN = ":memory:"
		readDSN = writeDSN
	} else {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("creating acp store directory: %w", err)
		}
		dbPath = filepath.Join(dir, StoreFile)
		f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- data dir chosen by operator
		if err != nil {
			return nil, fmt.Errorf("creating acp store file: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("closing acp store file: %w", err)
		}
		if err := os.Chmod(dbPath, 0600); err != nil {
			return nil, fmt.Errorf("securing acp store permissions: %w", err)
		}
		writeDSN = sqliteFileDSN(dbPath, "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
		readDSN = sqliteFileDSN(dbPath, "mode=ro&_pragma=busy_timeout(5000)")
	}

	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("opening acp store writer: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	if err := initACPSchema(writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}
	if dbPath != "" {
		tightenSQLiteSidecarPerms(dbPath)
	}

	var readDB *sql.DB
	if dir == "" {
		readDB = writeDB
	} else {
		readDB, err = sql.Open("sqlite", readDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("opening acp store reader: %w", err)
		}
		readDB.SetMaxOpenConns(4)
	}

	return &Store{
		path:                dbPath,
		writeDB:             writeDB,
		readDB:              readDB,
		maxEventsPerSession: maxEventsPerSession,
	}, nil
}

func sqliteFileDSN(dbPath, rawQuery string) string {
	return formatSQLiteFileURI(filepath.ToSlash(dbPath), rawQuery)
}

// formatSQLiteFileURI formats a forward-slash filesystem path as an RFC 8089 /
// SQLite file: URI so Windows drive paths ("C:/...") and relative paths are not
// misinterpreted by SQLite as a URI authority.
func formatSQLiteFileURI(slashPath, rawQuery string) string {
	u := &url.URL{
		Scheme:   "file",
		RawQuery: rawQuery,
	}
	switch {
	case len(slashPath) >= 2 && ((slashPath[0] >= 'a' && slashPath[0] <= 'z') || (slashPath[0] >= 'A' && slashPath[0] <= 'Z')) && slashPath[1] == ':':
		u.Path = "/" + slashPath
	case strings.HasPrefix(slashPath, "/"):
		u.Path = slashPath
	default:
		u.OmitHost = true
		u.Path = slashPath
	}
	return u.String()
}

func tightenSQLiteSidecarPerms(dbPath string) {
	for _, suffix := range []string{"-wal", "-shm"} {
		p := dbPath + suffix
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0600)
		}
	}
}

func initACPSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS acp_sessions (
	session_id TEXT PRIMARY KEY,
	service_name TEXT NOT NULL DEFAULT '',
	acp_session_id TEXT NOT NULL DEFAULT '',
	agent_id TEXT NOT NULL,
	cwd TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	status INTEGER NOT NULL,
	gateway_mode INTEGER NOT NULL DEFAULT 0,
	active_provider TEXT NOT NULL DEFAULT '',
	active_model TEXT NOT NULL DEFAULT '',
	last_seq INTEGER NOT NULL DEFAULT 0,
	exit_code INTEGER NOT NULL DEFAULT 0,
	error_message TEXT NOT NULL DEFAULT '',
	initialize_result_json TEXT NOT NULL DEFAULT '',
	session_new_result_json TEXT NOT NULL DEFAULT '',
	create_time_ns INTEGER NOT NULL,
	update_time_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS acp_events (
	session_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	kind INTEGER NOT NULL,
	event_time_ns INTEGER NOT NULL,
	jsonrpc_payload BLOB,
	permission_json TEXT NOT NULL DEFAULT '',
	status INTEGER NOT NULL DEFAULT 0,
	stderr_line TEXT NOT NULL DEFAULT '',
	resolved_option_id TEXT NOT NULL DEFAULT '',
	resolved_cancelled INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS acp_paired_peers (
	service_name TEXT NOT NULL,
	peer_id TEXT NOT NULL,
	principal TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	expire_time_ns INTEGER NOT NULL,
	PRIMARY KEY (service_name, peer_id, principal, session_id)
);

CREATE INDEX IF NOT EXISTS idx_acp_sessions_update ON acp_sessions(update_time_ns DESC);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("initializing acp schema: %w", err)
	}
	for _, col := range []string{
		`ALTER TABLE acp_sessions ADD COLUMN service_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE acp_sessions ADD COLUMN initialize_result_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE acp_sessions ADD COLUMN session_new_result_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE acp_events ADD COLUMN permission_json TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(col); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("migrating acp schema: %w", err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_acp_sessions_service_update ON acp_sessions(service_name, update_time_ns DESC)`); err != nil {
		return fmt.Errorf("creating acp service index: %w", err)
	}
	if err := migratePairedPeersPrincipal(db); err != nil {
		return err
	}
	return nil
}

func tableHasColumn(db *sql.DB, table, targetCol string) (bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, fmt.Errorf("inspecting %s schema: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return false, fmt.Errorf("scanning %s schema: %w", table, err)
		}
		if name == targetCol {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migratePairedPeersPrincipal upgrades pre-v0.4.0 acp_paired_peers tables that
// lacked the principal primary-key column. Old unbound grants are discarded
// fail-closed so principals sharing a proxy peer never inherit prior grants.
func migratePairedPeersPrincipal(db *sql.DB) error {
	hasPrincipal, err := tableHasColumn(db, "acp_paired_peers", "principal")
	if err != nil {
		return err
	}
	if hasPrincipal {
		return nil
	}
	if _, err := db.Exec(`
		DROP TABLE acp_paired_peers;
		CREATE TABLE acp_paired_peers (
			service_name TEXT NOT NULL,
			peer_id TEXT NOT NULL,
			principal TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			expire_time_ns INTEGER NOT NULL,
			PRIMARY KEY (service_name, peer_id, principal, session_id)
		);
	`); err != nil {
		return fmt.Errorf("migrating acp_paired_peers principal schema: %w", err)
	}
	return nil
}

// Close closes both writer and reader database handles.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var firstErr error
	if s.readDB != nil && s.readDB != s.writeDB {
		if err := s.readDB.Close(); err != nil {
			firstErr = err
		}
	}
	if s.writeDB != nil {
		if err := s.writeDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MarkActiveSessionsExited marks sessions left in an active state by a prior
// daemon process as EXITED while preserving their event history for replay.
func (s *Store) MarkActiveSessionsExited() error {
	if s == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return nil
	}
	now := time.Now().UTC().UnixNano()
	_, err := s.writeDB.Exec(
		`UPDATE acp_sessions SET status = ?, update_time_ns = ?, error_message = CASE WHEN error_message = '' THEN 'supervisor restarted' ELSE error_message END
		 WHERE status IN (?, ?, ?, ?)`,
		int(SessionStatusExited),
		now,
		int(SessionStatusStarting),
		int(SessionStatusIdle),
		int(SessionStatusRunning),
		int(SessionStatusWaitingPermission),
	)
	return err
}

// UpsertSession writes or updates session metadata.
func (s *Store) UpsertSession(sess *SessionSummary) error {
	if s == nil || sess == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return nil
	}
	createNS := time.Now().UTC().UnixNano()
	if !sess.CreateTime.IsZero() {
		createNS = sess.CreateTime.UTC().UnixNano()
	}
	updateNS := time.Now().UTC().UnixNano()
	if !sess.UpdateTime.IsZero() {
		updateNS = sess.UpdateTime.UTC().UnixNano()
	}
	_, err := s.writeDB.Exec(`
		INSERT INTO acp_sessions (
			session_id, service_name, acp_session_id, agent_id, cwd, title, status,
			gateway_mode, active_provider, active_model, last_seq,
			exit_code, error_message, create_time_ns, update_time_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET
			service_name = CASE WHEN excluded.service_name != '' THEN excluded.service_name ELSE acp_sessions.service_name END,
			acp_session_id = excluded.acp_session_id,
			title = excluded.title,
			status = excluded.status,
			gateway_mode = excluded.gateway_mode,
			active_provider = excluded.active_provider,
			active_model = excluded.active_model,
			last_seq = MAX(acp_sessions.last_seq, excluded.last_seq),
			exit_code = excluded.exit_code,
			error_message = excluded.error_message,
			update_time_ns = excluded.update_time_ns
	`,
		sess.SessionID,
		sess.ServiceName,
		sess.ACPSessionID,
		sess.AgentID,
		sess.CWD,
		sess.Title,
		int(sess.Status),
		int(sess.GatewayMode),
		sess.ActiveProvider,
		sess.ActiveModel,
		int64(sess.LastSeq),
		sess.ExitCode,
		sess.ErrorMessage,
		createNS,
		updateNS,
	)
	if s.path != "" {
		tightenSQLiteSidecarPerms(s.path)
	}
	return err
}

// UpdateSessionHandshake stores the agent's initialize and session/new JSON
// results so attaching clients can inspect native modes, models, and capabilities.
func (s *Store) UpdateSessionHandshake(sessionID, initJSON, newJSON string) error {
	if s == nil || sessionID == "" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return nil
	}
	_, err := s.writeDB.Exec(
		`UPDATE acp_sessions SET initialize_result_json = ?, session_new_result_json = ? WHERE session_id = ?`,
		initJSON, newJSON, sessionID,
	)
	return err
}

// GetSessionHandshake loads persisted initialize and session/new JSON results.
func (s *Store) GetSessionHandshake(sessionID string) (initJSON, newJSON string, err error) {
	if s == nil {
		return "", "", sql.ErrNoRows
	}
	err = s.readDB.QueryRow(
		`SELECT initialize_result_json, session_new_result_json FROM acp_sessions WHERE session_id = ?`,
		sessionID,
	).Scan(&initJSON, &newJSON)
	return initJSON, newJSON, err
}

// GetSessionHandshakeForService loads persisted initialize and session/new JSON
// results strictly scoped to serviceName.
func (s *Store) GetSessionHandshakeForService(serviceName, sessionID string) (initJSON, newJSON string, err error) {
	if s == nil {
		return "", "", sql.ErrNoRows
	}
	err = s.readDB.QueryRow(
		`SELECT initialize_result_json, session_new_result_json FROM acp_sessions WHERE session_id = ? AND service_name = ?`,
		sessionID, serviceName,
	).Scan(&initJSON, &newJSON)
	return initJSON, newJSON, err
}

// RecordPairedPeer records a peer- and principal-bound pairing grant redeemed
// from a single-use pairing code. When sessionID is empty, the grant applies to
// the full service; otherwise it authorizes only that specific session_id.
func (s *Store) RecordPairedPeer(serviceName, peerID, principal, sessionID string, expiresAt time.Time) error {
	if s == nil || serviceName == "" || peerID == "" || principal == "" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return nil
	}
	now := time.Now().UTC().UnixNano()
	_, _ = s.writeDB.Exec(`DELETE FROM acp_paired_peers WHERE expire_time_ns <= ?`, now)
	_, err := s.writeDB.Exec(`
		INSERT INTO acp_paired_peers (service_name, peer_id, principal, session_id, expire_time_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(service_name, peer_id, principal, session_id) DO UPDATE SET
			expire_time_ns = MAX(acp_paired_peers.expire_time_ns, excluded.expire_time_ns)
	`, serviceName, peerID, principal, sessionID, expiresAt.UTC().UnixNano())
	if s.path != "" {
		tightenSQLiteSidecarPerms(s.path)
	}
	return err
}

// IsPeerPaired reports whether (peerID, principal) holds a non-expired pairing
// grant for serviceName covering targetSessionID (empty targetSessionID requires
// a service-wide grant, i.e., session_id = ”).
func (s *Store) IsPeerPaired(serviceName, peerID, principal, targetSessionID string) bool {
	if s == nil || serviceName == "" || peerID == "" || principal == "" {
		return false
	}
	now := time.Now().UTC().UnixNano()
	var count int
	var err error
	if targetSessionID == "" {
		err = s.readDB.QueryRow(`
			SELECT COUNT(1) FROM acp_paired_peers
			WHERE service_name = ? AND peer_id = ? AND principal = ? AND session_id = '' AND expire_time_ns > ?
		`, serviceName, peerID, principal, now).Scan(&count)
	} else {
		err = s.readDB.QueryRow(`
			SELECT COUNT(1) FROM acp_paired_peers
			WHERE service_name = ? AND peer_id = ? AND principal = ? AND (session_id = '' OR session_id = ?) AND expire_time_ns > ?
		`, serviceName, peerID, principal, targetSessionID, now).Scan(&count)
	}
	return err == nil && count > 0
}

// HasAnyPairedGrant reports whether (peerID, principal) holds any non-expired
// pairing grant (service-wide or session-scoped) for serviceName.
func (s *Store) HasAnyPairedGrant(serviceName, peerID, principal string) bool {
	if s == nil || serviceName == "" || peerID == "" || principal == "" {
		return false
	}
	now := time.Now().UTC().UnixNano()
	var count int
	err := s.readDB.QueryRow(`
		SELECT COUNT(1) FROM acp_paired_peers
		WHERE service_name = ? AND peer_id = ? AND principal = ? AND expire_time_ns > ?
	`, serviceName, peerID, principal, now).Scan(&count)
	return err == nil && count > 0
}

// DeletePairedPeersForService removes all persisted pairing grants for serviceName.
func (s *Store) DeletePairedPeersForService(serviceName string) error {
	if s == nil || serviceName == "" {
		return nil
	}
	_, err := s.writeDB.Exec(`DELETE FROM acp_paired_peers WHERE service_name = ?`, serviceName)
	return err
}

// AppendEvent assigns the next monotonic sequence number for ev.SessionID,
// persists the event durably, updates acp_sessions.last_seq, and prunes old
// events beyond maxEventsPerSession.
func (s *Store) AppendEvent(ev *Event) (uint64, error) {
	if s == nil {
		return 0, fmt.Errorf("acp store is nil")
	}
	if ev == nil || ev.SessionID == "" {
		return 0, fmt.Errorf("event session_id is required")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed {
		return 0, fmt.Errorf("acp store is closed")
	}

	var permJSON string
	if ev.Permission != nil {
		b, err := json.Marshal(ev.Permission)
		if err != nil {
			return 0, fmt.Errorf("marshaling pending permission: %w", err)
		}
		permJSON = string(b)
	}

	eventNS := time.Now().UTC().UnixNano()
	if !ev.EventTime.IsZero() {
		eventNS = ev.EventTime.UTC().UnixNano()
	} else {
		ev.EventTime = time.Unix(0, eventNS).UTC()
	}

	tx, err := s.writeDB.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var lastSeq int64
	err = tx.QueryRow(`
		SELECT MAX(
			COALESCE((SELECT last_seq FROM acp_sessions WHERE session_id = ?), 0),
			COALESCE((SELECT MAX(seq) FROM acp_events WHERE session_id = ?), 0)
		)
	`, ev.SessionID, ev.SessionID).Scan(&lastSeq)
	if err != nil {
		return 0, err
	}
	nextSeq := uint64(lastSeq) + 1

	var cancelledInt int
	if ev.ResolvedCancelled {
		cancelledInt = 1
	}

	if _, err := tx.Exec(`
		INSERT INTO acp_events (
			session_id, seq, kind, event_time_ns, jsonrpc_payload,
			permission_json, status, stderr_line, resolved_option_id, resolved_cancelled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ev.SessionID,
		int64(nextSeq),
		int(ev.Kind),
		eventNS,
		ev.JSONRPCPayload,
		permJSON,
		int(ev.Status),
		ev.StderrLine,
		ev.ResolvedOptionID,
		cancelledInt,
	); err != nil {
		return 0, err
	}

	if _, err := tx.Exec(`UPDATE acp_sessions SET last_seq = ?, update_time_ns = ? WHERE session_id = ?`,
		int64(nextSeq), eventNS, ev.SessionID); err != nil {
		return 0, err
	}

	if s.maxEventsPerSession > 0 && nextSeq > uint64(s.maxEventsPerSession) && nextSeq%pruneEveryNEvents == 0 {
		cutoff := nextSeq - uint64(s.maxEventsPerSession)
		if _, err := tx.Exec(`DELETE FROM acp_events WHERE session_id = ? AND seq <= ?`, ev.SessionID, int64(cutoff)); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if s.path != "" {
		tightenSQLiteSidecarPerms(s.path)
	}
	ev.Seq = nextSeq
	return nextSeq, nil
}

// EventsAfter returns events for sessionID strictly after afterSeq in ascending seq order.
func (s *Store) EventsAfter(sessionID string, afterSeq uint64, limit int) ([]*Event, error) {
	evs, _, err := s.EventsAfterPage(sessionID, afterSeq, limit)
	return evs, err
}

// EventsAfterPage returns up to limit events strictly after afterSeq in ascending
// seq order, along with hasMore reporting whether additional events exist.
func (s *Store) EventsAfterPage(sessionID string, afterSeq uint64, limit int) ([]*Event, bool, error) {
	return s.eventsAfterPage(sessionID, "", afterSeq, limit)
}

// EventsAfterPageForService returns up to limit events strictly after afterSeq
// only if sessionID belongs to serviceName.
func (s *Store) EventsAfterPageForService(serviceName, sessionID string, afterSeq uint64, limit int) ([]*Event, bool, error) {
	if serviceName == "" {
		return nil, false, nil
	}
	return s.eventsAfterPage(sessionID, serviceName, afterSeq, limit)
}

func (s *Store) eventsAfterPage(sessionID, serviceName string, afterSeq uint64, limit int) ([]*Event, bool, error) {
	if s == nil {
		return nil, false, nil
	}
	if afterSeq > math.MaxInt64 {
		return nil, false, fmt.Errorf("afterSeq %d exceeds maximum supported sequence number", afterSeq)
	}
	if limit <= 0 {
		limit = defaultReplayLimit
	}
	var (
		rows *sql.Rows
		err  error
	)
	if serviceName == "" {
		rows, err = s.readDB.Query(`
			SELECT seq, kind, event_time_ns, jsonrpc_payload, permission_json,
			       status, stderr_line, resolved_option_id, resolved_cancelled
			FROM acp_events
			WHERE session_id = ? AND seq > ?
			ORDER BY seq ASC
			LIMIT ?
		`, sessionID, int64(afterSeq), limit+1)
	} else {
		rows, err = s.readDB.Query(`
			SELECT e.seq, e.kind, e.event_time_ns, e.jsonrpc_payload, e.permission_json,
			       e.status, e.stderr_line, e.resolved_option_id, e.resolved_cancelled
			FROM acp_events e
			INNER JOIN acp_sessions s ON s.session_id = e.session_id
			WHERE e.session_id = ? AND s.service_name = ? AND e.seq > ?
			ORDER BY e.seq ASC
			LIMIT ?
		`, sessionID, serviceName, int64(afterSeq), limit+1)
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()

	var out []*Event
	hasMore := false
	totalBytes := 0
	for rows.Next() {
		var (
			seq               int64
			kind              int
			eventNS           int64
			jsonrpcPayload    []byte
			permJSON          string
			status            int
			stderrLine        string
			resolvedOptionID  string
			resolvedCancelled int
		)
		if err := rows.Scan(&seq, &kind, &eventNS, &jsonrpcPayload, &permJSON, &status, &stderrLine, &resolvedOptionID, &resolvedCancelled); err != nil {
			return nil, false, err
		}
		evBytes := len(jsonrpcPayload) + len(permJSON) + len(stderrLine)
		if len(out) > 0 && defaultReplayByteBudget > 0 && totalBytes+evBytes > defaultReplayByteBudget {
			hasMore = true
			break
		}
		ev := &Event{
			Seq:               uint64(seq),
			SessionID:         sessionID,
			Kind:              EventKind(kind),
			EventTime:         time.Unix(0, eventNS).UTC(),
			JSONRPCPayload:    jsonrpcPayload,
			Status:            SessionStatus(status),
			StderrLine:        stderrLine,
			ResolvedOptionID:  resolvedOptionID,
			ResolvedCancelled: resolvedCancelled != 0,
		}
		if permJSON != "" {
			var perm PendingPermission
			if err := json.Unmarshal([]byte(permJSON), &perm); err != nil {
				acpStoreErrorsTotal.WithLabelValues("unmarshal_permission").Inc()
				logger.Warnw("ACP failed to decode persisted permission JSON",
					"session_id", sessionID, "seq", seq, "error", err.Error())
			} else {
				ev.Permission = &perm
			}
		}
		totalBytes += evBytes
		out = append(out, ev)
		if len(out) > limit {
			hasMore = true
			out = out[:limit]
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, hasMore, nil
}

// ListSessions returns persisted session summaries ordered by most recently updated first.
func (s *Store) ListSessions(limit int) ([]*SessionSummary, error) {
	return s.listSessions("", limit)
}

// ListSessionsForService returns persisted session summaries strictly owned by
// serviceName, ordered by most recently updated first.
func (s *Store) ListSessionsForService(serviceName string, limit int) ([]*SessionSummary, error) {
	if serviceName == "" {
		return nil, nil
	}
	return s.listSessions(serviceName, limit)
}

func (s *Store) listSessions(serviceName string, limit int) ([]*SessionSummary, error) {
	if s == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if serviceName == "" {
		rows, err = s.readDB.Query(`
			SELECT session_id, service_name, acp_session_id, agent_id, cwd, title, status,
			       gateway_mode, active_provider, active_model, last_seq,
			       exit_code, error_message, create_time_ns, update_time_ns
			FROM acp_sessions
			ORDER BY update_time_ns DESC
			LIMIT ?
		`, limit)
	} else {
		rows, err = s.readDB.Query(`
			SELECT session_id, service_name, acp_session_id, agent_id, cwd, title, status,
			       gateway_mode, active_provider, active_model, last_seq,
			       exit_code, error_message, create_time_ns, update_time_ns
			FROM acp_sessions
			WHERE service_name = ?
			ORDER BY update_time_ns DESC
			LIMIT ?
		`, serviceName, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []*SessionSummary
	for rows.Next() {
		sess, err := scanSessionSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// GetSession loads a single persisted session summary by session ID.
func (s *Store) GetSession(sessionID string) (*SessionSummary, error) {
	if s == nil {
		return nil, sql.ErrNoRows
	}
	row := s.readDB.QueryRow(`
		SELECT session_id, service_name, acp_session_id, agent_id, cwd, title, status,
		       gateway_mode, active_provider, active_model, last_seq,
		       exit_code, error_message, create_time_ns, update_time_ns
		FROM acp_sessions
		WHERE session_id = ?
	`, sessionID)
	return scanSessionSummary(row)
}

// GetSessionForService loads a single persisted session summary strictly scoped
// to serviceName.
func (s *Store) GetSessionForService(serviceName, sessionID string) (*SessionSummary, error) {
	if s == nil {
		return nil, sql.ErrNoRows
	}
	row := s.readDB.QueryRow(`
		SELECT session_id, service_name, acp_session_id, agent_id, cwd, title, status,
		       gateway_mode, active_provider, active_model, last_seq,
		       exit_code, error_message, create_time_ns, update_time_ns
		FROM acp_sessions
		WHERE session_id = ? AND service_name = ?
	`, sessionID, serviceName)
	return scanSessionSummary(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSessionSummary(r rowScanner) (*SessionSummary, error) {
	var (
		sessionID      string
		serviceName    string
		acpSessionID   string
		agentID        string
		cwd            string
		title          string
		status         int
		gatewayMode    int
		activeProvider string
		activeModel    string
		lastSeq        int64
		exitCode       int32
		errMsg         string
		createNS       int64
		updateNS       int64
	)
	if err := r.Scan(
		&sessionID, &serviceName, &acpSessionID, &agentID, &cwd, &title, &status,
		&gatewayMode, &activeProvider, &activeModel, &lastSeq,
		&exitCode, &errMsg, &createNS, &updateNS,
	); err != nil {
		return nil, err
	}
	return &SessionSummary{
		SessionID:      sessionID,
		ServiceName:    serviceName,
		ACPSessionID:   acpSessionID,
		AgentID:        agentID,
		CWD:            cwd,
		Title:          title,
		Status:         SessionStatus(status),
		GatewayMode:    api.GatewayMode(gatewayMode),
		ActiveProvider: activeProvider,
		ActiveModel:    activeModel,
		LastSeq:        uint64(lastSeq),
		ExitCode:       exitCode,
		ErrorMessage:   errMsg,
		CreateTime:     time.Unix(0, createNS).UTC(),
		UpdateTime:     time.Unix(0, updateNS).UTC(),
	}, nil
}
