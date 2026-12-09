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

package usage

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/types/known/timestamppb"
	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const (
	// LedgerFile is the SQLite file inside the node data directory, isolated
	// from agent.db (bbolt) so telemetry never contends with identity storage.
	LedgerFile = "usage.db"

	defaultRetentionDays = 30
	writeQueueSize       = 4096
	recentRingCap        = 200
)

// Ledger persists gateway telemetry to a local 0600 SQLite database using a
// dedicated single-writer connection (avoiding SQLITE_BUSY under modernc.org/sqlite)
// and a separate read-only connection for stats queries, plus an in-memory ring
// for sub-millisecond statusline and live UI snapshots.
type Ledger struct {
	path          string
	writeDB       *sql.DB
	readDB        *sql.DB
	pricer        *Pricer
	retentionDays int

	closeMu      sync.RWMutex
	closed       bool
	workerCtx    context.Context
	workerCancel context.CancelFunc

	ch      chan Record
	flushCh chan chan struct{}
	resetCh chan chan error
	done    chan struct{}
	dropped atomic.Int64

	mu           sync.RWMutex
	recent       []Record
	lastBackend  string
	lastModel    string
	lastRemapped bool
	lastXlated   bool
}

// LiveSnapshot summarizes the last served request for instant statusline reads.
type LiveSnapshot struct {
	LastBackend    string
	LastModel      string
	LastRemapped   bool
	LastTranslated bool
}

// OpenLedger opens (or creates) usage.db under dir with 0600 file permissions.
// If an existing usage.db fails PRAGMA quick_check(1) or schema initialization,
// it is quarantined to usage.db.corrupt.<timestamp> and recreated cleanly so a
// corrupt telemetry file never bricks gateway startup.
func OpenLedger(dir string, pricer *Pricer, retentionDays int) (*Ledger, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("creating usage ledger directory: %w", err)
	}
	if pricer == nil {
		pricer = NewPricer(nil)
	}
	if retentionDays <= 0 {
		retentionDays = defaultRetentionDays
	}

	dbPath := filepath.Join(dir, LedgerFile)
	existed := false
	if fi, statErr := os.Stat(dbPath); statErr == nil && fi.Size() > 0 {
		existed = true
	}

	l, err := openLedgerOnce(dbPath, pricer, retentionDays)
	if err == nil {
		return l, nil
	}
	if !existed {
		return nil, err
	}
	backupPath := quarantineCorruptLedger(dbPath)
	logger.Warnw("[Usage] usage ledger failed integrity check; quarantined and recreating", "path", dbPath, "backup_path", backupPath, "error", err)
	return openLedgerOnce(dbPath, pricer, retentionDays)
}

func quarantineCorruptLedger(dbPath string) string {
	suffix := fmt.Sprintf(".corrupt.%d", time.Now().UTC().UnixNano())
	backupPath := dbPath + suffix
	_ = os.Rename(dbPath, backupPath)
	for _, sidecar := range []string{"-wal", "-shm"} {
		_ = os.Rename(dbPath+sidecar, backupPath+sidecar)
	}
	return backupPath
}

func openLedgerOnce(dbPath string, pricer *Pricer, retentionDays int) (*Ledger, error) {
	// Pre-create with 0600 so permissions are restrictive from the first byte.
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- data dir chosen by operator
	if err != nil {
		return nil, fmt.Errorf("creating usage ledger file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("closing usage ledger file: %w", err)
	}
	if err := os.Chmod(dbPath, 0600); err != nil {
		return nil, fmt.Errorf("securing usage ledger file permissions: %w", err)
	}

	writeDSN := sqliteFileDSN(dbPath, "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("opening usage ledger writer: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	var checkRes string
	if err := writeDB.QueryRow(`PRAGMA quick_check(1)`).Scan(&checkRes); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("usage ledger quick_check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(checkRes), "ok") {
		_ = writeDB.Close()
		return nil, fmt.Errorf("usage ledger quick_check reported corruption: %s", checkRes)
	}

	if err := initLedgerSchema(writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}
	tightenSQLiteSidecarPerms(dbPath)

	readDSN := sqliteFileDSN(dbPath, "mode=ro&_pragma=busy_timeout(5000)")
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("opening usage ledger reader: %w", err)
	}
	readDB.SetMaxOpenConns(4)

	workerCtx, workerCancel := context.WithCancel(context.Background())
	l := &Ledger{
		path:          dbPath,
		writeDB:       writeDB,
		readDB:        readDB,
		pricer:        pricer,
		retentionDays: retentionDays,
		workerCtx:     workerCtx,
		workerCancel:  workerCancel,
		ch:            make(chan Record, writeQueueSize),
		flushCh:       make(chan chan struct{}, 16),
		resetCh:       make(chan chan error, 4),
		done:          make(chan struct{}),
		recent:        make([]Record, 0, recentRingCap),
	}
	go l.writerLoop()
	return l, nil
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
		sidecar := dbPath + suffix
		if _, err := os.Stat(sidecar); err == nil {
			if err := os.Chmod(sidecar, 0600); err != nil {
				logger.Warnw("[Usage] failed to set 0600 permissions on SQLite sidecar", "path", sidecar, "error", err)
			}
		}
	}
}

func initLedgerSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS gateway_usage (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			event_time_ms INTEGER NOT NULL,
			request_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			client TEXT NOT NULL DEFAULT '',
			principal TEXT NOT NULL DEFAULT '',
			actor_node TEXT NOT NULL DEFAULT '',
			mesh_task TEXT NOT NULL DEFAULT '',
			trust_zone TEXT NOT NULL DEFAULT '',
			route_kind TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			requested_model TEXT NOT NULL DEFAULT '',
			served_model TEXT NOT NULL DEFAULT '',
			ingress_protocol TEXT NOT NULL DEFAULT '',
			upstream_protocol TEXT NOT NULL DEFAULT '',
			translated INTEGER NOT NULL DEFAULT 0,
			failovers INTEGER NOT NULL DEFAULT 0,
			input_tokens INTEGER NOT NULL DEFAULT 0,
			output_tokens INTEGER NOT NULL DEFAULT 0,
			cache_read_tokens INTEGER NOT NULL DEFAULT 0,
			cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
			reasoning_tokens INTEGER NOT NULL DEFAULT 0,
			estimated_cost_usd REAL NOT NULL DEFAULT 0,
			estimated_saved_usd REAL NOT NULL DEFAULT 0,
			ttft_ms INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			http_status INTEGER NOT NULL DEFAULT 0,
			decision TEXT NOT NULL DEFAULT '',
			error_code TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_usage_time ON gateway_usage (event_time_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_usage_zone_time ON gateway_usage (trust_zone, event_time_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_usage_session ON gateway_usage (session_id, event_time_ms)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("initializing usage ledger schema: %w", err)
		}
	}
	return nil
}

// Record applies pricing if unset, updates the in-memory ring, and enqueues the
// record for async SQLite persistence.
func (l *Ledger) Record(rec Record) {
	if l == nil {
		return
	}
	rec.Sanitize()
	if rec.EventTime.IsZero() {
		rec.EventTime = time.Now().UTC()
	}
	if rec.EstimatedCostUSD == 0 && rec.EstimatedSavedUSD == 0 && l.pricer != nil {
		l.pricer.Apply(&rec)
	}
	rec.Sanitize()

	l.mu.Lock()
	if len(l.recent) >= recentRingCap {
		copy(l.recent, l.recent[1:])
		l.recent[len(l.recent)-1] = rec
	} else {
		l.recent = append(l.recent, rec)
	}
	if rec.Decision == "allow" && rec.Provider != "" {
		l.lastBackend = rec.Provider
		l.lastModel = firstNonEmpty(rec.ServedModel, rec.RequestedModel)
		l.lastRemapped = rec.RequestedModel != "" && rec.ServedModel != "" &&
			normalizeModelKey(rec.RequestedModel) != normalizeModelKey(rec.ServedModel)
		l.lastXlated = rec.Translated
	}
	l.mu.Unlock()

	l.closeMu.RLock()
	if l.closed {
		l.closeMu.RUnlock()
		gatewayUsageDroppedTotal.WithLabelValues("ledger").Inc()
		return
	}
	select {
	case l.ch <- rec:
	default:
		n := l.dropped.Add(1)
		gatewayUsageDroppedTotal.WithLabelValues("ledger").Inc()
		if n == 1 || n%100 == 0 {
			logger.Warnw("[Usage] async ledger queue full; dropping usage records", "dropped_total", n)
		}
	}
	l.closeMu.RUnlock()
}

// Live returns the most recently served backend and remap/translation flags.
func (l *Ledger) Live() LiveSnapshot {
	if l == nil {
		return LiveSnapshot{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return LiveSnapshot{
		LastBackend:    l.lastBackend,
		LastModel:      l.lastModel,
		LastRemapped:   l.lastRemapped,
		LastTranslated: l.lastXlated,
	}
}

// RecentEvents returns up to limit most recent events (newest first), optionally
// filtered by trustZone.
func (l *Ledger) RecentEvents(limit int, trustZone string) []*api.GatewayRecentEvent {
	if l == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	l.mu.RLock()
	snap := append([]Record(nil), l.recent...)
	l.mu.RUnlock()

	normZone := ""
	if trustZone != "" {
		normZone = api.NormalizeTrustZone(trustZone)
	}
	out := make([]*api.GatewayRecentEvent, 0, min(limit, len(snap)))
	for i := len(snap) - 1; i >= 0 && len(out) < limit; i-- {
		r := snap[i]
		if normZone != "" && api.NormalizeTrustZone(r.TrustZone) != normZone {
			continue
		}
		out = append(out, &api.GatewayRecentEvent{
			EventTime:         timestamppb.New(r.EventTime),
			RequestId:         r.RequestID,
			SessionId:         r.SessionID,
			Client:            r.Client,
			TrustZone:         r.TrustZone,
			Provider:          r.Provider,
			RequestedModel:    r.RequestedModel,
			ServedModel:       r.ServedModel,
			IngressProtocol:   r.IngressProtocol,
			UpstreamProtocol:  r.UpstreamProtocol,
			Translated:        r.Translated,
			InputTokens:       r.Usage.InputTokens,
			OutputTokens:      r.Usage.OutputTokens,
			CacheReadTokens:   r.Usage.CacheReadTokens,
			EstimatedCostUsd:  r.EstimatedCostUSD,
			EstimatedSavedUsd: r.EstimatedSavedUSD,
			TtftMs:            r.TTFTMs,
			DurationMs:        r.DurationMs,
			HttpStatus:        int32(r.HTTPStatus),
			Decision:          r.Decision,
			ErrorCode:         r.ErrorCode,
		})
	}
	return out
}

// Flush drains all currently queued records synchronously into SQLite (useful
// for clean shutdown, exit receipts, and deterministic tests).
func (l *Ledger) Flush(ctx context.Context) error {
	if l == nil {
		return nil
	}
	reply := make(chan struct{})
	select {
	case l.flushCh <- reply:
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-reply:
		return nil
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes all pending records and closes both SQLite handles.
func (l *Ledger) Close(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.closeMu.Lock()
	if !l.closed {
		l.closed = true
		close(l.ch)
	}
	l.closeMu.Unlock()

	var waitErr error
	select {
	case <-l.done:
	case <-ctx.Done():
		waitErr = ctx.Err()
		l.workerCancel()
		<-l.done
	}
	l.workerCancel()
	errR := l.readDB.Close()
	errW := l.writeDB.Close()
	if waitErr != nil {
		return waitErr
	}
	if errW != nil {
		return errW
	}
	return errR
}

func (l *Ledger) writerLoop() {
	defer close(l.done)
	flushTicker := time.NewTicker(250 * time.Millisecond)
	defer flushTicker.Stop()
	pruneTicker := time.NewTicker(1 * time.Hour)
	defer pruneTicker.Stop()

	// Run an initial retention sweep on startup so short CLI sessions still
	// bound usage.db growth.
	if err := l.Prune(l.workerCtx); err != nil && l.workerCtx.Err() == nil {
		logger.Warnw("[Usage] startup retention prune failed", "error", err)
	}

	batch := make([]Record, 0, 128)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := l.insertBatch(l.workerCtx, batch); err != nil {
			gatewayUsageDroppedTotal.WithLabelValues("ledger").Add(float64(len(batch)))
			logger.Warnw("[Usage] failed to persist usage records", "records", len(batch), "error", err)
		}
		batch = batch[:0]
	}

	drainQueued := func() bool {
		for {
			select {
			case rec, ok := <-l.ch:
				if !ok {
					return true
				}
				batch = append(batch, rec)
			default:
				return false
			}
		}
	}

	for {
		select {
		case rec, ok := <-l.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, rec)
			if len(batch) >= 128 {
				flush()
			}
		case reply := <-l.flushCh:
			closed := drainQueued()
			flush()
			close(reply)
			if closed {
				return
			}
		case reply := <-l.resetCh:
			closed := drainQueued()
			batch = batch[:0]
			l.mu.Lock()
			l.recent = l.recent[:0]
			l.lastBackend = ""
			l.lastModel = ""
			l.lastRemapped = false
			l.lastXlated = false
			l.mu.Unlock()
			_, err := l.writeDB.ExecContext(l.workerCtx, `DELETE FROM gateway_usage`)
			if err == nil {
				if _, cpErr := l.writeDB.ExecContext(l.workerCtx, `PRAGMA wal_checkpoint(TRUNCATE)`); cpErr != nil {
					logger.Warnw("[Usage] WAL checkpoint after reset failed", "error", cpErr)
				}
			}
			reply <- err
			close(reply)
			if closed {
				return
			}
		case <-flushTicker.C:
			flush()
		case <-pruneTicker.C:
			flush()
			if err := l.Prune(l.workerCtx); err != nil && l.workerCtx.Err() == nil {
				logger.Warnw("[Usage] retention prune failed", "error", err)
			}
		}
	}
}

func (l *Ledger) insertBatch(ctx context.Context, batch []Record) error {
	tx, err := l.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO gateway_usage (
		event_time_ms, request_id, session_id, client, principal, actor_node, mesh_task,
		trust_zone, route_kind, provider, requested_model, served_model,
		ingress_protocol, upstream_protocol, translated, failovers,
		input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, reasoning_tokens,
		estimated_cost_usd, estimated_saved_usd, ttft_ms, duration_ms, http_status, decision, error_code
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, r := range batch {
		xlated := 0
		if r.Translated {
			xlated = 1
		}
		if _, err := stmt.ExecContext(ctx,
			r.EventTime.UTC().UnixMilli(), r.RequestID, r.SessionID, r.Client, r.Principal, r.ActorNode, r.MeshTask,
			r.TrustZone, r.RouteKind, r.Provider, r.RequestedModel, r.ServedModel,
			r.IngressProtocol, r.UpstreamProtocol, xlated, r.Failovers,
			r.Usage.InputTokens, r.Usage.OutputTokens, r.Usage.CacheReadTokens, r.Usage.CacheCreationTokens, r.Usage.ReasoningTokens,
			r.EstimatedCostUSD, r.EstimatedSavedUSD, r.TTFTMs, r.DurationMs, r.HTTPStatus, r.Decision, r.ErrorCode,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Prune removes records older than retentionDays and checkpoints WAL.
func (l *Ledger) Prune(ctx context.Context) error {
	if l == nil || l.retentionDays <= 0 {
		return nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -l.retentionDays).UnixMilli()
	if _, err := l.writeDB.ExecContext(ctx, `DELETE FROM gateway_usage WHERE event_time_ms < ?`, cutoff); err != nil {
		return err
	}
	if _, err := l.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil && ctx.Err() == nil {
		logger.Warnw("[Usage] WAL checkpoint after prune failed", "error", err)
	}
	return nil
}

// Reset clears all stored usage records and resets the in-memory ring and live
// status snapshot, serialized through writerLoop so in-flight writes do not race.
func (l *Ledger) Reset(ctx context.Context) error {
	if l == nil {
		return nil
	}
	reply := make(chan error, 1)
	select {
	case l.resetCh <- reply:
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-reply:
		return err
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// QueryFilter controls time window, trust zone, session, and grouping.
type QueryFilter struct {
	Start     time.Time
	End       time.Time
	TrustZone string // optional: private | public | on-device
	SessionID string // optional
	GroupBy   string // provider | model | client | session | zone | daily | blocks
}

// QueryStats aggregates stored records into a GatewayStatsResponse.
func (l *Ledger) QueryStats(ctx context.Context, f QueryFilter) (*api.GatewayStatsResponse, error) {
	if l == nil {
		return &api.GatewayStatsResponse{}, nil
	}
	if err := l.Flush(ctx); err != nil {
		return nil, fmt.Errorf("flushing usage ledger before query: %w", err)
	}
	if f.End.IsZero() {
		f.End = time.Now().UTC()
	}
	if f.Start.IsZero() {
		f.Start = f.End.Add(-24 * time.Hour)
	}
	groupBy := normalizeGroupBy(f.GroupBy)

	args := []any{f.Start.UTC().UnixMilli(), f.End.UTC().UnixMilli()}
	where := "event_time_ms >= ? AND event_time_ms <= ?"
	if f.TrustZone != "" {
		where += " AND trust_zone = ?"
		args = append(args, api.NormalizeTrustZone(f.TrustZone))
	}
	if f.SessionID != "" {
		where += " AND session_id = ?"
		args = append(args, f.SessionID)
	}

	query := `SELECT event_time_ms, session_id, client, trust_zone, provider,
		requested_model, served_model, translated, failovers,
		input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, reasoning_tokens,
		estimated_cost_usd, estimated_saved_usd, ttft_ms, duration_ms, http_status, decision
		FROM gateway_usage WHERE ` + where

	rows, err := l.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	type acc struct {
		bucket        *api.GatewayUsageBucket
		mixedZone     bool
		ttftSum       int64
		ttftCount     int64
		durationSum   int64
		durationCount int64
	}
	newAcc := func(key, zone string) *acc {
		return &acc{bucket: &api.GatewayUsageBucket{Key: key, TrustZone: zone}}
	}
	addRow := func(a *acc, inTok, outTok, cacheRead, cacheCreate, reasonTok int64, cost, saved float64, ttft, dur int64, status int, decision string, translated, failovers int) {
		b := a.bucket
		b.Requests++
		if decision == "deny" {
			b.Blocked++
		} else if decision == "error" || status >= 400 {
			b.Errors++
		}
		b.Failovers += int64(failovers)
		if translated != 0 {
			b.Translations++
		}
		b.InputTokens += inTok
		b.OutputTokens += outTok
		b.CacheReadTokens += cacheRead
		b.CacheCreationTokens += cacheCreate
		b.ReasoningTokens += reasonTok
		b.EstimatedCostUsd += cost
		b.EstimatedSavedUsd += saved
		if ttft > 0 {
			a.ttftSum += ttft
			a.ttftCount++
		}
		if dur > 0 {
			a.durationSum += dur
			a.durationCount++
		}
	}
	finalize := func(a *acc) *api.GatewayUsageBucket {
		if a.ttftCount > 0 {
			a.bucket.AvgTtftMs = float64(a.ttftSum) / float64(a.ttftCount)
		}
		if a.durationCount > 0 {
			a.bucket.AvgDurationMs = float64(a.durationSum) / float64(a.durationCount)
		}
		return a.bucket
	}

	totals := newAcc("total", "")
	byGroup := map[string]*acc{}
	byZone := map[string]*acc{}

	for rows.Next() {
		var (
			tsMs, inTok, outTok, cacheRead, cacheCreate, reasonTok, ttft, dur int64
			sessionID, client, zone, provider, reqModel, srvModel, decision   string
			translated, failovers, status                                     int
			cost, saved                                                       float64
		)
		if err := rows.Scan(
			&tsMs, &sessionID, &client, &zone, &provider,
			&reqModel, &srvModel, &translated, &failovers,
			&inTok, &outTok, &cacheRead, &cacheCreate, &reasonTok,
			&cost, &saved, &ttft, &dur, &status, &decision,
		); err != nil {
			return nil, err
		}

		addRow(totals, inTok, outTok, cacheRead, cacheCreate, reasonTok, cost, saved, ttft, dur, status, decision, translated, failovers)

		zKey := fallbackLabel(zone)
		za, ok := byZone[zKey]
		if !ok {
			za = newAcc(zKey, zKey)
			byZone[zKey] = za
		}
		addRow(za, inTok, outTok, cacheRead, cacheCreate, reasonTok, cost, saved, ttft, dur, status, decision, translated, failovers)

		gKey := groupKeyFor(groupBy, tsMs, sessionID, client, zone, provider, firstNonEmpty(srvModel, reqModel))
		ga, ok := byGroup[gKey]
		if !ok {
			ga = newAcc(gKey, zone)
			byGroup[gKey] = ga
		} else if !ga.mixedZone && ga.bucket.TrustZone != zone {
			ga.mixedZone = true
			ga.bucket.TrustZone = ""
		}
		addRow(ga, inTok, outTok, cacheRead, cacheCreate, reasonTok, cost, saved, ttft, dur, status, decision, translated, failovers)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	buckets := make([]*api.GatewayUsageBucket, 0, len(byGroup))
	for _, a := range byGroup {
		buckets = append(buckets, finalize(a))
	}
	if groupBy == "daily" || groupBy == "blocks" {
		sort.Slice(buckets, func(i, j int) bool { return buckets[i].Key < buckets[j].Key })
	} else {
		slices.SortFunc(buckets, func(a, b *api.GatewayUsageBucket) int {
			aTot := a.InputTokens + a.OutputTokens + a.CacheReadTokens + a.CacheCreationTokens + a.ReasoningTokens
			bTot := b.InputTokens + b.OutputTokens + b.CacheReadTokens + b.CacheCreationTokens + b.ReasoningTokens
			if bTot != aTot {
				if bTot > aTot {
					return 1
				}
				return -1
			}
			return strings.Compare(a.Key, b.Key)
		})
	}

	zoneMap := make(map[string]*api.GatewayUsageBucket, len(byZone))
	for k, a := range byZone {
		zoneMap[k] = finalize(a)
	}

	return &api.GatewayStatsResponse{
		StartTime:   timestamppb.New(f.Start.UTC()),
		EndTime:     timestamppb.New(f.End.UTC()),
		Totals:      finalize(totals),
		GroupBy:     groupBy,
		Buckets:     buckets,
		ByTrustZone: zoneMap,
	}, nil
}

func normalizeGroupBy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "provider":
		return "provider"
	case "day", "daily":
		return "daily"
	case "5h", "blocks":
		return "blocks"
	case "trust_zone", "zone":
		return "zone"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func groupKeyFor(groupBy string, tsMs int64, sessionID, client, zone, provider, model string) string {
	switch groupBy {
	case "model":
		return fallbackLabel(model)
	case "client":
		return fallbackLabel(client)
	case "session":
		return fallbackLabel(sessionID)
	case "zone", "trust_zone":
		return fallbackLabel(zone)
	case "daily", "day":
		return time.UnixMilli(tsMs).UTC().Format("2006-01-02")
	case "blocks", "5h":
		t := time.UnixMilli(tsMs).UTC()
		blockHour := (t.Hour() / 5) * 5
		blockStart := time.Date(t.Year(), t.Month(), t.Day(), blockHour, 0, 0, 0, time.UTC)
		return blockStart.Format("2006-01-02 15:00Z")
	default:
		return fallbackLabel(provider)
	}
}
