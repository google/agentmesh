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

package storage

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

// openAtSchemaVersion creates a sqlite database migrated up to and including
// version, the way a control plane of that era left it.
func openAtSchemaVersion(t *testing.T, path string, version int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version > version {
			break
		}
		for _, q := range m.sqlite {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("migration %d: %v", m.version, err)
			}
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version) VALUES (?)`, m.version); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// Before schema version 15 four tables stored instants as unix seconds while
// the rest of the schema used milliseconds. The migration rewrites those
// rows once, and leaves rows that already hold milliseconds alone.
func TestMigrationConvertsSecondsToMillis(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	created := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	expires := created.Add(48 * time.Hour)
	revoked := created.Add(time.Hour)
	resolved := created.Add(2 * time.Minute)

	db := openAtSchemaVersion(t, path, 14)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, issuer, email, role, created_at) VALUES ('alice', 'https://idp', 'alice@example.com', 'user', ?)`, created.Unix())
	exec(`INSERT INTO bootstrap_tokens (id, token_hash, role, max_usages, usages_count, description, created_at, expires_at, revoked_at)
		VALUES ('old', 'old', 'mesh:role:node', 2, 0, 'seconds era', ?, ?, NULL)`, created.Unix(), expires.Unix())
	exec(`INSERT INTO bootstrap_tokens (id, token_hash, role, max_usages, usages_count, description, created_at, expires_at, revoked_at)
		VALUES ('old-revoked', 'old-revoked', 'mesh:role:node', 1, 0, 'seconds era', ?, ?, ?)`, created.Unix(), expires.Unix(), revoked.Unix())
	// A row written in milliseconds must come through the guard untouched.
	exec(`INSERT INTO bootstrap_tokens (id, token_hash, role, max_usages, usages_count, description, created_at, expires_at, revoked_at)
		VALUES ('new', 'new', 'mesh:role:node', 1, 0, 'millis era', ?, ?, NULL)`, created.UnixMilli(), expires.UnixMilli())
	exec(`INSERT INTO enrollment_requests (id, peer_id, public_key, token_id, status, created_at, resolved_at, resolved_by)
		VALUES ('req', '12D3KooWPeer', X'00', 'old', ?, ?, ?, 'admin')`, int(api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED), created.Unix(), resolved.Unix())
	exec(`INSERT INTO banned_identities (identity, banned_at) VALUES ('https://idp|mallory', ?)`, created.Unix())
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewSQLStore("sqlite", path)
	if err != nil {
		t.Fatalf("opening the store runs the migration: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	var version int
	if err := store.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version < 15 {
		t.Fatalf("schema version = %d, want at least 15", version)
	}

	user, err := store.GetUser(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !user.CreatedAt.Equal(created) {
		t.Errorf("user created_at = %v, want %v", user.CreatedAt, created)
	}

	for _, id := range []string{"old", "new"} {
		tok, err := store.GetBootstrapToken(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !tok.CreatedAt.Equal(created) || !tok.ExpiresAt.Equal(expires) || tok.RevokedAt != nil {
			t.Errorf("token %s = created %v expires %v revoked %v; want %v %v nil", id, tok.CreatedAt, tok.ExpiresAt, tok.RevokedAt, created, expires)
		}
	}
	tok, err := store.GetBootstrapToken(ctx, "old-revoked")
	if err != nil {
		t.Fatal(err)
	}
	if tok.RevokedAt == nil || !tok.RevokedAt.Equal(revoked) {
		t.Errorf("token old-revoked revoked_at = %v, want %v", tok.RevokedAt, revoked)
	}
	// The usability check compares expires_at against the clock in the same
	// unit; a token still valid in its own era stays valid.
	if err := store.ConsumeBootstrapTokenUsage(ctx, "old", expires.Add(-time.Minute)); err != nil {
		t.Errorf("consuming a converted token before its expiry: %v", err)
	}
	if err := store.ConsumeBootstrapTokenUsage(ctx, "old", expires.Add(time.Minute)); err == nil {
		t.Error("consuming a converted token after its expiry succeeded")
	}

	req, err := store.GetEnrollmentRequestByID(ctx, "req")
	if err != nil {
		t.Fatal(err)
	}
	if !req.CreatedAt.Equal(created) || req.ResolvedAt == nil || !req.ResolvedAt.Equal(resolved) {
		t.Errorf("enrollment request = created %v resolved %v; want %v %v", req.CreatedAt, req.ResolvedAt, created, resolved)
	}

	var bannedAt int64
	if err := store.db.QueryRow(`SELECT banned_at FROM banned_identities WHERE identity = 'https://idp|mallory'`).Scan(&bannedAt); err != nil {
		t.Fatal(err)
	}
	if bannedAt != created.UnixMilli() {
		t.Errorf("banned_at = %d, want %d", bannedAt, created.UnixMilli())
	}
}

// Migrations 16 and 19 index the scans that run on every bootstrap, every GC
// pass and every console refresh; the index list is the contract the planner
// relies on.
func TestMigrationCreatesIndexes(t *testing.T) {
	store, err := NewSQLStore("sqlite", filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	rows, err := store.db.Query(`SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
	}
	want := []string{
		"idx_consumed_admin_approvals_expires_at",
		"idx_enrollment_requests_created_at",
		"idx_nodes_banned_expires_at",
		"idx_nodes_enrolled_at",
		"idx_nodes_owner_id",
		"idx_restore_reseed_records_seen_at",
		"idx_revoked_biscuits_expires_at",
		"idx_revoked_hw_keys_expires_at",
		"idx_router_authorizations_vrf_pk",
		"idx_routers_expires_at",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("indexes = %v, want %v", got, want)
	}
}

func TestMigrationRenamesSamPrefixesToMesh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	now := time.Now().UnixMilli()

	db := openAtSchemaVersion(t, path, 16)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	exec(`INSERT INTO roles (name, description, created_at) VALUES ('sam:role:node', '', ?), ('sam:role:router', '', ?)`, now, now)
	exec(`INSERT INTO role_permissions (role_name, resource_type, resource_value) VALUES
		('sam:role:node', 'service', 'system://sam.catalog'),
		('sam:role:router', 'service', '*')`)
	exec(`INSERT INTO role_bindings (role_name, member) VALUES
		('sam:role:node', 'sam:system:authenticated'),
		('sam:role:router', 'group:routers')`)
	exec(`INSERT INTO nodes (peer_id, public_key, biscuit_token, role, enrollment_type, enrolled_at, expires_at, banned)
		VALUES ('12D3KooWNode', X'01', X'02', 'sam:role:node', 'OIDC', ?, ?, 0)`, now, now+3600000)
	exec(`INSERT INTO bootstrap_tokens (id, token_hash, role, max_usages, usages_count, description, created_at, expires_at)
		VALUES ('tok1', 'tok1', 'sam:role:router', 1, 0, 'legacy router token', ?, ?)`, now, now+3600000)
	exec(`INSERT INTO egress_destinations (name, target_url, credential, served_by, config_json)
		VALUES ('api.example.com', 'https://api.example.com', 'TOKEN', '["sam:role:node"]', '{"name":"api.example.com","target_url":"https://api.example.com","credential":"TOKEN","served_by":["sam:role:node"]}')`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewSQLStore("sqlite", path)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	roles, bindings, err := store.GetMeshPolicy(ctx)
	if err != nil {
		t.Fatalf("GetMeshPolicy: %v", err)
	}
	roleMap := make(map[string]*api.PolicyRole)
	for _, r := range roles {
		roleMap[r.Name] = r
	}
	if _, ok := roleMap["sam:role:node"]; ok {
		t.Errorf("legacy sam:role:node still present in roles")
	}
	nodeRole, ok := roleMap["mesh:role:node"]
	if !ok {
		t.Fatalf("mesh:role:node missing from migrated roles: %+v", roleMap)
	}
	if !reflect.DeepEqual(nodeRole.AllowedServices, []string{"system://mesh.catalog"}) {
		t.Errorf("mesh:role:node AllowedServices = %v, want [system://mesh.catalog]", nodeRole.AllowedServices)
	}

	bindingMap := make(map[string][]string)
	for _, b := range bindings {
		bindingMap[b.Role] = b.Members
	}
	if !reflect.DeepEqual(bindingMap["mesh:role:node"], []string{"mesh:system:authenticated"}) {
		t.Errorf("mesh:role:node members = %v, want [mesh:system:authenticated]", bindingMap["mesh:role:node"])
	}
	if !reflect.DeepEqual(bindingMap["mesh:role:router"], []string{"group:routers"}) {
		t.Errorf("mesh:role:router members = %v, want [group:routers]", bindingMap["mesh:role:router"])
	}

	node, err := store.GetNode(ctx, "12D3KooWNode")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.Role != "mesh:role:node" {
		t.Errorf("node.Role = %q, want mesh:role:node", node.Role)
	}

	tok, err := store.GetBootstrapToken(ctx, "tok1")
	if err != nil {
		t.Fatalf("GetBootstrapToken: %v", err)
	}
	if tok.Role != "mesh:role:router" {
		t.Errorf("tok.Role = %q, want mesh:role:router", tok.Role)
	}

	egress, err := store.GetEgressDestinations(ctx)
	if err != nil {
		t.Fatalf("GetEgressDestinations: %v", err)
	}
	if len(egress) != 1 || !reflect.DeepEqual(egress[0].GetServedBy(), []string{"mesh:role:node"}) {
		t.Errorf("egress ServedBy = %+v, want [mesh:role:node]", egress)
	}
}

func TestRouterIngressURLAndPolicyIngressRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	db := openAtSchemaVersion(t, path, 20)
	now := time.Now()
	if _, err := db.Exec(`INSERT INTO routers (peer_id, multiaddresses, last_lease_renewal, expires_at, connected_peers, dht_size, connections, connection_limit)
		VALUES ('12D3KooWRouterOld', '["/ip4/127.0.0.1/tcp/4001"]', ?, ?, '[]', 1, 0, 100)`, now.UnixMilli(), now.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("insert pre-v21 router: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewSQLStore("sqlite", path)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	if err := store.UpsertRouterLease(ctx, &RouterLease{
		PeerID:      "12D3KooWRouterNew",
		Addresses:   []string{"/ip4/127.0.0.1/tcp/4002"},
		LastRenewal: now,
		ExpiresAt:   now.Add(time.Hour),
		IngressURL:  "https://bananas.sam-mesh.dev/ingress",
	}); err != nil {
		t.Fatalf("UpsertRouterLease: %v", err)
	}

	routers, err := store.GetActiveRouters(ctx)
	if err != nil {
		t.Fatalf("GetActiveRouters: %v", err)
	}
	if len(routers) != 2 {
		t.Fatalf("len(routers) = %d, want 2", len(routers))
	}
	var gotOld, gotNew string
	for _, r := range routers {
		switch r.PeerID {
		case "12D3KooWRouterOld":
			gotOld = r.IngressURL
		case "12D3KooWRouterNew":
			gotNew = r.IngressURL
		}
	}
	if gotOld != "" {
		t.Errorf("pre-v21 router IngressURL = %q, want empty", gotOld)
	}
	if gotNew != "https://bananas.sam-mesh.dev/ingress" {
		t.Errorf("new router IngressURL = %q, want https://bananas.sam-mesh.dev/ingress", gotNew)
	}

	wantGrant := &api.IngressGrant{
		Services:         []string{"a2a://*"},
		AllowedAuthModes: []api.IngressAuthMode{api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE, api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH},
	}
	if err := store.SaveMeshPolicy(ctx, []*api.PolicyRole{
		{
			Name:           "agent-host",
			AllowedIngress: []*api.IngressGrant{wantGrant},
		},
	}, nil); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}
	roles, _, err := store.GetMeshPolicy(ctx)
	if err != nil {
		t.Fatalf("GetMeshPolicy: %v", err)
	}
	if len(roles) != 1 || len(roles[0].AllowedIngress) != 1 {
		t.Fatalf("roles = %+v, want 1 role with 1 ingress grant", roles)
	}
	gotGrant := roles[0].AllowedIngress[0]
	if !reflect.DeepEqual(gotGrant.Services, wantGrant.Services) || !reflect.DeepEqual(gotGrant.AllowedAuthModes, wantGrant.AllowedAuthModes) {
		t.Errorf("got grant %+v, want %+v", gotGrant, wantGrant)
	}
}

type fakePostgresTx struct {
	aborted      bool
	hasSavepoint bool
	failQueries  map[string]error
	executed     []string
}

func (f *fakePostgresTx) Exec(query string, _ ...any) (sql.Result, error) {
	f.executed = append(f.executed, query)
	if query == "ROLLBACK TO SAVEPOINT migration_stmt" {
		if !f.hasSavepoint {
			return nil, errors.New("no such savepoint")
		}
		f.aborted = false
		return nil, nil
	}
	if f.aborted {
		return nil, errors.New("pq: current transaction is aborted, commands ignored until end of transaction block (SQLSTATE 25P02)")
	}
	switch query {
	case "SAVEPOINT migration_stmt":
		f.hasSavepoint = true
		return nil, nil
	case "RELEASE SAVEPOINT migration_stmt":
		if !f.hasSavepoint {
			return nil, errors.New("no such savepoint")
		}
		f.hasSavepoint = false
		return nil, nil
	}
	if err, ok := f.failQueries[query]; ok {
		f.aborted = true
		return nil, err
	}
	return nil, nil
}

func TestPostgresMigrationSavepointRecoversIdempotentErrors(t *testing.T) {
	tx := &fakePostgresTx{
		failQueries: map[string]error{
			"ALTER TABLE nodes ADD COLUMN owner_id VARCHAR(255)": errors.New(`pq: column "owner_id" of relation "nodes" already exists`),
			"ALTER TABLE nodes ADD COLUMN dup_col TEXT":          errors.New("duplicate column name: dup_col"),
			"ALTER TABLE nodes ADD COLUMN broken BADTYPE":        errors.New(`pq: type "badtype" does not exist`),
		},
	}

	// Idempotent errors must roll back to the savepoint and keep the outer transaction usable.
	if err := execIdempotentPostgresMigrationStmt(tx, 3, "ALTER TABLE nodes ADD COLUMN owner_id VARCHAR(255)"); err != nil {
		t.Fatalf("already exists error not recovered: %v", err)
	}
	if err := execIdempotentPostgresMigrationStmt(tx, 3, "ALTER TABLE nodes ADD COLUMN dup_col TEXT"); err != nil {
		t.Fatalf("duplicate column error not recovered: %v", err)
	}
	if tx.aborted {
		t.Fatal("outer transaction remained aborted after idempotent error recovery")
	}
	// Subsequent statements in the same transaction must succeed (no SQLSTATE 25P02).
	if err := execIdempotentPostgresMigrationStmt(tx, 3, "INSERT INTO schema_migrations (version) VALUES ($1)"); err != nil {
		t.Fatalf("subsequent statement after savepoint recovery failed: %v", err)
	}

	// Non-idempotent errors must still fail loudly.
	if err := execIdempotentPostgresMigrationStmt(tx, 3, "ALTER TABLE nodes ADD COLUMN broken BADTYPE"); err == nil || !strings.Contains(err.Error(), "badtype") {
		t.Fatalf("non-idempotent error = %v, want badtype error", err)
	}
}

func TestMigrationV24ToV28PreservesExistingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	now := time.Now().UTC().Truncate(time.Millisecond)
	db := openAtSchemaVersion(t, path, 24)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO roles (name, description, created_at) VALUES ('mesh:role:node', 'default', ?)`, now.UnixMilli())
	exec(`INSERT INTO role_bindings (role_name, member) VALUES ('mesh:role:node', 'mesh:system:authenticated')`)
	exec(`INSERT INTO nodes (peer_id, public_key, biscuit_token, role, enrollment_type, enrolled_at, expires_at, banned)
		VALUES ('12D3KooWV24Node', X'01', X'02', 'mesh:role:node', 'OIDC', ?, ?, 0)`, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	exec(`INSERT INTO bootstrap_tokens (id, token_hash, role, max_usages, usages_count, description, created_at, expires_at)
		VALUES ('tok-v24', 'tok-v24', 'mesh:role:node', 1, 0, 'v24 token', ?, ?)`, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	exec(`INSERT INTO enrollment_requests (id, peer_id, public_key, token_id, status, created_at, resolved_by)
		VALUES ('req-v24', '12D3KooWV24Req', X'03', 'tok-v24', ?, ?, '')`, int(api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING), now.UnixMilli())
	exec(`INSERT INTO routers (peer_id, multiaddresses, last_lease_renewal, expires_at, connected_peers, dht_size, connections, connection_limit)
		VALUES ('12D3KooWV24Router', '["/ip4/127.0.0.1/tcp/4001"]', ?, ?, '[]', 0, 0, 100)`, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewSQLStore("sqlite", path)
	if err != nil {
		t.Fatalf("NewSQLStore(v24->latest): %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	node, err := store.GetNode(ctx, "12D3KooWV24Node")
	if err != nil {
		t.Fatalf("GetNode post-v24 migration: %v", err)
	}
	if node.HWTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED || node.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		t.Fatalf("unexpected default HW fields: tier=%v floor=%v", node.HWTier, node.AuditorTierFloor)
	}
	req, err := store.GetEnrollmentRequestByID(ctx, "req-v24")
	if err != nil {
		t.Fatalf("GetEnrollmentRequestByID post-v24 migration: %v", err)
	}
	if req.HWTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED || req.HWFamily != "" {
		t.Fatalf("unexpected enrollment request HW defaults: %+v", req)
	}
	routers, err := store.GetActiveRouters(ctx)
	if err != nil || len(routers) != 1 || routers[0].Stratum != api.NetworkStratum_NETWORK_STRATUM_UNSPECIFIED {
		t.Fatalf("GetActiveRouters post-v24 migration: routers=%+v err=%v", routers, err)
	}
	roles, bindings, _, _, epoch, err := store.GetPolicySnapshot(ctx)
	if err != nil || len(roles) != 1 || len(bindings) != 1 || epoch != 1 {
		t.Fatalf("GetPolicySnapshot post-v24 migration: roles=%d bindings=%d epoch=%d err=%v", len(roles), len(bindings), epoch, err)
	}
	if err := store.SaveMeshPolicy(ctx, roles, bindings); err != nil {
		t.Fatalf("SaveMeshPolicy: %v", err)
	}
	ep2, err := store.GetPolicyEpoch(ctx)
	if err != nil || ep2 <= epoch {
		t.Fatalf("SaveMeshPolicy did not bump policy_epoch: got %d, prev %d, err=%v", ep2, epoch, err)
	}
	if err := store.SaveEgressDestinations(ctx, nil); err != nil {
		t.Fatalf("SaveEgressDestinations: %v", err)
	}
	ep3, err := store.GetPolicyEpoch(ctx)
	if err != nil || ep3 <= ep2 {
		t.Fatalf("SaveEgressDestinations did not bump policy_epoch: got %d, prev %d, err=%v", ep3, ep2, err)
	}
	vmgen := make([]byte, 16)
	vmgen[0] = 0x22
	cloneNonce := make([]byte, 32)
	cloneNonce[0] = 0x11
	clone, dup, err := store.RecordRestoreReseed(ctx, "12D3KooWV24Node", 1, vmgen, cloneNonce, now)
	if err != nil || clone || dup {
		t.Fatalf("RecordRestoreReseed post-v24 migration: clone=%v dup=%v err=%v", clone, dup, err)
	}
	anchor, err := store.PinOrGetPartitionEpochAnchor(ctx, 1, now)
	if err != nil || !anchor.Equal(now) {
		t.Fatalf("PinOrGetPartitionEpochAnchor post-v24 migration: anchor=%v err=%v", anchor, err)
	}
	if err := store.SetIdentityBanned(ctx, "https://idp.example|alice", true); err != nil {
		t.Fatalf("SetIdentityBanned: %v", err)
	}
	bannedIDs, err := store.ListBannedIdentities(ctx)
	if err != nil || !reflect.DeepEqual(bannedIDs, []string{"https://idp.example|alice"}) {
		t.Fatalf("ListBannedIdentities = %v, err=%v", bannedIDs, err)
	}
	var hwHash [32]byte
	hwHash[0] = 0xAB
	if err := store.SaveRevokedHWKey(ctx, hwHash[:], now.Add(-time.Second)); err != nil {
		t.Fatalf("SaveRevokedHWKey: %v", err)
	}
	if listed, err := store.ListRevokedHWKeys(ctx, now); err != nil || len(listed) != 0 {
		t.Fatalf("ListRevokedHWKeys(expired) = %v, err=%v", listed, err)
	}
	if pruned, err := store.DeleteExpiredRevokedHWKeys(ctx, now); err != nil || pruned != 1 {
		t.Fatalf("DeleteExpiredRevokedHWKeys = %d, err=%v", pruned, err)
	}
}
