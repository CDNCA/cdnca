//go:build integration

package migrations_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestOriginCacheContent707To711: 707-711 go up, down and up again on the verified 706 head. A node's single cache
// directory becomes the first list entry (709) and down restores the 706 default; each down refuses data it cannot
// keep (gRPC pools, more than one cache directory, content block records, peer cache on); turning peer cache on for
// the platform default line group re-publishes a site bound to no package and no line group (711).
func TestOriginCacheContent707To711(t *testing.T) {
	pool := migrationPoolAt(t, 706)
	ctx := t.Context()
	nodeDefault := func() string {
		var value string
		if err := pool.QueryRow(ctx, `SELECT column_default FROM information_schema.columns
			WHERE table_schema=current_schema() AND table_name='nodes' AND column_name='management_settings'`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := nodeDefault()
	var platform uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM access_scopes WHERE kind='platform' AND tenant_id IS NULL LIMIT 1`).
		Scan(&platform); err != nil {
		platform = uuid.New()
		mustExec(t, pool, `INSERT INTO access_scopes(id,kind) VALUES($1,'platform')`, platform)
	}
	tenantID, scope, user, site, group, node := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	fixture := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO tenants(id,display_name) VALUES($1,'ce707')`, []any{tenantID}},
		{`INSERT INTO access_scopes(id,kind,tenant_id) VALUES($1,'tenant',$2)`, []any{scope, tenantID}},
		{`INSERT INTO users(id,username,display_name,password_hash) VALUES($1,'ce707','ce707','unused')`, []any{user}},
		{`INSERT INTO sites(id,scope_id,display_id,owner_user_id,domain,origins,origin_hosts,created_by_user_id,updated_by_user_id)
		VALUES($1,$2,1,$3,'ce707.example.test',ARRAY['192.0.2.10:80'],ARRAY['192.0.2.10'],$3,$3)`, []any{site, scope, user}},
		{`INSERT INTO site_origin_pools(site_id) VALUES($1)`, []any{site}},
		{`INSERT INTO nodes(id,scope_id,name,admin_state,created_by_user_id,display_id,ipv4)
		VALUES($1,$2,'ce707','active',$3,1,'192.0.2.91')`, []any{node, platform, user}},
		{`UPDATE nodes SET management_settings=management_settings||'{"cache_directory":"/data/c1","cache_limit_gb":50}'
		WHERE id=$1`, []any{node}},
		{`INSERT INTO node_line_groups(id,tenant_scope_id,name,current_revision,created_by_user_id,updated_by_user_id,
		created_at,updated_at,display_id,resolved_value,ipv4_resolved_value,is_platform_default) VALUES($1,$2,'ce707',1,$3,$3,now(),now(),
		1,'lg-'||replace($1::uuid::text,'-',''),'v4-'||replace($1::uuid::text,'-',''),true)`, []any{group, platform, user}},
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		for _, step := range fixture {
			if _, err := tx.Exec(ctx, step.query, step.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	step := func(direction string, version int64) {
		t.Helper()
		if err := migrateVersionIsolated(ctx, pool, direction, version); err != nil {
			t.Fatalf("%s %d: %v", direction, version, err)
		}
	}
	// replica: the row is written as stored data, without the site invariant triggers.
	asStored := func(query string, args ...any) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	refused := func(version int64, setup, undo string, args ...any) {
		t.Helper()
		asStored(setup, args...)
		if err := migrateVersionIsolated(ctx, pool, "down", version); err == nil {
			t.Fatalf("down %d accepted data it cannot keep", version)
		}
		asStored(undo, args...)
	}
	for round := 0; round < 2; round++ {
		for version := int64(707); version <= 711; version++ {
			step("up", version)
		}
		var directories string
		if err := pool.QueryRow(ctx, `SELECT management_settings->>'cache_directories' FROM nodes WHERE id=$1`, node).
			Scan(&directories); err != nil || directories != `[{"path": "/data/c1", "limit_gb": 50}]` {
			t.Fatalf("round %d: cache_directories=%q err=%v, want the single directory as the first entry", round, directories, err)
		}
		var revision int64
		mustExec(t, pool, `DELETE FROM edge_configuration_scopes WHERE scope_id=$1`, scope)
		mustExec(t, pool, `INSERT INTO node_line_group_peer_cache(tenant_scope_id,line_group_id,enabled) VALUES($1,$2,true)`, platform, group)
		if err := pool.QueryRow(ctx, `SELECT source_revision FROM edge_configuration_scopes WHERE scope_id=$1`, scope).
			Scan(&revision); err != nil || revision != 1 {
			t.Fatalf("round %d: platform default peer cache on: revision=%d err=%v, want the unbound site re-published", round, revision, err)
		}
		if err := migrateVersionIsolated(ctx, pool, "down", 711); err == nil {
			t.Fatal("down 711 accepted peer cache still on")
		}
		mustExec(t, pool, `DELETE FROM node_line_group_peer_cache WHERE line_group_id=$1`, group)
		step("down", 711)
		refused(710, `INSERT INTO content_blocks(id,owner_scope_id,site_scope_id,site_id,match,path,reason,created_by_user_id)
			VALUES(gen_random_uuid(),$1,$1,$2,'path','/x','test',$3)`, `DELETE FROM content_blocks WHERE owner_scope_id=$1 AND site_id=$2 AND created_by_user_id=$3`, scope, site, user)
		step("down", 710)
		refused(709, `UPDATE nodes SET management_settings=jsonb_set(management_settings,'{cache_directories}',
			'[{"path":"/data/c1","limit_gb":50},{"path":"/data/c2","limit_gb":0}]') WHERE id=$1`,
			`UPDATE nodes SET management_settings=jsonb_set(management_settings,'{cache_directories}',
			'[{"path":"/data/c1","limit_gb":50}]') WHERE id=$1`, node)
		step("down", 709)
		if got := nodeDefault(); got != before {
			t.Fatalf("down 709 left the management_settings default %s, want %s", got, before)
		}
		step("down", 708)
		refused(707, `UPDATE site_origin_pools SET origin_scheme='grpc' WHERE site_id=$1`,
			`UPDATE site_origin_pools SET origin_scheme='http' WHERE site_id=$1`, site)
		step("down", 707)
	}
}
