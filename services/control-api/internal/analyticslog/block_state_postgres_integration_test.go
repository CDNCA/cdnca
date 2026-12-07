//go:build integration

package analyticslog

import (
	"context"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestBlockHistoryFormalSchema(t *testing.T) {
	// The store reads tables written by current code: start from the release
	// head (template clone, or a full replay with MigratedPool's own timeout).
	// A one-minute context here used to cover the replay and timed out under
	// load (apply migration 284: context deadline exceeded).
	pool := databasetest.MigratedPool(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	now := time.Date(2026, 10, 9, 6, 0, 0, 0, time.UTC)
	store, err := NewPostgresBlockStateStore(pool, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	siteID, policyID, tenantScopeID := uuid.New(), uuid.New(), uuid.New()
	from, to := now.Add(-time.Hour), now
	for _, test := range []struct {
		name    string
		scopeID uuid.UUID
		request BlockListRequest
	}{
		{name: "fresh platform", request: BlockListRequest{Limit: 10}},
		{name: "tenant scope", scopeID: tenantScopeID, request: BlockListRequest{Limit: 10}},
		{name: "all filters", scopeID: tenantScopeID, request: BlockListRequest{
			Limit: 10, Offset: 1, SiteID: &siteID, PolicyID: &policyID,
			CIDR: "192.0.2.1/32", OccurredFrom: &from, OccurredTo: &to,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := store.ListHistory(ctx, test.scopeID, test.request)
			if err != nil {
				t.Fatalf("history against formal migrations: %v", err)
			}
			if page.Items == nil || len(page.Items) != 0 || page.TotalCount != 0 || !page.SnapshotAt.Equal(now) {
				t.Fatalf("empty history = %+v", page)
			}
		})
	}
}

func TestCurrentBlockListIncludesOnlyActiveCCBans(t *testing.T) {
	pool := databasetest.MigratedPool(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	now := time.Date(2026, 12, 7, 4, 0, 0, 0, time.UTC)
	tenantID, scopeID, ownerID, siteID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,display_name) VALUES($1,'CC list fixture')`, tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO access_scopes(id,kind,tenant_id) VALUES($1,'tenant',$2)`, scopeID, tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,username,display_name,password_hash) VALUES($1,$2,'CC list fixture','not-used')`,
		ownerID, "cc-list-"+ownerID.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO memberships(scope_id,user_id) VALUES($1,$2)`, scopeID, ownerID); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO sites(id,display_id,scope_id,owner_user_id,domain,origins,origin_hosts,created_by_user_id,updated_by_user_id)
			VALUES($1,42,$2,$3,'cc-list.example.test',ARRAY['origin.example.test:80'],ARRAY['origin.example.test'],$3,$3)`,
			siteID, scopeID, ownerID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO site_origin_pools(site_id) VALUES($1)`, siteID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO site_origins(site_id,position,host,port) VALUES($1,1,'origin.example.test',80)`, siteID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	activeID, expiredID, releasedID, wafID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, row := range []struct {
		id                    uuid.UUID
		ip, source            string
		bannedAt, bannedUntil time.Time
		releasedAt            *time.Time
	}{
		{id: activeID, ip: "192.0.2.10", source: "cc", bannedAt: now.Add(-time.Minute), bannedUntil: now.Add(time.Minute)},
		{id: expiredID, ip: "192.0.2.11", source: "cc", bannedAt: now.Add(-2 * time.Minute), bannedUntil: now.Add(-time.Minute)},
		{id: releasedID, ip: "192.0.2.12", source: "cc", bannedAt: now.Add(-2 * time.Minute), bannedUntil: now.Add(time.Minute), releasedAt: timePointer(now.Add(-time.Second))},
		{id: wafID, ip: "192.0.2.13", source: "waf", bannedAt: now.Add(-time.Minute), bannedUntil: now.Add(time.Minute)},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO security_ban_entries(id,tenant_scope_id,site_id,client_ip,source,banned_at,banned_until,released_at,source_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, row.id, scopeID, siteID, row.ip, row.source, row.bannedAt, row.bannedUntil,
			row.releasedAt, "cc-list-event-"+row.id.String()); err != nil {
			t.Fatal(err)
		}
	}
	store, err := NewPostgresBlockStateStore(pool, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.ListCurrent(ctx, scopeID, BlockListRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalCount != 1 || len(page.Items) != 1 || page.Items[0].ID != activeID || page.Items[0].TenantID != tenantID ||
		page.Items[0].SiteDisplayID != 42 || page.Items[0].Source != "cc" || page.Items[0].ReasonCode != "cc_temporary_ban" ||
		page.Items[0].CIDR != "192.0.2.10/32" || !page.Items[0].Unlockable {
		t.Fatalf("current CC bans = %+v", page)
	}

	filtered, err := store.ListCurrent(ctx, scopeID, BlockListRequest{Limit: 10, SiteID: &siteID, CIDR: "192.0.2.10/32"})
	if err != nil || filtered.TotalCount != 1 || len(filtered.Items) != 1 || filtered.Items[0].ID != activeID {
		t.Fatalf("filtered current CC bans = (%+v, %v)", filtered, err)
	}
	policyID := uuid.New()
	policyFiltered, err := store.ListCurrent(ctx, scopeID, BlockListRequest{Limit: 10, PolicyID: &policyID})
	if err != nil || policyFiltered.TotalCount != 0 || len(policyFiltered.Items) != 0 {
		t.Fatalf("ACL policy filter included a CC ban = (%+v, %v)", policyFiltered, err)
	}
}

func timePointer(value time.Time) *time.Time { return &value }
