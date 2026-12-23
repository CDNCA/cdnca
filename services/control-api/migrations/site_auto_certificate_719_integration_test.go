//go:build integration

package migrations_test

import (
	"errors"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSiteAutoCertificate719Rollback(t *testing.T) {
	ctx := t.Context()
	pool := migrationPoolAt(t, 719)
	for _, direction := range []string{"down", "up"} {
		if err := databasetest.MigrateThrough(ctx, pool, direction, 719); err != nil {
			t.Fatalf("empty queue %s: %v", direction, err)
		}
	}
	actor := seedSiteGroup082Identity(t, pool, "tls")
	id := uuid.New()
	seedSite362(ctx, t, pool, actor.scopeID, actor.userID, id, 1, "auto.example.test")
	if _, err := pool.Exec(ctx, `INSERT INTO site_auto_certificate_tasks(scope_id,site_id,generation,site_revision,
		actor_user_id,actor_revision,tenant_revision,domains,base_domains,base_https,base_binding_revision,expected_binding_revision)
		VALUES($1,$2,$3,1,$4,1,1,ARRAY['auto.example.test'],ARRAY[]::text[],false,0,0)`, actor.scopeID, id, uuid.New(), actor.userID); err != nil {
		t.Fatal(err)
	}
	err := databasetest.MigrateThrough(ctx, pool, "down", 719)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "P7191" {
		t.Fatalf("queue would be lost on rollback: %v", err)
	}
}
