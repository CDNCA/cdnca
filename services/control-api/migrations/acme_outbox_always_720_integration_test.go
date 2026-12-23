//go:build integration

package migrations_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestACMEOutboxAlways720(t *testing.T) {
	const version = 720
	const state = `SELECT coalesce((SELECT tgenabled::text FROM pg_trigger
		WHERE tgrelid='dns_acme_outbox'::regclass AND tgname='dns_acme_outbox_runtime_048'), 'missing'),
		(SELECT max(version) FROM schema_migrations)`
	// A template rolled back from the repaired head already has ALWAYS.
	// Start with the real historical scripts to reproduce the origin-only state.
	pool := migrationSnapshotPool(t, version-1)
	ctx := t.Context()
	check := func(t *testing.T, wantMode string, wantHead int) {
		t.Helper()
		var mode string
		var head int
		if err := pool.QueryRow(t.Context(), state).Scan(&mode, &head); err != nil || mode != wantMode || head != wantHead {
			t.Fatalf("mode=%s head=%d err=%v, want %s/%d", mode, head, err, wantMode, wantHead)
		}
	}
	actor := seedSiteGroup082Identity(t, pool, "always")
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO certificate_orders(id,scope_id,domains,challenge_type,created_by_user_id,updated_by_user_id)
		VALUES($1,$2,ARRAY['always.example.test'],'http-01',$3,$3);
		INSERT INTO dns_acme_outbox(id,scope_id,aggregate_type,aggregate_id,event_type,payload,next_attempt_at)
		VALUES($1,$2,'certificate_order',$1,'certificate.order.requested','{}',statement_timestamp())`,
		pgx.QueryExecModeSimpleProtocol, id, actor.scopeID, actor.userID); err != nil {
		t.Fatal(err)
	}
	// The historical backfill left the trigger in origin-only mode. A rollback
	// must not undo the repair, and reapplying to an already repaired DB is safe.
	for _, step := range []struct {
		direction, mode string
		head            int
	}{{"", "O", version - 1}, {"up", "A", version}, {"down", "A", version - 1}, {"up", "A", version}} {
		if step.direction != "" {
			if err := migrateVersionIsolated(ctx, pool, step.direction, version); err != nil {
				t.Fatal(err)
			}
		}
		check(t, step.mode, step.head)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tag, deleteErr := tx.Exec(ctx, `SET LOCAL session_replication_role=replica; DELETE FROM dns_acme_outbox WHERE id=$1`,
			pgx.QueryExecModeSimpleProtocol, id)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if step.mode == "O" {
			if deleteErr != nil || tag.RowsAffected() != 1 {
				t.Fatalf("historical replica behavior not reproduced: %v", deleteErr)
			}
		} else {
			assertSiteGroup082Code(t, deleteErr, "P0001")
		}
	}
	if tag, err := pool.Exec(ctx, `UPDATE dns_acme_outbox SET status='processing', attempts=1, lease_token=$2,
		lease_expires_at=statement_timestamp()+interval '1 minute', updated_at=statement_timestamp() WHERE id=$1`, id, uuid.New()); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("valid claim after replay: %v", err)
	}

	const disable = `ALTER TABLE dns_acme_outbox DISABLE TRIGGER dns_acme_outbox_runtime_048`
	if _, err := pool.Exec(ctx, disable); err != nil {
		t.Fatal(err)
	}
	assertSiteGroup082Code(t, migrateVersionIsolated(ctx, pool, "down", version), "P7201")
	check(t, "D", version)
	if _, err := pool.Exec(ctx, `ALTER TABLE dns_acme_outbox ENABLE ALWAYS TRIGGER dns_acme_outbox_runtime_048`); err != nil {
		t.Fatal(err)
	}
	if err := migrateVersionIsolated(ctx, pool, "down", version); err != nil {
		t.Fatal(err)
	}

	// Reset only the test trigger between rejection cases, not the entire database.
	const drop = `DROP TRIGGER IF EXISTS dns_acme_outbox_runtime_048 ON dns_acme_outbox; `
	const create = drop + `CREATE TRIGGER dns_acme_outbox_runtime_048 BEFORE INSERT OR UPDATE OR DELETE ON dns_acme_outbox FOR EACH ROW `
	const baseline = create + `EXECUTE FUNCTION protect_dns_acme_outbox_048(); `
	for _, tc := range []struct{ name, ddl, mode string }{
		{"disabled", disable, "D"},
		{"replica_only", `ALTER TABLE dns_acme_outbox ENABLE REPLICA TRIGGER dns_acme_outbox_runtime_048`, "R"},
		{"missing", drop, "missing"},
		{"wrong_function", create + `EXECUTE FUNCTION reject_dns_acme_runtime_fact_mutation_048()`, "O"},
		{"arguments", create + `EXECUTE FUNCTION protect_dns_acme_outbox_048('extra')`, "O"},
		{"filtered", create + `WHEN (false) EXECUTE FUNCTION protect_dns_acme_outbox_048()`, "O"},
		{"different_events", drop + `CREATE TRIGGER dns_acme_outbox_runtime_048 BEFORE INSERT ON dns_acme_outbox
			FOR EACH ROW EXECUTE FUNCTION protect_dns_acme_outbox_048()`, "O"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pool.Exec(t.Context(), baseline+tc.ddl); err != nil {
				t.Fatal(err)
			}
			assertSiteGroup082Code(t, migrateVersionIsolated(t.Context(), pool, "up", version), "P7202")
			check(t, tc.mode, version-1)
		})
	}
}
