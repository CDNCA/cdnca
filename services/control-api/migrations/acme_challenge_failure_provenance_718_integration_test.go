//go:build integration

package migrations_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestACMEChallengeFailureProvenance718UpDownUp(t *testing.T) {
	pool := migrationSnapshotPool(t, 717)
	for _, direction := range []string{"up", "down", "up"} {
		if err := migrateVersionIsolated(t.Context(), pool, direction, 718); err != nil {
			t.Fatalf("%s: %v", direction, err)
		}
	}
}

func TestACMEChallengeFailureProvenance718BackfillAndRollbackGuard(t *testing.T) {
	pool := migrationSnapshotPool(t, 717)
	ctx := t.Context()
	publishID, cleanupID := uuid.New(), uuid.New()
	tenantID, scopeID, actorID := uuid.New(), uuid.New(), uuid.New()
	rows := []struct {
		id     uuid.UUID
		code   string
		reason string
	}{
		{publishID, "acme_challenge_publish_failed", "ambiguous legacy cleanup detail"},
		{cleanupID, "acme_challenge_cleanup_failed", "cleanup retry detail"},
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenants(id,display_name) VALUES($1,'acme-718')`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO access_scopes(id,kind,tenant_id) VALUES($1,'tenant',$2)`, scopeID, tenantID); err != nil {
			return err
		}
		username := "acme718-" + actorID.String()[:8]
		if _, err := tx.Exec(ctx, `INSERT INTO users(id,username,display_name,password_hash)
			VALUES($1,$2,'ACME 718','test-hash')`, actorID, username); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships(scope_id,user_id) VALUES($1,$2)`, scopeID, actorID); err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := tx.Exec(ctx, `INSERT INTO certificate_orders(
				id,scope_id,domains,challenge_type,created_by_user_id,updated_by_user_id)
				VALUES($1,$2,ARRAY['failure.example.test'],'http-01',$3,$3)`,
				row.id, scopeID, actorID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO dns_acme_outbox(
				id,scope_id,aggregate_type,aggregate_id,event_type,payload,next_attempt_at)
				VALUES($1,$2,'certificate_order',$3,'certificate.order.requested','{}',
				 statement_timestamp()-interval '1 second')`,
				row.id, scopeID, row.id); err != nil {
				return err
			}
			token := uuid.New()
			if _, err := tx.Exec(ctx, `UPDATE dns_acme_outbox SET status='processing',attempts=1,
				lease_token=$2,lease_expires_at=statement_timestamp()+interval '5 minutes',
				updated_at=statement_timestamp() WHERE id=$1`, row.id, token); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE dns_acme_outbox SET status='failed',last_error_code=$2,
				last_error_reason=$3,next_attempt_at=statement_timestamp()+interval '1 hour',
				updated_at=statement_timestamp() WHERE id=$1`, row.id, row.code, row.reason); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := migrateVersionIsolated(ctx, pool, "up", 718); err != nil {
		t.Fatal(err)
	}

	var publishCode, publishReason, cleanupCode, cleanupReason *string
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT challenge_publish_error_code FROM dns_acme_outbox WHERE id=$1),
		(SELECT challenge_publish_error_reason FROM dns_acme_outbox WHERE id=$1),
		(SELECT challenge_cleanup_error_code FROM dns_acme_outbox WHERE id=$2),
		(SELECT challenge_cleanup_error_reason FROM dns_acme_outbox WHERE id=$2)`,
		publishID, cleanupID).Scan(&publishCode, &publishReason, &cleanupCode, &cleanupReason); err != nil {
		t.Fatal(err)
	}
	if publishCode == nil || *publishCode != "acme_challenge_publish_failed" || publishReason != nil ||
		cleanupCode == nil || *cleanupCode != "acme_challenge_cleanup_failed" ||
		cleanupReason == nil || *cleanupReason != "cleanup retry detail" {
		t.Fatalf("publish=%v/%v cleanup=%v/%v", publishCode, publishReason, cleanupCode, cleanupReason)
	}

	err := migrateVersionIsolated(ctx, pool, "down", 718)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "P7181" {
		t.Fatalf("rollback discarded durable failure provenance: %v", err)
	}
	var head int
	if err := pool.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&head); err != nil || head != 718 {
		t.Fatalf("failed rollback changed head=%d err=%v", head, err)
	}
}
