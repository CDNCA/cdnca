//go:build integration

package nodemonitoringoutbox

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tables intentionally contain no sites, users or nodes. The test exercises
// the real Store and PostgreSQL waits, using a dedicated empty test database.
const claimTimeoutFixtureDDL = `CREATE TABLE access_scopes (id uuid PRIMARY KEY, kind text NOT NULL, tenant_id uuid);
CREATE TABLE node_monitoring_command_outbox (
 id uuid PRIMARY KEY, node_id uuid NOT NULL, config_revision bigint NOT NULL,
 subject text NOT NULL, message_id text NOT NULL, payload bytea NOT NULL, payload_sha256 bytea NOT NULL,
 state text NOT NULL, next_attempt_at timestamptz NOT NULL, claimed_until timestamptz,
 created_at timestamptz NOT NULL, claim_token uuid, attempt_count integer NOT NULL,
 last_error_code text, updated_at timestamptz NOT NULL);`

func TestPublisherClaimTimeoutRecoveryPostgreSQL(t *testing.T) {
	url := os.Getenv("CLAIM_TIMEOUT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CLAIM_TIMEOUT_TEST_DATABASE_URL must name a dedicated empty test database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal("parse isolated PostgreSQL configuration")
	}
	config.MaxConns, config.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("open isolated PostgreSQL pool")
	}
	t.Cleanup(pool.Close)
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal("connect isolated PostgreSQL administrator")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if _, err := admin.Exec(ctx, claimTimeoutFixtureDDL); err != nil {
		t.Fatalf("create dedicated empty fixture tables: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if _, err := admin.Exec(cleanupCtx, `DROP TABLE node_monitoring_command_outbox; DROP TABLE access_scopes`); err != nil {
			t.Errorf("clean dedicated fixture tables: %v", err)
		}
	})
	workerConfig := DefaultConfig()
	workerConfig.OperationTimeout = 50 * time.Millisecond
	workerConfig.PollInterval = time.Millisecond
	publisher, err := newPublisher(&Store{pool: pool, now: time.Now}, &workerPublisherStub{}, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	assertTimeout := func(t *testing.T) {
		t.Helper()
		if _, err := publisher.PublishBatch(ctx); !errors.Is(err, ErrRetryableClaimTimeout) ||
			!errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			t.Fatalf("child timeout must be retryable with parent alive: %v (parent %v)", err, ctx.Err())
		}
	}
	assertRecovered := func(t *testing.T) {
		t.Helper()
		if result, err := publisher.PublishBatch(ctx); err != nil || result != (BatchResult{}) {
			t.Fatalf("real Store did not recover its empty batch: %+v, %v", result, err)
		}
		var count int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM node_monitoring_command_outbox`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("empty fixture unexpectedly gained commands: count=%d error=%v", count, err)
		}
	}
	t.Run("pool wait then recovery", func(t *testing.T) {
		held, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		assertTimeout(t)
		if pool.Stat().CanceledAcquireCount() == 0 {
			t.Fatal("pool acquire did not actually time out")
		}
		held.Release()
		assertRecovered(t)
	})
	t.Run("SQL relation lock then recovery", func(t *testing.T) {
		lock, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback(context.Background()) }()
		if _, err := lock.Exec(ctx, `LOCK TABLE node_monitoring_command_outbox IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		assertTimeout(t)
		if err := lock.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertRecovered(t)
	})
	t.Run("expired context before targets query", func(t *testing.T) {
		// The observed pgx error is raised before sending a command once this
		// context has expired; no production query or data is changed here.
		child, stop := context.WithTimeout(ctx, time.Millisecond)
		defer stop()
		<-child.Done()
		var one int
		err := pool.QueryRow(child, `SELECT 1`).Scan(&one)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("real pgx error did not retain deadline cause: %v", err)
		}
		assertRecovered(t)
	})
}
