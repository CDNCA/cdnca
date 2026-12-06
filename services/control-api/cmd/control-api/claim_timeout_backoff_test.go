package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/nodemonitoringoutbox"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestEdgeDeploymentRuntimeRetriesKnownChildClaimTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := &edgeDeploymentRuntime{connection: fakeNATSRuntimeConnection{connected: true}}
	attempts := 0
	runtime.workers = []runtimeWorker{fakeRuntimeWorker{run: func(ctx context.Context) error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("reconcile active node monitoring: %w: %w", nodemonitoringoutbox.ErrRetryableClaimTimeout, context.DeadlineExceeded)
		}
		if err := runtime.Ready(); err != nil {
			t.Errorf("runtime did not recover readiness: %v", err)
		}
		cancel()
		return ctx.Err()
	}}}
	clock := &fakeBackoffClock{now: time.Unix(100, 0)}
	err := runWithDBBackoffClock(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), "edge deployment runtime", 5*time.Minute,
		runtime.Run, clock.Now, func(ctx context.Context, delay time.Duration) error {
			if runtime.Ready() == nil || ctx.Err() != nil {
				t.Errorf("runtime must be unready with live parent during backoff")
			}
			return clock.Sleep(ctx, delay)
		})
	if !errors.Is(err, context.Canceled) || attempts != 2 || len(clock.sleeps) != 1 || clock.sleeps[0] != 2*time.Second {
		t.Fatalf("error=%v, attempts=%d, sleeps=%v", err, attempts, clock.sleeps)
	}
}

func TestClaimTimeoutClassificationDoesNotBroadenOtherDeadlines(t *testing.T) {
	for _, err := range []error{context.DeadlineExceeded, context.Canceled,
		fmt.Errorf("other runtime: %w", context.DeadlineExceeded),
		&pgconn.PgError{Code: "42P01", Message: "undefined table"},
		&pgconn.PgError{Code: "28P01", Message: "invalid authorization"}} {
		if isTransientDBError(err) {
			t.Errorf("unrelated error became retryable: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls, sleeps := 0, 0
	err := runWithDBBackoffClock(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), "edge deployment runtime", 5*time.Minute,
		func(context.Context) error {
			calls++
			cancel()
			return nodemonitoringoutbox.ErrRetryableClaimTimeout
		}, time.Now, func(context.Context, time.Duration) error { sleeps++; return nil })
	if err == nil || calls != 1 || sleeps != 0 {
		t.Fatalf("parent cancel was retried: error=%v calls=%d sleeps=%d", err, calls, sleeps)
	}
}
