package nodemonitoringoutbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

type claimTimeoutTestStore struct {
	workerStoreStub
	claim   func(context.Context) ([]Command, error)
	markErr error
}

func (store *claimTimeoutTestStore) ClaimCommands(ctx context.Context, _ uuid.UUID, _ int, _ time.Duration) ([]Command, error) {
	return store.claim(ctx)
}

func (store *claimTimeoutTestStore) MarkPublished(ctx context.Context, command Command, stream string, sequence uint64) error {
	if store.markErr != nil {
		return store.markErr
	}
	return store.workerStoreStub.MarkPublished(ctx, command, stream, sequence)
}

func expiredTestClaim(ctx context.Context) ([]Command, error) {
	<-ctx.Done()
	return nil, fmt.Errorf("reconcile active node monitoring: %w", ctx.Err())
}

func newClaimTimeoutTestPublisher(t *testing.T, store *claimTimeoutTestStore, now *time.Time) *Publisher {
	t.Helper()
	config := workerConfig()
	config.OperationTimeout = 2 * time.Millisecond
	config.Clock = func() time.Time { return *now }
	publisher, err := newPublisher(store, &workerPublisherStub{ack: publishAck{stream: CommandStream, sequence: 1}}, config)
	if err != nil {
		t.Fatal(err)
	}
	return publisher
}

func TestPublisherClaimTimeoutWindowSurvivesRunsAndPartialSQLSuccess(t *testing.T) {
	now := time.Unix(100, 0)
	store := &claimTimeoutTestStore{claim: func(ctx context.Context) ([]Command, error) {
		// Configuration reads (or another worker's SQL) can succeed before the
		// claim times out. They do not complete this batch.
		database.MarkQuerySucceeded(ctx)
		return expiredTestClaim(ctx)
	}}
	publisher := newClaimTimeoutTestPublisher(t, store, &now)
	for _, elapsed := range []time.Duration{0, 4*time.Minute + 59*time.Second, 5 * time.Minute} {
		now = time.Unix(100, 0).Add(elapsed)
		ctx, succeeded := database.WithQuerySuccess(context.Background())
		err := publisher.Run(ctx)
		if !errors.Is(err, context.DeadlineExceeded) || !succeeded.Load() || ctx.Err() != nil {
			t.Fatalf("elapsed %s: error=%v, query succeeded=%t, parent=%v", elapsed, err, succeeded.Load(), ctx.Err())
		}
		if got, want := errors.Is(err, ErrRetryableClaimTimeout), elapsed < 5*time.Minute; got != want {
			t.Fatalf("elapsed %s: retryable=%t, want %t: %v", elapsed, got, want, err)
		}
	}
}

func TestPublisherClaimTimeoutWindowResetsAfterCompleteBatch(t *testing.T) {
	now := time.Unix(100, 0)
	store := &claimTimeoutTestStore{claim: expiredTestClaim}
	publisher := newClaimTimeoutTestPublisher(t, store, &now)
	if err := publisher.Run(context.Background()); !errors.Is(err, ErrRetryableClaimTimeout) {
		t.Fatalf("first timeout: %v", err)
	}
	now = now.Add(4 * time.Minute)
	store.claim = func(context.Context) ([]Command, error) { return nil, nil }
	if _, err := publisher.PublishBatch(context.Background()); err != nil {
		t.Fatalf("complete empty batch: %v", err)
	}
	store.claim = expiredTestClaim
	now = now.Add(time.Minute)
	if err := publisher.Run(context.Background()); !errors.Is(err, ErrRetryableClaimTimeout) {
		t.Fatalf("first timeout after full recovery: %v", err)
	}
	now = now.Add(5 * time.Minute)
	if err := publisher.Run(context.Background()); errors.Is(err, ErrRetryableClaimTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second continuous failure window did not expire: %v", err)
	}
}

func TestPublisherClaimSuccessDoesNotResetWindowWhenBatchFails(t *testing.T) {
	now := time.Unix(100, 0)
	store := &claimTimeoutTestStore{claim: expiredTestClaim}
	publisher := newClaimTimeoutTestPublisher(t, store, &now)
	if err := publisher.Run(context.Background()); !errors.Is(err, ErrRetryableClaimTimeout) {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute)
	command := validWorkerCommand(t)
	store.claim = func(context.Context) ([]Command, error) { return []Command{command}, nil }
	store.markErr = errors.New("publication acknowledgement could not be recorded")
	if _, err := publisher.PublishBatch(context.Background()); !errors.Is(err, store.markErr) {
		t.Fatalf("expected incomplete batch: %v", err)
	}
	now = now.Add(time.Minute)
	store.claim = expiredTestClaim
	if err := publisher.Run(context.Background()); errors.Is(err, ErrRetryableClaimTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("incomplete batch cleared the timeout window: %v", err)
	}
}

func TestPublisherClaimTimeoutRequiresOwnDeadlineAndLiveParent(t *testing.T) {
	for _, name := range []string{"unexpired child", "parent canceled", "parent deadline", "permanent database failure", "unrelated error"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			claim := expiredTestClaim
			switch name {
			case "unexpired child":
				claim = func(context.Context) ([]Command, error) { return nil, context.DeadlineExceeded }
			case "parent canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "parent deadline":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "permanent database failure":
				claim = func(ctx context.Context) ([]Command, error) {
					<-ctx.Done()
					return nil, errors.Join(ctx.Err(), &pgconn.PgError{Code: "42P01", Message: "undefined table"})
				}
			case "unrelated error":
				claim = func(ctx context.Context) ([]Command, error) {
					<-ctx.Done()
					return nil, ErrInvalidInput
				}
			}
			now := time.Unix(100, 0)
			publisher := newClaimTimeoutTestPublisher(t, &claimTimeoutTestStore{claim: claim}, &now)
			if err := publisher.Run(ctx); err == nil || errors.Is(err, ErrRetryableClaimTimeout) {
				t.Fatalf("error must remain terminal or canceled: %v", err)
			}
		})
	}
}

func TestPublisherClaimTimeoutStateIsSafeForConcurrentBatches(t *testing.T) {
	var calls atomic.Uint32
	store := &claimTimeoutTestStore{claim: func(ctx context.Context) ([]Command, error) {
		if calls.Add(1)%2 == 0 {
			return nil, nil
		}
		return expiredTestClaim(ctx)
	}}
	config := workerConfig()
	config.OperationTimeout = 2 * time.Millisecond
	config.Clock = time.Now
	publisher, err := newPublisher(store, &workerPublisherStub{}, config)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			if _, err := publisher.PublishBatch(context.Background()); err != nil && !errors.Is(err, ErrRetryableClaimTimeout) {
				t.Errorf("concurrent batch: %v", err)
			}
		})
	}
	group.Wait()
}
