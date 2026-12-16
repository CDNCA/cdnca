package cnameallocation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
)

type permanentSnapshotError struct{ code string }

func (err permanentSnapshotError) Error() string       { return "snapshot: " + err.code }
func (err permanentSnapshotError) FailureCode() string { return err.code }

type retryAfterSnapshotError struct{ delay time.Duration }

func (err retryAfterSnapshotError) Error() string { return "provider rate limited" }
func (err retryAfterSnapshotError) Unwrap() error { return ErrUnavailable }
func (err retryAfterSnapshotError) ProviderRetryAfter() time.Duration {
	return err.delay
}

// N1: the provider said the zone is not hosted (DNSPod code 13). The job
// must fail with that code instead of returning ErrUnavailable silently and
// waiting for the lease to expire again and again. A transient snapshot
// error still keeps the job for a later attempt.
func TestWorkerFailsJobWithProviderSnapshotCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		wantFail bool
	}{
		{"zone not hosted", permanentSnapshotError{code: "dns_zone_not_hosted"}, true},
		{"transient", errors.New("provider timeout"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenantID, jobID := uuid.New(), uuid.New()
			target := Target{TenantID: tenantID, ScopeID: uuid.New(), SiteID: uuid.New(), AllocationID: uuid.New(),
				JobID: jobID, ZoneID: uuid.New(), ZoneRevision: 1, OwnerName: "5ksukk1m.cdn.example.test",
				RequestID: "request-n1", AllocationRevision: 1, TTL: 300, ActorUserID: uuid.New(),
				Values: TargetValues{A: []string{"192.0.2.10"}}, Digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}
			claims := &fakeCNAMEClaims{claim: jobstate.Claim{Job: jobstate.StoredJob{ID: jobID, TenantID: tenantID,
				Kind: databaseJobKind, Attempt: 1}, LeaseID: uuid.New(), WorkerID: "w"}}
			targets := &fakeCNAMEStore{target: target}
			reconcile := &fakeCNAMEReconcile{task: dnsreconcile.Task{ID: uuid.New()}}
			worker, err := NewWorker(WorkerConfig{WorkerID: "w", LeaseDuration: time.Minute}, WorkerDependencies{
				Claims: claims, Targets: targets, Reconcile: reconcile, Snapshots: &fakeProviderSnapshot{err: tc.err}})
			if err != nil {
				t.Fatal(err)
			}
			_, runErr := worker.RunOnce(context.Background(), tenantID)
			if reconcile.applyCalls != 0 {
				t.Fatalf("apply calls = %d, want none without a snapshot", reconcile.applyCalls)
			}
			if tc.wantFail {
				if runErr != nil || targets.failCalls != 1 || targets.completed.FailureCode != "dns_zone_not_hosted" {
					t.Fatalf("RunOnce err=%v fail calls=%d code=%q, want job failed with dns_zone_not_hosted",
						runErr, targets.failCalls, targets.completed.FailureCode)
				}
				return
			}
			if !errors.Is(runErr, ErrUnavailable) || targets.failCalls != 0 {
				t.Fatalf("RunOnce err=%v fail calls=%d, want ErrUnavailable and no failure", runErr, targets.failCalls)
			}
		})
	}
}

func TestWorkerLimitsProviderSnapshotCallsAndHonorsRetryAfter(t *testing.T) {
	for _, test := range []struct {
		name        string
		attempt     uint32
		err         error
		wantFailure string
		wantDelay   time.Duration
		wantCalls   int
		wantRetry   bool
	}{
		{name: "first transient attempt", attempt: 1, err: retryAfterSnapshotError{37 * time.Second},
			wantDelay: 37 * time.Second, wantCalls: 1, wantRetry: true},
		{name: "sixth provider call exhausts retries", attempt: dnscheck.MaximumProviderCallsPerOperation,
			err: retryAfterSnapshotError{37 * time.Second}, wantFailure: dnscheck.ProviderRetriesExhaustedCode, wantCalls: 1},
		{name: "sixth transient provider call exhausts retries", attempt: dnscheck.MaximumProviderCallsPerOperation,
			err: errors.New("provider timeout"), wantFailure: dnscheck.ProviderRetriesExhaustedCode, wantCalls: 1},
		{name: "no seventh provider call", attempt: dnscheck.MaximumProviderCallsPerOperation + 1,
			wantFailure: FailureAllocationExhausted},
	} {
		t.Run(test.name, func(t *testing.T) {
			tenantID, jobID := uuid.New(), uuid.New()
			target := Target{TenantID: tenantID, ScopeID: uuid.New(), SiteID: uuid.New(), AllocationID: uuid.New(),
				JobID: jobID, ZoneID: uuid.New(), ZoneRevision: 1, OwnerName: "5ksukk1m.cdn.example.test",
				RequestID: "request-retry-cap", AllocationRevision: 1, TTL: 300, ActorUserID: uuid.New(),
				Values: TargetValues{A: []string{"192.0.2.10"}}, Digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}
			claims := &fakeCNAMEClaims{claim: jobstate.Claim{Job: jobstate.StoredJob{ID: jobID, TenantID: tenantID,
				Kind: databaseJobKind, Attempt: test.attempt, MaxAttempts: maximumJobAttempts},
				LeaseID: uuid.New(), WorkerID: "w"}}
			targets := &fakeCNAMEStore{target: target}
			snapshot := &fakeProviderSnapshot{err: test.err}
			worker, err := NewWorker(WorkerConfig{WorkerID: "w", LeaseDuration: time.Minute}, WorkerDependencies{
				Claims: claims, Targets: targets, Reconcile: &fakeCNAMEReconcile{task: dnsreconcile.Task{ID: uuid.New()}},
				Snapshots: snapshot,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := worker.RunOnce(context.Background(), tenantID); test.wantRetry && !errors.Is(err, ErrUnavailable) {
				t.Fatalf("RunOnce() error = %v, want unavailable retry", err)
			} else if !test.wantRetry && err != nil {
				t.Fatal(err)
			}
			if got := len(snapshot.calls); got != test.wantCalls {
				t.Fatalf("snapshot calls=%d, want %d", got, test.wantCalls)
			}
			if test.wantFailure != "" {
				if targets.failCalls != 1 || targets.completed.FailureCode != test.wantFailure {
					t.Fatalf("fail=%d code=%q, want one failure %q", targets.failCalls, targets.completed.FailureCode, test.wantFailure)
				}
				return
			}
			if targets.failCalls != 0 || targets.yieldCalls != 1 || targets.yieldDelay < test.wantDelay {
				t.Fatalf("fail=%d yields=%d delay=%s, want one yield after at least %s",
					targets.failCalls, targets.yieldCalls, targets.yieldDelay, test.wantDelay)
			}
		})
	}
}

func TestWorkerProviderSnapshotStopsAfterFiveRetries(t *testing.T) {
	tenantID, jobID := uuid.New(), uuid.New()
	claims := &fakeCNAMEClaims{claim: jobstate.Claim{Job: jobstate.StoredJob{
		ID: jobID, TenantID: tenantID, Kind: databaseJobKind, MaxAttempts: maximumJobAttempts,
	}, LeaseID: uuid.New(), WorkerID: "w"}}
	targets := &fakeCNAMEStore{target: Target{TenantID: tenantID, ScopeID: uuid.New(),
		SiteID: uuid.New(), AllocationID: uuid.New(), JobID: jobID, ZoneID: uuid.New(),
		OwnerName: "retry.cdn.example.test", RequestID: "request-snapshot-budget",
		AllocationRevision: 1, TTL: 300, ActorUserID: uuid.New(),
		Values: TargetValues{A: []string{"192.0.2.10"}},
		Digest: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}}
	snapshot := &fakeProviderSnapshot{err: errors.New("provider timeout")}
	worker, err := NewWorker(WorkerConfig{WorkerID: "w", LeaseDuration: time.Minute}, WorkerDependencies{
		Claims: claims, Targets: targets, Reconcile: &fakeCNAMEReconcile{task: dnsreconcile.Task{ID: uuid.New()}},
		Snapshots: snapshot,
	})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := uint32(1); attempt <= dnscheck.MaximumProviderCallsPerOperation; attempt++ {
		claims.claim.Job.Attempt = attempt
		claims.used = false
		_, runErr := worker.RunOnce(t.Context(), tenantID)
		if attempt < dnscheck.MaximumProviderCallsPerOperation {
			if !errors.Is(runErr, ErrUnavailable) {
				t.Fatalf("attempt %d error = %v, want unavailable retry", attempt, runErr)
			}
		} else if runErr != nil || targets.failCalls != 1 ||
			targets.completed.FailureCode != dnscheck.ProviderRetriesExhaustedCode {
			t.Fatalf("final attempt error=%v fail=%d code=%q, want exhausted terminal state",
				runErr, targets.failCalls, targets.completed.FailureCode)
		}
		if got := len(snapshot.calls); got != int(attempt) {
			t.Fatalf("attempt %d made %d snapshot calls, want %d", attempt, got, attempt)
		}
	}
}

func TestChildFailureCodePreservesDNSProviderTerminalStates(t *testing.T) {
	for _, code := range []string{
		dnscheck.ProviderRetriesExhaustedCode,
		dnscheck.ProviderOutcomeUnconfirmedCode,
	} {
		task := dnsreconcile.Task{Result: dnscheck.ReconcileResult{ErrorCode: code}}
		if got := childFailureCode(task); got != code {
			t.Errorf("childFailureCode(%q) = %q", code, got)
		}
	}
}
