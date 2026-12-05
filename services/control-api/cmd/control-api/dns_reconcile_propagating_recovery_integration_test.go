//go:build integration

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDNSReconcileRuntimePropagatingRecoveryConfirmsProviderBeforeContinuation(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	for _, failFirstLookup := range []bool{false, true} {
		name := "success"
		if failFirstLookup {
			name = "lookup failure and retry"
		}
		t.Run(name, func(t *testing.T) {
			fixture := seedDNSRuntimeRecovery(t, pool, 1)
			remote := &realDNSRecoveryRemote{}
			resolver := newDNSRuntimeRealProviderResolver(t, pool, fixture, remote)
			runner := newPropagatingDNSRecoveryRunner(t, pool, resolver)
			markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationUncertain))
			appendDNSRuntimePropagatingEvent(t, pool, fixture, "")
			oldClaimID := dnsRuntimeClaimID(t, pool, fixture)
			tenants, err := runner.source.PendingTenants(t.Context(), 10)
			if err != nil || !containsDNSRuntimeTenant(tenants, fixture.tenantID) {
				t.Fatalf("propagating recovery tenant missing: tenants=%v err=%v", tenants, err)
			}
			wantLookups := int32(1)
			if failFirstLookup {
				remote.failLookups.Store(1)
				if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
					t.Fatal(err)
				}
				assertDNSRuntimePropagatingContinuation(t, pool, fixture, false)
				if remote.lookups.Load() != 1 || remote.mutations.Load() != 0 {
					t.Fatalf("failed lookup calls=%d mutations=%d", remote.lookups.Load(), remote.mutations.Load())
				}
				if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
					t.Fatal(err)
				}
				if remote.lookups.Load() != 1 {
					t.Fatal("recovery bypassed durable lookup backoff")
				}
				forceDNSRuntimeRealRecoveryRetry(t, pool, fixture)
				wantLookups++
			}
			if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
				t.Fatal(err)
			}
			assertDNSRuntimeRealRecovery(t, pool, fixture, oldClaimID, remote, wantLookups)
			assertDNSRuntimePropagatingContinuation(t, pool, fixture, true)
			if err := newPropagatingDNSRecoveryRunner(t, pool, resolver).
				recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
				t.Fatal(err)
			}
			if remote.lookups.Load() != wantLookups || remote.mutations.Load() != 0 {
				t.Fatal("restart replayed a recovered provider mutation")
			}
			jobs, err := jobstate.NewStore(pool, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			claims, err := jobs.Claim(t.Context(), jobstate.ClaimInput{
				TenantID: fixture.tenantID, Kind: dnsreconcile.JobKind,
				WorkerID: "propagating-recovery-continuation", Limit: 1, LeaseDuration: time.Minute,
			})
			if err != nil || len(claims) != 1 || claims[0].Job.Attempt != 2 {
				t.Fatalf("claim exact continuation=(%+v,%v)", claims, err)
			}
		})
	}
}

func TestDNSReconcileRuntimePropagatingRecoveryExcludesUnreadyOperations(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	for _, name := range []string{"mutation lease active", "recovery delay active", "already successful", "no mutation"} {
		t.Run(name, func(t *testing.T) {
			fixture := seedDNSRuntimeRecovery(t, pool, 1)
			if name != "no mutation" {
				markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationUncertain))
				status := ""
				if name == "already successful" {
					status = string(dnscheck.OperationSucceeded)
				}
				appendDNSRuntimePropagatingEvent(t, pool, fixture, status)
				if name == "mutation lease active" || name == "recovery delay active" {
					if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
						// Only the isolated fixture clock moves; production fences stay enabled.
						if _, err := tx.Exec(t.Context(), `SET LOCAL session_replication_role=replica`); err != nil {
							return err
						}
						_, err := tx.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
							SET lease_expires_at=CASE WHEN $3 THEN clock_timestamp()+interval '1 minute' ELSE lease_expires_at END,
							    recovery_not_before=CASE WHEN $3 THEN recovery_not_before ELSE clock_timestamp()+interval '1 minute' END
							WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID,
							name == "mutation lease active")
						return err
					}); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				result := dnscheck.ReconcileResult{TenantID: fixture.tenantID, SiteID: fixture.siteID,
					ZoneID: fixture.zoneID, Status: dnscheck.TaskPropagating, InitialRevision: 1, ProviderRevision: 1}
				if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_task_events(
					tenant_id,job_id,event_sequence,source,status,provider_revision,result_snapshot,
					compensation_plan,error_class,occurred_at)
					VALUES($1,$2,1,'control','propagating',1,$3,'[]'::jsonb,'',clock_timestamp())`,
					fixture.tenantID, fixture.jobID, mustDNSRecoveryJSON(t, result)); err != nil {
					t.Fatal(err)
				}
			}
			source := newPropagatingDNSRecoveryRunner(t, pool, unusedDNSRecoveryProviderResolver{}).source
			candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 10)
			if err != nil || len(candidates) != 0 {
				t.Fatalf("unready recovery candidates=(%+v,%v)", candidates, err)
			}
			if name == "mutation lease active" || name == "recovery delay active" {
				tenants, err := source.PendingTenants(t.Context(), 10)
				if err != nil || containsDNSRuntimeTenant(tenants, fixture.tenantID) {
					t.Fatalf("unready recovery selected tenant=%v err=%v", tenants, err)
				}
			}
		})
	}
}

func TestDNSReconcileRuntimePropagatingRecoveryFencesConcurrentWorkers(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	fixture := seedDNSRuntimeRecovery(t, pool, 1)
	remote := &realDNSRecoveryRemote{entered: make(chan struct{}, 2), release: make(chan struct{})}
	resolver := newDNSRuntimeRealProviderResolver(t, pool, fixture, remote)
	runner := newPropagatingDNSRecoveryRunner(t, pool, resolver)
	markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationUncertain))
	appendDNSRuntimePropagatingEvent(t, pool, fixture, "")
	oldClaimID := dnsRuntimeClaimID(t, pool, fixture)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.recoverDueUncertain(ctx, fixture.tenantID, 10) }()
	select {
	case <-remote.entered:
	case <-ctx.Done():
		t.Fatal("first worker did not enter provider recovery lookup")
	}
	tenants, err := runner.source.PendingTenants(t.Context(), 10)
	if err != nil || containsDNSRuntimeTenant(tenants, fixture.tenantID) {
		t.Errorf("leased recovery remained pending: tenants=%v err=%v", tenants, err)
	}
	if err := newPropagatingDNSRecoveryRunner(t, pool, resolver).
		recoverDueUncertain(ctx, fixture.tenantID, 10); err != nil {
		t.Error(err)
	}
	if remote.lookups.Load() != 1 || dnsRuntimeClaimID(t, pool, fixture) == oldClaimID {
		t.Error("recovery lease did not fence workers before provider lookup")
	}
	close(remote.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertDNSRuntimeRealRecovery(t, pool, fixture, oldClaimID, remote, 1)
	assertDNSRuntimePropagatingContinuation(t, pool, fixture, true)
}

func TestDNSReconcileRuntimePropagatingRecoveryRejectsStaleLease(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	fixture := seedDNSRuntimeRecovery(t, pool, 1)
	markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationNotApplied))
	appendDNSRuntimePropagatingEvent(t, pool, fixture, "")
	source := newPropagatingDNSRecoveryRunner(t, pool, unusedDNSRecoveryProviderResolver{}).source
	candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 10)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("recoverable candidate=(%+v,%v)", candidates, err)
	}
	stale := candidates[0]
	stale.recoveryLeaseID = uuid.New()
	if err := source.requeueDueUncertain(t.Context(), stale); err == nil {
		t.Fatal("stale recovery lease requeued the exhausted task")
	}
	assertDNSRuntimePropagatingContinuation(t, pool, fixture, false)
	if err := source.requeueDueUncertain(t.Context(), candidates[0]); err != nil {
		t.Fatal(err)
	}
	assertDNSRuntimePropagatingContinuation(t, pool, fixture, true)
	if err := source.requeueDueUncertain(t.Context(), candidates[0]); err == nil {
		t.Fatal("consumed recovery lease was replayed")
	}
}

func newPropagatingDNSRecoveryRunner(t *testing.T, pool *pgxpool.Pool,
	resolver dnsreconcile.ProviderResolver,
) *dnsReconcileRecoveryRunner {
	t.Helper()
	pending, err := dnsreconcile.NewPostgresTenantSource(pool)
	if err != nil {
		t.Fatal(err)
	}
	return &dnsReconcileRecoveryRunner{source: &dnsReconcileRecoveryTenantSource{pool: pool, pending: pending},
		pending: &dnsRecoveryPendingRecorder{}, providers: resolver}
}

func appendDNSRuntimePropagatingEvent(t *testing.T, pool *pgxpool.Pool,
	fixture dnsRuntimeRecoveryFixture, operationStatus string,
) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_task_events(
		tenant_id,job_id,event_sequence,source,status,provider_revision,result_snapshot,
		compensation_plan,error_class,error_code,occurred_at)
		SELECT tenant_id,job_id,event_sequence+1,'control','propagating',provider_revision,
			CASE WHEN $3='' THEN jsonb_set(result_snapshot,'{Status}','"propagating"'::jsonb)
			ELSE jsonb_set(jsonb_set(result_snapshot,'{Status}','"propagating"'::jsonb),
				'{Operations,0,Status}',to_jsonb($3::text)) END,
			compensation_plan,error_class,error_code,clock_timestamp()
		FROM dns_reconcile_task_events WHERE tenant_id=$1 AND job_id=$2
		ORDER BY event_sequence DESC LIMIT 1`, fixture.tenantID, fixture.jobID, operationStatus); err != nil {
		t.Fatal(err)
	}
}

func assertDNSRuntimePropagatingContinuation(t *testing.T, pool *pgxpool.Pool,
	fixture dnsRuntimeRecoveryFixture, recovered bool,
) {
	t.Helper()
	var state string
	var attempt, maxAttempts, events, continuations int
	var snapshot []byte
	if err := pool.QueryRow(t.Context(), `SELECT job.state,job.attempt,job.max_attempts,event.result_snapshot,
		(SELECT count(*) FROM dns_reconcile_task_events WHERE tenant_id=job.tenant_id AND job_id=job.id),
		(SELECT count(*) FROM dns_reconcile_provider_recovery_continuations
		 WHERE tenant_id=job.tenant_id AND job_id=job.id AND consumed_at IS NOT NULL)
		FROM background_jobs job JOIN LATERAL (
			SELECT result_snapshot FROM dns_reconcile_task_events WHERE tenant_id=job.tenant_id AND job_id=job.id
			ORDER BY event_sequence DESC LIMIT 1
		) event ON true WHERE job.tenant_id=$1 AND job.id=$2`, fixture.tenantID, fixture.jobID).
		Scan(&state, &attempt, &maxAttempts, &snapshot, &events, &continuations); err != nil {
		t.Fatal(err)
	}
	var result dnscheck.ReconcileResult
	if err := json.Unmarshal(snapshot, &result); err != nil {
		t.Fatal(err)
	}
	wantState, wantStatus, wantOperation := "failed", dnscheck.TaskPropagating, dnscheck.OperationTransientFailed
	wantMax, wantEvents, wantContinuations := 1, 2, 0
	if recovered {
		wantState, wantStatus, wantOperation = "queued", dnscheck.TaskApplying, dnscheck.OperationPlanned
		wantMax, wantEvents, wantContinuations = 2, 3, 1
	}
	if state != wantState || result.Status != wantStatus || attempt != 1 || maxAttempts != wantMax ||
		events != wantEvents || continuations != wantContinuations || len(result.Operations) != 1 ||
		result.Operations[0].Status != wantOperation || result.Operations[0].Attempts != 3 ||
		result.Operations[0].ClientRequestID != fixture.clientRequestID {
		t.Fatalf("continuation state=%s attempt=%d/%d events=%d continuations=%d result=%+v",
			state, attempt, maxAttempts, events, continuations, result)
	}
}
