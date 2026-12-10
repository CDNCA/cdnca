//go:build integration

package main

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A real recovery grant is consumed atomically, then its continued attempt
// fails with a new uncertain claim, as on 126 (2026-12-08 16:38 UTC).
func seedFailedDNSContinuation(t *testing.T, pool *pgxpool.Pool, status dnscheck.OperationStatus, setup ...func(dnsRuntimeRecoveryFixture)) (dnsRuntimeRecoveryFixture, *dnsReconcileRecoveryTenantSource) {
	t.Helper()
	fixture := seedDNSRuntimeRecovery(t, pool, 1)
	for _, prepare := range setup {
		prepare(fixture)
	}
	markDNSRuntimeRecoveryDue(t, pool, fixture, "uncertain")
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET state='not_applied',final_zone_revision=expected_zone_revision,finalized_at=clock_timestamp()
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID); err != nil {
		t.Fatal(err)
	}
	pending, err := dnsreconcile.NewPostgresTenantSource(pool)
	if err != nil {
		t.Fatal(err)
	}
	source := &dnsReconcileRecoveryTenantSource{pool: pool, pending: pending}
	candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 10)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("recovery candidates=%+v, %v", candidates, err)
	}
	if err := source.requeueDueUncertain(t.Context(), candidates[0]); err != nil {
		t.Fatal(err)
	}
	jobs, err := jobstate.NewStore(pool, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	continued, err := jobs.Claim(t.Context(), jobstate.ClaimInput{TenantID: fixture.tenantID,
		Kind: dnsreconcile.JobKind, WorkerID: "continued-cname", Limit: 1, LeaseDuration: time.Minute})
	if err != nil || len(continued) != 1 {
		t.Fatalf("continued attempt=%+v, %v", continued, err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET state='claimed',claim_id=$3,lease_expires_at=statement_timestamp()+interval '2 minutes',
		    claimed_at=statement_timestamp(),provider_record_id=NULL,final_zone_revision=NULL,finalized_at=NULL,recovery_not_before=NULL
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET state='uncertain',lease_expires_at=clock_timestamp()
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Report(t.Context(), jobstate.ReportInput{TenantID: fixture.tenantID,
		JobID: fixture.jobID, WorkerID: continued[0].WorkerID, LeaseID: continued[0].LeaseID,
		Report: jobstate.Report{ItemID: dnsreconcile.JobItemID, State: jobstate.ItemFailed,
			Code: "provider_recovery_pending", Attempt: continued[0].Job.Attempt, Sequence: 2}}); err != nil {
		t.Fatal(err)
	}
	var snapshot []byte
	var sequence int64
	if err := pool.QueryRow(t.Context(), `SELECT event_sequence,result_snapshot FROM dns_reconcile_task_events
		WHERE tenant_id=$1 AND job_id=$2 ORDER BY event_sequence DESC LIMIT 1`, fixture.tenantID, fixture.jobID).Scan(&sequence, &snapshot); err != nil {
		t.Fatal(err)
	}
	var result dnscheck.ReconcileResult
	if err := json.Unmarshal(snapshot, &result); err != nil {
		t.Fatal(err)
	}
	result.Status, result.ErrorClass, result.ErrorCode = dnscheck.TaskFailed, dnscheck.ProviderErrorTransient, "provider_recovery_pending"
	result.Operations[0].Status = status
	result.Operations[0].ErrorClass, result.Operations[0].ErrorCode = result.ErrorClass, result.ErrorCode
	snapshot, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_task_events(
		tenant_id,job_id,event_sequence,source,status,provider_revision,result_snapshot,
		compensation_plan,error_class,error_code,occurred_at)
		VALUES($1,$2,$3,'control','failed',1,$4,'[]'::jsonb,'transient','provider_recovery_pending',clock_timestamp())`,
		fixture.tenantID, fixture.jobID, sequence+1, snapshot); err != nil {
		t.Fatal(err)
	}
	return fixture, source
}

func TestDNSReconcileConsumedContinuationDoesNotPinAbandonedClaim(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	for _, name := range []string{"transient safety window", "consumed stale transient", "consumed permanent failure", "unconsumed stale grant"} {
		t.Run(name, func(t *testing.T) {
			status := dnscheck.OperationTransientFailed
			if name == "consumed permanent failure" {
				status = dnscheck.OperationPermanentFailed
			}
			fixture, source := seedFailedDNSContinuation(t, pool, status)
			if name == "consumed stale transient" || name == "unconsumed stale grant" {
				// Test-only historical timestamps in this fresh isolated database.
				// The production recovery path still executes every binding trigger.
				connection, err := pool.Acquire(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := connection.Exec(t.Context(), "SET session_replication_role=replica"); err != nil {
					t.Fatal(err)
				}
				_, ageErr := connection.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
					SET claimed_at=clock_timestamp()-interval '35 minutes',lease_expires_at=clock_timestamp()-interval '31 minutes',
					    recovery_not_before=clock_timestamp()-interval '29 minutes'
					WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID)
				var grantErr error
				if name == "unconsumed stale grant" {
					_, grantErr = connection.Exec(t.Context(), `UPDATE dns_reconcile_provider_recovery_continuations
						SET consumed_at=NULL WHERE tenant_id=$1 AND job_id=$2`, fixture.tenantID, fixture.jobID)
				}
				_, resetErr := connection.Exec(t.Context(), "SET session_replication_role=origin")
				connection.Release()
				if ageErr != nil || grantErr != nil || resetErr != nil {
					t.Fatalf("historical fixture: %v, %v, %v", ageErr, grantErr, resetErr)
				}
			}
			var before string
			if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(continuation)::text FROM dns_reconcile_provider_recovery_continuations continuation
				WHERE tenant_id=$1 AND job_id=$2`, fixture.tenantID, fixture.jobID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			wantClosed := name == "consumed stale transient" || name == "consumed permanent failure"
			tenants, err := source.PendingTenants(t.Context(), 100)
			if err != nil || containsDNSRuntimeTenant(tenants, fixture.tenantID) != wantClosed {
				t.Errorf("pending tenants=%v err=%v, want selected=%t", tenants, err, wantClosed)
			}
			// Competing restarted recovery workers must agree on one durable result.
			var group sync.WaitGroup
			errors := make(chan error, 2)
			for range 2 {
				group.Go(func() {
					runner := &dnsReconcileRecoveryRunner{source: source, providers: fixedDNSRecoveryProviderResolver{}}
					errors <- runner.recoverDueUncertain(context.Background(), fixture.tenantID, 10)
				})
			}
			group.Wait()
			close(errors)
			for err := range errors {
				if err != nil {
					t.Fatal(err)
				}
			}
			var state, after string
			if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
				WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if (state == "conflict") != wantClosed {
				t.Fatalf("claim state=%s want closed=%t", state, wantClosed)
			}
			if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(continuation)::text FROM dns_reconcile_provider_recovery_continuations continuation
				WHERE tenant_id=$1 AND job_id=$2`, fixture.tenantID, fixture.jobID).Scan(&after); err != nil || before != after {
				t.Fatalf("recovery changed immutable continuation: %v", err)
			}
			if wantClosed {
				if _, err := pool.Exec(t.Context(), `UPDATE sites SET revision=revision+1 WHERE id=$1`, fixture.siteID); err != nil {
					t.Fatalf("abandoned claim still blocks the next site write: %v", err)
				}
			}
		})
	}
}
