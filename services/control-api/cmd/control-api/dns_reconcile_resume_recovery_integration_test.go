//go:build integration

package main

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
)

func TestDNSReconcileRuntimeRecoversResumedRunningCheckpoint(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	fixture := seedDNSRuntimeRecovery(t, pool, 1)
	markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationNotApplied))
	_, snapshot := newDNSResumeRecoveryCandidate(t)
	snapshot.TenantID, snapshot.SiteID, snapshot.ZoneID = fixture.tenantID, fixture.siteID, fixture.zoneID
	snapshot.Operations[0].ClientRequestID = fixture.clientRequestID
	snapshot.Operations[0].ProviderRequestID = fixture.providerRequestID
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_task_events(
		tenant_id,job_id,event_sequence,source,status,provider_revision,result_snapshot,
		compensation_plan,error_class,error_code,occurred_at)
		VALUES($1,$2,2,'control','propagating',1,$3,'[]'::jsonb,'transient',
		'provider_recovery_pending',clock_timestamp())`, fixture.tenantID, fixture.jobID,
		mustDNSRecoveryJSON(t, snapshot)); err != nil {
		t.Fatal(err)
	}
	pending, err := dnsreconcile.NewPostgresTenantSource(pool)
	if err != nil {
		t.Fatal(err)
	}
	source := &dnsReconcileRecoveryTenantSource{pool: pool, pending: pending}
	candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 1)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("recovery candidates=(%+v,%v)", candidates, err)
	}
	if err := source.requeueDueUncertain(t.Context(), candidates[0]); err != nil {
		t.Fatalf("recover running checkpoint via SQL continuation guard: %v", err)
	}
	var jobState, itemState, claimState string
	var attempt, budget, events, continuations int
	var consumed bool
	var latest []byte
	if err := pool.QueryRow(t.Context(), `SELECT job.state,job.attempt,job.max_attempts,item.state,claim.state,
		(SELECT count(*) FROM dns_reconcile_task_events event WHERE event.job_id=job.id),
		(SELECT count(*) FROM dns_reconcile_provider_recovery_continuations c WHERE c.job_id=job.id),
		EXISTS(SELECT 1 FROM dns_reconcile_provider_recovery_continuations c
		 WHERE c.job_id=job.id AND c.consumed_at IS NOT NULL),
		(SELECT result_snapshot FROM dns_reconcile_task_events event WHERE event.job_id=job.id
		 ORDER BY event_sequence DESC LIMIT 1)
		FROM background_jobs job JOIN background_job_items item ON item.job_id=job.id
		JOIN dns_reconcile_provider_mutation_claims claim ON claim.job_id=job.id
		WHERE job.tenant_id=$1 AND job.id=$2`, fixture.tenantID, fixture.jobID).Scan(
		&jobState, &attempt, &budget, &itemState, &claimState, &events, &continuations, &consumed, &latest); err != nil {
		t.Fatal(err)
	}
	var recovered dnscheck.ReconcileResult
	if err := json.Unmarshal(latest, &recovered); err != nil {
		t.Fatal(err)
	}
	if jobState != "queued" || attempt != 1 || budget != 2 || itemState != "pending" ||
		claimState != "not_applied" || events != 4 || continuations != 1 || !consumed ||
		recovered.Status != dnscheck.TaskApplying || recovered.Operations[0].Status != dnscheck.OperationPlanned ||
		recovered.Operations[0].Attempts != 19 || recovered.Operations[0].ReportSequence != 21 {
		t.Fatalf("recovery job=%s attempt=%d/%d item=%s claim=%s events=%d continuations=%d consumed=%v result=%+v",
			jobState, attempt, budget, itemState, claimState, events, continuations, consumed, recovered)
	}
	if candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 1); err != nil || len(candidates) != 0 {
		t.Fatalf("restart/duplicate recovery=(%+v,%v)", candidates, err)
	}
}

func TestDNSReconcileRuntimeQuarantinePreservesOldFenceAndAllowsNewIntent(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	fixture := seedDNSRuntimeRecovery(t, pool, 1)
	remote := &realDNSRecoveryRemote{}
	resolver := newDNSRuntimeRealProviderResolver(t, pool, fixture, remote)
	markDNSRuntimeRecoveryDue(t, pool, fixture, string(dnsproviderremote.MutationNotApplied))
	pending, err := dnsreconcile.NewPostgresTenantSource(pool)
	if err != nil {
		t.Fatal(err)
	}
	source := &dnsReconcileRecoveryTenantSource{pool: pool, pending: pending}
	candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 1)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("quarantine candidate=(%+v,%v)", candidates, err)
	}
	if err := source.recordRecoveryCandidateFailure(t.Context(), candidates[0],
		"provider_recovery_candidate_invalid", "quarantined"); err != nil {
		t.Fatal(err)
	}
	if candidates, err := source.dueUncertainCandidates(t.Context(), fixture.tenantID, 1); err != nil || len(candidates) != 0 {
		t.Fatalf("old quarantine reentered recovery=(%+v,%v)", candidates, err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_recovery_failures
		SET disposition='backoff',retry_not_before=clock_timestamp()
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID); err == nil {
		t.Fatal("immutable quarantine could be cleared")
	}
	if _, err := pool.Exec(t.Context(), `UPDATE sites SET revision=revision+1 WHERE id=$1`, fixture.siteID); err != nil {
		t.Fatal(err)
	}
	provider, err := resolver.ResolveProvider(t.Context(), fixture.tenantID, fixture.siteID, fixture.zoneID)
	if err != nil {
		t.Fatal(err)
	}
	_, oldSnapshot := newDNSResumeRecoveryCandidate(t)
	_, err = provider.Mutate(t.Context(), dnscheck.ProviderMutation{
		TenantID: fixture.tenantID, SiteID: fixture.siteID, ZoneID: fixture.zoneID,
		ClientRequestID: fixture.clientRequestID, ExpectedRevision: 1, Operation: oldSnapshot.Operations[0].Operation,
	})
	if !errors.Is(err, dnscheck.ErrProviderRevisionConflict) || remote.lookups.Load() != 0 || remote.mutations.Load() != 0 {
		t.Fatalf("old fence error=%v lookups=%d writes=%d", err, remote.lookups.Load(), remote.mutations.Load())
	}
	jobs, err := jobstate.NewStore(pool, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	store, err := dnsreconcile.NewPostgresStore(pool, jobs, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	check := dnscheck.CheckRequest{
		TenantID: fixture.tenantID, SiteID: fixture.siteID, Name: "www.example.test", TTL: 300,
		Expected:          []dnscheck.ExpectedRecord{{Type: dnscheck.RecordA, Values: []string{"192.0.2.10"}}},
		PropagationWindow: 5 * time.Minute, Provider: dnscheck.ProviderSnapshot{
			TenantID: fixture.tenantID, SiteID: fixture.siteID, ZoneID: fixture.zoneID, Revision: 1,
		},
	}
	prepared, err := dnscheck.PrepareReconcile(dnscheck.ReconcileRequest{IdempotencyKey: "new-recovery-intent", Check: check}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	task, replayed, err := store.Create(t.Context(), dnsreconcile.ApplyRequest{
		TenantID: fixture.tenantID, SiteID: fixture.siteID, ActorUserID: fixture.userID,
		IdempotencyKey: "new-recovery-intent", RequestID: "new-recovery-intent", ExpectedRevision: 1,
		RequiredConsecutive: 3, Check: check,
	}, prepared)
	if err != nil || replayed || task.ID == fixture.jobID || len(task.Result.Operations) != 1 {
		t.Fatalf("new intent task=%+v replayed=%v err=%v", task, replayed, err)
	}
	operation := task.Result.Operations[0]
	if operation.ClientRequestID == fixture.clientRequestID {
		t.Fatal("new intent reused the quarantined request")
	}
	foreign := dnscheck.ProviderMutation{TenantID: fixture.tenantID, SiteID: fixture.siteID, ZoneID: fixture.zoneID,
		ClientRequestID: operation.ClientRequestID, ExpectedRevision: 1, Operation: operation.Operation}
	foreign.TenantID = candidates[0].claimID
	if _, err := provider.Mutate(t.Context(), foreign); err == nil || remote.lookups.Load() != 0 {
		t.Fatal("foreign tenant reached provider")
	}
	got, err := provider.Mutate(t.Context(), dnscheck.ProviderMutation{
		TenantID: fixture.tenantID, SiteID: fixture.siteID, ZoneID: fixture.zoneID,
		ClientRequestID: operation.ClientRequestID, ExpectedRevision: 1, Operation: operation.Operation,
	})
	if err != nil || got.RecordID != "real-recovery-record" || got.Revision != 2 || remote.mutations.Load() != 0 {
		t.Fatalf("new intent provider readback=(%+v,%v) writes=%d", got, err, remote.mutations.Load())
	}
	var oldState, disposition string
	var oldEvents int
	if err := pool.QueryRow(t.Context(), `SELECT claim.state,failure.disposition,
		(SELECT count(*) FROM dns_reconcile_task_events event WHERE event.job_id=claim.job_id)
		FROM dns_reconcile_provider_mutation_claims claim JOIN dns_reconcile_provider_recovery_failures failure
		ON failure.tenant_id=claim.tenant_id AND failure.client_request_id=claim.client_request_id
		WHERE claim.tenant_id=$1 AND claim.client_request_id=$2`, fixture.tenantID, fixture.clientRequestID).
		Scan(&oldState, &disposition, &oldEvents); err != nil {
		t.Fatal(err)
	}
	if oldState != "not_applied" || disposition != "quarantined" || oldEvents != 1 {
		t.Fatalf("old audit changed: claim=%s quarantine=%s events=%d", oldState, disposition, oldEvents)
	}
}
