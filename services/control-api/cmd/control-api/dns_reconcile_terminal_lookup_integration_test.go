//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type terminalLookupRemote struct {
	realDNSRecoveryRemote
	outcome string
}

func (remote *terminalLookupRemote) Lookup(ctx context.Context, config dnsproviderremote.ProviderConfig, operation dnscheck.ProviderOperation) (dnsproviderremote.ReconcileLookup, error) {
	result, err := remote.realDNSRecoveryRemote.Lookup(ctx, config, operation)
	if err != nil {
		return result, err
	}
	switch remote.outcome {
	case "not_applied":
		return dnsproviderremote.ReconcileLookup{}, nil
	case "conflict":
		return dnsproviderremote.ReconcileLookup{Conflict: true}, nil
	}
	return result, nil
}

func seedTerminalLookup(t *testing.T, pool *pgxpool.Pool, remote *terminalLookupRemote) (dnsRuntimeRecoveryFixture, *dnsReconcileRecoveryRunner) {
	t.Helper()
	var resolver dnsreconcile.ProviderResolver
	fixture, source := seedFailedDNSContinuation(t, pool, dnscheck.OperationTransientFailed, func(f dnsRuntimeRecoveryFixture) {
		resolver = newDNSRuntimeRealProviderResolver(t, pool, f, remote)
	})
	makeTerminalLookupDue(t, pool, fixture)
	return fixture, &dnsReconcileRecoveryRunner{source: source, providers: resolver}
}

func terminalLookupHistory(t *testing.T, pool *pgxpool.Pool, fixture dnsRuntimeRecoveryFixture) string {
	t.Helper()
	var result string
	if err := pool.QueryRow(t.Context(), `SELECT json_build_object(
		'job',to_jsonb(job),'item',to_jsonb(item),'continuation',to_jsonb(continuation),
		'events',(SELECT json_agg(to_jsonb(event) ORDER BY event_sequence)
		 FROM dns_reconcile_task_events event WHERE event.tenant_id=job.tenant_id AND event.job_id=job.id),
		'site',to_jsonb(site))::text
		FROM background_jobs job JOIN background_job_items item ON item.tenant_id=job.tenant_id AND item.job_id=job.id
		JOIN dns_reconcile_provider_recovery_continuations continuation ON continuation.tenant_id=job.tenant_id AND continuation.job_id=job.id
		JOIN sites site ON site.id=$3 WHERE job.tenant_id=$1 AND job.id=$2`, fixture.tenantID, fixture.jobID, fixture.siteID).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func makeTerminalLookupDue(t *testing.T, pool *pgxpool.Pool, fixture dnsRuntimeRecoveryFixture) {
	t.Helper()
	// Only fixture timestamps move; production code must use the database window.
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "SET LOCAL session_replication_role=replica"); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
			SET claimed_at=clock_timestamp()-interval '5 minutes',lease_expires_at=clock_timestamp()-interval '3 minutes',
			    recovery_not_before=clock_timestamp()-interval '1 minute'
			WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDNSReconcileConsumedTerminalClaimUsesProviderLookupWithoutAnotherGrant(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	for _, outcome := range []string{"succeeded", "not_applied", "conflict"} {
		t.Run(outcome, func(t *testing.T) {
			remote := &terminalLookupRemote{outcome: outcome}
			fixture, runner := seedTerminalLookup(t, pool, remote)
			before := terminalLookupHistory(t, pool, fixture)
			tenants, err := runner.source.PendingTenants(t.Context(), 100)
			if err != nil || !containsDNSRuntimeTenant(tenants, fixture.tenantID) {
				t.Fatalf("terminal lookup tenant excluded: tenants=%v error=%v", tenants, err)
			}
			if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
				t.Fatal(err)
			}
			var state string
			if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenantID, fixture.clientRequestID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			wantLookups := int32(1)
			if outcome == "not_applied" {
				wantLookups = 2
			}
			if state != outcome || remote.lookups.Load() != wantLookups || remote.mutations.Load() != 0 {
				t.Fatalf("terminal recovery claim=%s lookups=%d writes=%d", state, remote.lookups.Load(), remote.mutations.Load())
			}
			if after := terminalLookupHistory(t, pool, fixture); after != before {
				t.Fatal("lookup-only recovery changed failed job, attempts, grant, task events or site/LKG")
			}
			if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
				t.Fatal(err)
			}
			if remote.lookups.Load() != wantLookups || remote.mutations.Load() != 0 {
				t.Fatal("restart replayed completed lookup-only recovery")
			}
			provider, err := runner.providers.ResolveProvider(t.Context(), fixture.tenantID, fixture.siteID, fixture.zoneID)
			if err != nil {
				t.Fatal(err)
			}
			recovery := provider.(interface {
				RecoverMutation(context.Context, dnscheck.ProviderMutation) (dnscheck.ProviderMutationResult, error)
			})
			_, _ = recovery.RecoverMutation(t.Context(), dnscheck.ProviderMutation{ClientRequestID: fixture.clientRequestID, TenantID: fixture.tenantID,
				SiteID: fixture.siteID, ZoneID: fixture.zoneID, ExpectedRevision: 1,
				Operation: dnscheck.ProviderOperation{Sequence: 1, Action: dnscheck.ProviderCreate, Name: "www.example.test.", Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record"}})
			if remote.lookups.Load() != wantLookups || remote.mutations.Load() != 0 {
				t.Fatal("resolved recovery was reopened as a provider write")
			}
		})
	}
}

func TestDNSReconcileTerminalLookupBackoffAndConcurrentRestart(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	remote := &terminalLookupRemote{outcome: "succeeded"}
	fixture, runner := seedTerminalLookup(t, pool, remote)
	before := terminalLookupHistory(t, pool, fixture)
	remote.failLookups.Store(1)
	if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
		t.Fatal(err)
	}
	if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
		t.Fatal(err)
	}
	if remote.lookups.Load() != 1 || remote.mutations.Load() != 0 {
		t.Fatal("durable backoff was bypassed")
	}
	forceDNSRuntimeRealRecoveryRetry(t, pool, fixture)
	makeTerminalLookupDue(t, pool, fixture)
	remote.entered, remote.release = make(chan struct{}, 2), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10) }()
	select {
	case <-remote.entered:
	case <-time.After(time.Second):
		t.Fatal("lookup worker did not enter")
	}
	if err := (&dnsReconcileRecoveryRunner{source: runner.source, providers: runner.providers}).recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
		t.Fatal(err)
	}
	select {
	case <-remote.entered:
		t.Error("second worker entered provider lookup")
	default:
	}
	close(remote.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if remote.lookups.Load() != 2 || remote.mutations.Load() != 0 {
		t.Fatal("recovery replayed provider writes")
	}
	if after := terminalLookupHistory(t, pool, fixture); after != before {
		t.Fatal("recovery changed immutable failure history")
	}
}

func TestDNSReconcileTerminalLookupRefusesUnsafeCandidates(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	for _, scenario := range []string{"mutation lease", "recovery window", "unconsumed grant", "old claim", "wrong attempt", "running job", "permanent operation", "site revision", "zone revision", "credential", "active recovery lease"} {
		t.Run(scenario, func(t *testing.T) {
			remote := &terminalLookupRemote{outcome: "succeeded"}
			fixture, runner := seedTerminalLookup(t, pool, remote)
			if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(t.Context(), "SET LOCAL session_replication_role=replica"); err != nil {
					return err
				}
				var query string
				switch scenario {
				case "mutation lease":
					query = `UPDATE dns_reconcile_provider_mutation_claims SET lease_expires_at=clock_timestamp()+interval '1 minute' WHERE job_id=$1`
				case "recovery window":
					query = `UPDATE dns_reconcile_provider_mutation_claims SET recovery_not_before=clock_timestamp()+interval '1 minute' WHERE job_id=$1`
				case "unconsumed grant":
					query = `UPDATE dns_reconcile_provider_recovery_continuations SET consumed_at=NULL WHERE job_id=$1`
				case "old claim":
					query = `UPDATE dns_reconcile_provider_mutation_claims claim SET claim_id=continuation.claim_id FROM dns_reconcile_provider_recovery_continuations continuation WHERE claim.job_id=$1 AND continuation.job_id=claim.job_id`
				case "wrong attempt":
					query = `UPDATE dns_reconcile_provider_recovery_continuations SET continuation_attempt=continuation_attempt+1 WHERE job_id=$1`
				case "running job":
					query = `UPDATE background_jobs SET state='running',lease_id=gen_random_uuid(),lease_owner='fixture',
						lease_expires_at=statement_timestamp()+interval '1 minute',claimable_at=statement_timestamp()+interval '1 minute',
						completed_at=NULL WHERE id=$1`
				case "permanent operation":
					query = `INSERT INTO dns_reconcile_task_events(tenant_id,job_id,event_sequence,source,status,provider_revision,
						result_snapshot,compensation_plan,error_class,error_code,occurred_at)
						SELECT tenant_id,job_id,event_sequence+1,'control',status,provider_revision,
						jsonb_set(result_snapshot,'{Operations,0,Status}','"permanent_failed"'::jsonb),compensation_plan,error_class,error_code,clock_timestamp()
						FROM dns_reconcile_task_events WHERE job_id=$1 ORDER BY event_sequence DESC LIMIT 1`
				case "site revision":
					query = `UPDATE sites SET revision=revision+1 WHERE id=(SELECT site_id FROM dns_reconcile_tasks WHERE job_id=$1)`
				case "zone revision":
					query = `UPDATE dns_zones SET revision=revision+1 WHERE id=(SELECT zone_id FROM dns_reconcile_tasks WHERE job_id=$1)`
				case "credential":
					query = `UPDATE dns_providers SET credential_ciphertext=decode(repeat('00',32),'hex') WHERE id=(SELECT provider_id FROM dns_reconcile_provider_mutation_claims WHERE job_id=$1)`
				}
				if query == "" {
					return nil
				}
				_, err := tx.Exec(t.Context(), query, fixture.jobID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if scenario == "active recovery lease" {
				candidates, err := runner.source.dueUncertainCandidates(t.Context(), fixture.tenantID, 10)
				if err != nil || len(candidates) != 1 {
					t.Fatalf("active recovery fixture=%v error=%v", candidates, err)
				}
			}
			switch scenario {
			case "mutation lease", "recovery window", "unconsumed grant", "old claim", "wrong attempt", "running job", "permanent operation":
				tx, err := pool.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				_, insertErr := tx.Exec(t.Context(), `INSERT INTO dns_reconcile_provider_recovery_leases(
					tenant_id,client_request_id,claim_id,job_id,recovery_lease_id,lease_expires_at,state,claimed_at)
					SELECT tenant_id,client_request_id,claim_id,job_id,gen_random_uuid(),clock_timestamp()+interval '16 minutes','active',clock_timestamp()
					FROM dns_reconcile_provider_mutation_claims WHERE job_id=$1`, fixture.jobID)
				_ = tx.Rollback(t.Context())
				var rejected *pgconn.PgError
				if !errors.As(insertErr, &rejected) || rejected.Code != "P8902" {
					t.Fatalf("unsafe direct lease admission=%v", insertErr)
				}
			}
			before := terminalLookupHistory(t, pool, fixture)
			if err := runner.recoverDueUncertain(t.Context(), fixture.tenantID, 10); err != nil {
				t.Fatal(err)
			}
			if remote.lookups.Load() != 0 || remote.mutations.Load() != 0 {
				t.Fatal("unsafe candidate reached provider")
			}
			if after := terminalLookupHistory(t, pool, fixture); after != before {
				t.Fatal("unsafe recovery changed failure or site history")
			}
		})
	}
}

func TestDNSReconcileTerminalLookupMigrationRestoresOriginalLeaseGuard(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	fixture, runner := seedTerminalLookup(t, pool, &terminalLookupRemote{outcome: "succeeded"})
	if err := database.Migrate(t.Context(), pool, "down"); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := pool.QueryRow(t.Context(), `SELECT to_regprocedure('dns_reconcile_terminal_lookup_717(dns_reconcile_provider_mutation_claims)') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("down helper exists=%t error=%v", exists, err)
	}
	_, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_provider_recovery_leases(tenant_id,client_request_id,claim_id,job_id,recovery_lease_id,lease_expires_at,state,claimed_at)
		SELECT tenant_id,client_request_id,claim_id,job_id,gen_random_uuid(),clock_timestamp()+interval '16 minutes','active',clock_timestamp()
		FROM dns_reconcile_provider_mutation_claims WHERE job_id=$1`, fixture.jobID)
	var blocked *pgconn.PgError
	if !errors.As(err, &blocked) || blocked.Code != "P8902" {
		t.Fatalf("original guard rejection=%v, want P8902", err)
	}
	if err := database.Migrate(t.Context(), pool, "up"); err != nil {
		t.Fatal(err)
	}
	candidates, err := runner.source.dueUncertainCandidates(t.Context(), fixture.tenantID, 10)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("new guard candidate=%v error=%v", candidates, err)
	}
	if err := database.Migrate(t.Context(), pool, "down"); err == nil {
		t.Fatal("down ignored active terminal lookup")
	}
	if err := runner.source.recordRecoveryCandidateFailure(t.Context(), candidates[0], "provider_recovery_lookup_failed", "backoff"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(t.Context(), pool, "down"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(t.Context(), pool, "up"); err != nil {
		t.Fatal(err)
	}
}

func TestDNSReconcileConsumedGrantRecoversDifferentThirdOperation(t *testing.T) {
	pool := newDashboardCompositionTestPool(t)
	remote := &terminalLookupRemote{outcome: "succeeded"}
	fixture, runner := seedTerminalLookup(t, pool, remote)
	// The original continuation belongs to operation1. A later operation3 of
	// the same continued job has its own unknown write and request identity.
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET state='conflict',final_zone_revision=expected_zone_revision,finalized_at=clock_timestamp()
		WHERE job_id=$1`, fixture.jobID); err != nil {
		t.Fatal(err)
	}
	operation := dnscheck.ProviderOperation{Sequence: 3, Action: dnscheck.ProviderCreate, Name: "third.example.test.",
		Type: dnscheck.RecordA, Value: "192.0.2.30", TTL: 300, Reason: "missing_record"}
	encoded, err := json.Marshal(operation)
	if err != nil {
		t.Fatal(err)
	}
	third := fixture
	third.clientRequestID = "runtime-recovery-third-operation"
	third.providerRequestID = dnsproviderremote.ProviderMutationRequestID(third.clientRequestID)
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_operations(tenant_id,job_id,phase,ordinal,source_sequence,action,
		client_request_id,operation,created_at) VALUES($1,$2,'apply',3,3,'create',$3,$4,clock_timestamp())`,
		third.tenantID, third.jobID, third.clientRequestID, encoded); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_provider_mutation_claims(
		tenant_id,client_request_id,job_id,phase,operation_ordinal,site_id,zone_id,provider_id,claim_id,lease_expires_at,state,
		expected_site_revision,expected_zone_revision,expected_provider_revision,site_config_digest,operation_digest,authority_digest,
		provider_config_digest,credential_digest,provider_request_id,claimed_at)
		SELECT operation.tenant_id,operation.client_request_id,operation.job_id,'apply',3,task.site_id,task.zone_id,provider.id,
		gen_random_uuid(),statement_timestamp()+interval '2 minutes','claimed',site.revision,zone.revision,provider.revision,
		dns_reconcile_site_config_digest_089(site),dns_reconcile_operation_digest_089(operation.operation),
		dns_reconcile_authority_digest_089(task.tenant_scope_id,site,zone,provider),dns_reconcile_provider_config_digest_089(zone,provider),
		dns_reconcile_credential_digest_089(provider.credential_key_id,provider.credential_ciphertext),$3,statement_timestamp()
		FROM dns_reconcile_operations operation JOIN dns_reconcile_tasks task ON task.job_id=operation.job_id
		JOIN sites site ON site.id=task.site_id JOIN dns_zones zone ON zone.id=task.zone_id
		JOIN dns_providers provider ON provider.id=zone.provider_id
		WHERE operation.job_id=$1 AND operation.client_request_id=$2`, third.jobID, third.clientRequestID, third.providerRequestID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims SET state='uncertain'
		WHERE job_id=$1 AND client_request_id=$2`, third.jobID, third.clientRequestID); err != nil {
		t.Fatal(err)
	}
	var snapshot []byte
	var eventSequence int64
	if err := pool.QueryRow(t.Context(), `SELECT event_sequence,result_snapshot FROM dns_reconcile_task_events
		WHERE job_id=$1 ORDER BY event_sequence DESC LIMIT 1`, third.jobID).Scan(&eventSequence, &snapshot); err != nil {
		t.Fatal(err)
	}
	var result dnscheck.ReconcileResult
	if err := json.Unmarshal(snapshot, &result); err != nil {
		t.Fatal(err)
	}
	result.Operations = append(result.Operations, result.Operations[0], result.Operations[0])
	result.Operations[2].Operation = operation
	result.Operations[2].SourceSequence = 3
	result.Operations[2].ClientRequestID, result.Operations[2].ProviderRequestID = third.clientRequestID, third.providerRequestID
	snapshot, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_reconcile_task_events(tenant_id,job_id,event_sequence,source,status,
		provider_revision,result_snapshot,compensation_plan,error_class,error_code,occurred_at)
		VALUES($1,$2,$3,'control','failed',1,$4,'[]'::jsonb,'transient','provider_recovery_pending',clock_timestamp())`,
		third.tenantID, third.jobID, eventSequence+1, snapshot); err != nil {
		t.Fatal(err)
	}
	makeTerminalLookupDue(t, pool, third)
	before := terminalLookupHistory(t, pool, third)
	if err := runner.recoverDueUncertain(t.Context(), third.tenantID, 10); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
		WHERE job_id=$1 AND client_request_id=$2`, third.jobID, third.clientRequestID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "succeeded" || remote.lookups.Load() != 1 || remote.mutations.Load() != 0 {
		t.Fatalf("third-operation state=%s lookups=%d writes=%d", state, remote.lookups.Load(), remote.mutations.Load())
	}
	if terminalLookupHistory(t, pool, third) != before {
		t.Fatal("third-operation recovery changed failed job, old continuation, events or site")
	}
}
