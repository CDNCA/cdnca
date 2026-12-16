//go:build integration

package dnsproviderremotesource

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// staleClaimRemote answers lookups per record name so a test can model the
// provider's actual state for the stale claim's record independently of the
// record the competing site writes.
type staleClaimRemote struct {
	lookups   atomic.Int32
	mutations atomic.Int32
	// staleState models the provider state of first.example.test.:
	// "applied", "absent", "conflict" or "error".
	staleState atomic.Value
	applied    atomic.Bool
}

func (remote *staleClaimRemote) Lookup(_ context.Context, _ dnsproviderremote.ProviderConfig,
	operation dnscheck.ProviderOperation) (dnsproviderremote.ReconcileLookup, error) {
	remote.lookups.Add(1)
	if operation.Name == "first.example.test." {
		switch remote.staleState.Load() {
		case "applied":
			return dnsproviderremote.ReconcileLookup{TargetComplete: true, RecordID: "record-old"}, nil
		case "conflict":
			return dnsproviderremote.ReconcileLookup{Conflict: true}, nil
		case "error":
			return dnsproviderremote.ReconcileLookup{}, errors.New("provider lookup unavailable")
		default:
			return dnsproviderremote.ReconcileLookup{}, nil
		}
	}
	if remote.applied.Load() {
		return dnsproviderremote.ReconcileLookup{TargetComplete: true, RecordID: "record-1"}, nil
	}
	return dnsproviderremote.ReconcileLookup{}, nil
}

func (remote *staleClaimRemote) Mutate(_ context.Context, _ dnsproviderremote.ProviderConfig,
	operation dnscheck.ProviderOperation) (string, error) {
	remote.mutations.Add(1)
	if operation.Name == "first.example.test." {
		// RecoverMutation must never replay the stale write.
		return "", errors.New("stale mutation replayed")
	}
	remote.applied.Store(true)
	return "record-1", nil
}

type staleClaimFixture struct {
	pool    *pgxpool.Pool
	tenant  sourceTenant
	adapter *dnsproviderremote.ReconcileAdapter
	remote  *staleClaimRemote
	first   dnscheck.ProviderMutation
	second  dnscheck.ProviderMutation
}

// seedStaleClaimFixture creates first/second mutations on one zone, claims
// first and marks it uncertain. The caller decides the job state, claim age
// and provider state.
func seedStaleClaimFixture(t *testing.T, name string) staleClaimFixture {
	t.Helper()
	pool := databasetest.MigratedPool(t, nil)
	tenant := seedSourceTenant(t, pool, name)
	cipher := mustSourceCipher(t, name+"-key", 61)
	providerID := insertSourceProvider(t, pool, tenant, "cloudflare", "verified", cipher,
		`{"api_token":"isolated-`+name+`"}`)
	zoneID := insertSourceZone(t, pool, tenant, providerID, "example.test")
	firstSite := insertSourceReconcileSite(t, pool, tenant, "first.example.test")
	secondSite := insertSourceReconcileSite(t, pool, tenant, "second.example.test")
	first := dnscheck.ProviderMutation{
		ClientRequestID: name + "-first", TenantID: tenant.tenantID,
		SiteID: firstSite, ZoneID: zoneID, ExpectedRevision: 1,
		Operation: dnscheck.ProviderOperation{
			Sequence: 1, Action: dnscheck.ProviderCreate, Name: "first.example.test.",
			Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record",
		},
	}
	second := first
	second.ClientRequestID = name + "-second"
	second.SiteID = secondSite
	second.Operation.Name = "second.example.test."
	second.Operation.Value = "192.0.2.20"
	insertSourceReconcileOperation(t, pool, tenant, firstSite, zoneID, first)
	insertSourceReconcileOperation(t, pool, tenant, secondSite, zoneID, second)
	source := New(pool, cipher)
	claim, err := source.AcquireMutationClaim(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.MarkMutationUncertain(t.Context(), first, claim, claim.ProviderRequestID); err != nil {
		t.Fatal(err)
	}
	remote := &staleClaimRemote{}
	remote.staleState.Store("absent")
	adapter, err := dnsproviderremote.NewReconcileAdapter(source, remote)
	if err != nil {
		t.Fatal(err)
	}
	return staleClaimFixture{pool: pool, tenant: tenant, adapter: adapter,
		remote: remote, first: first, second: second}
}

// expireStaleClaim backdates the claim past staleUncertainClaimAge and,
// when terminal is true, marks its job failed: nobody will retry it.
func (fixture staleClaimFixture) expireStaleClaim(t *testing.T, terminal bool) {
	t.Helper()
	backdateSourceClaim(t, fixture.pool, fixture.tenant.tenantID, fixture.first.ClientRequestID, 20*time.Minute)
	if !terminal {
		return
	}
	connection, err := fixture.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(t.Context(), `SET session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	command, updateErr := connection.Exec(t.Context(), `UPDATE background_jobs
		SET state='failed',claimable_at=NULL,completed_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE tenant_id=$1 AND id=(SELECT job_id FROM dns_reconcile_provider_mutation_claims
			WHERE tenant_id=$1 AND client_request_id=$2)`,
		fixture.tenant.tenantID, fixture.first.ClientRequestID)
	_, resetErr := connection.Exec(t.Context(), `SET session_replication_role=origin`)
	if updateErr != nil || resetErr != nil || command.RowsAffected() != 1 {
		t.Fatalf("fail stale job rows=%d errors=(%v,%v)", command.RowsAffected(), updateErr, resetErr)
	}
}

func (fixture staleClaimFixture) claimOutcome(t *testing.T, clientRequestID string) (string, int64, bool) {
	t.Helper()
	var state string
	var finalRevision int64
	var finalized bool
	if err := fixture.pool.QueryRow(t.Context(), `SELECT state,COALESCE(final_zone_revision,0),finalized_at IS NOT NULL
		FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2`, fixture.tenant.tenantID, clientRequestID).
		Scan(&state, &finalRevision, &finalized); err != nil {
		t.Fatal(err)
	}
	return state, finalRevision, finalized
}

// An uncertain claim whose job already terminated is never retried with the
// same client_request_id, so without reconciliation it blocks the whole zone
// via the active-zone unique index forever. Once expired past
// staleUncertainClaimAge, the next mutation triggers a RecoverMutation
// read-only check of the original write; expiry alone never decides the
// outcome. A fresh claim, or one whose job may still recover it, is left
// alone.
func TestReconcileStaleUncertainClaimNotAppliedReleasesZone(t *testing.T) {
	fixture := seedStaleClaimFixture(t, "stale-not-applied")
	// A fresh uncertain claim still defers the other site and is left alone,
	// even though the provider state could be checked.
	_, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(fixture.second.ClientRequestID))
	if state, _, _ := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "uncertain" {
		t.Fatalf("fresh uncertain claim state=%s, want uncertain", state)
	}
	if fixture.remote.lookups.Load() != 0 {
		t.Fatalf("fresh claim triggered %d provider lookups, want 0", fixture.remote.lookups.Load())
	}
	// Expired and job terminal, provider confirms the write never landed:
	// RecoverMutation finalizes not_applied and the other site proceeds.
	fixture.expireStaleClaim(t, true)
	result, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	if err != nil || result.Revision != 2 || result.RecordID != "record-1" || fixture.remote.mutations.Load() != 1 {
		t.Fatalf("mutate after stale recovery result=%+v error=%v writes=%d",
			result, err, fixture.remote.mutations.Load())
	}
	if state, finalRevision, finalized := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "not_applied" || finalRevision != 1 || !finalized {
		t.Fatalf("recovered claim state=%s final_revision=%d finalized=%v", state, finalRevision, finalized)
	}
	if state, _, _ := fixture.claimOutcome(t, fixture.second.ClientRequestID); state != "succeeded" {
		t.Fatalf("second claim state=%s, want succeeded", state)
	}
}

// The provider applied the original write but the response was lost. The
// stale claim must finalize as succeeded (not not_applied) and the write
// must not be replayed. Recovery advances the zone revision, so the
// competing mutation first reports provider_recovery_pending for replanning
// and then succeeds against the new revision.
func TestReconcileStaleUncertainClaimAppliedIsNotReplayed(t *testing.T) {
	fixture := seedStaleClaimFixture(t, "stale-applied")
	fixture.remote.staleState.Store("applied")
	fixture.expireStaleClaim(t, true)
	_, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(fixture.second.ClientRequestID))
	if state, finalRevision, finalized := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "succeeded" || finalRevision != 2 || !finalized {
		t.Fatalf("applied stale claim state=%s final_revision=%d finalized=%v", state, finalRevision, finalized)
	}
	if fixture.remote.mutations.Load() != 0 {
		t.Fatalf("provider writes=%d before replan, want 0", fixture.remote.mutations.Load())
	}
	replanned := fixture.second
	replanned.ExpectedRevision = 2
	result, err := fixture.adapter.Mutate(t.Context(), replanned)
	if err != nil || result.RecordID != "record-1" || fixture.remote.mutations.Load() != 1 {
		t.Fatalf("mutate after replan result=%+v error=%v writes=%d",
			result, err, fixture.remote.mutations.Load())
	}
	if state, _, _ := fixture.claimOutcome(t, fixture.second.ClientRequestID); state != "succeeded" {
		t.Fatalf("second claim state=%s, want succeeded", state)
	}
}

// An expired claim whose job is not terminal may still be recovered by its
// own worker; another site must not reconcile or release it.
func TestReconcileStaleUncertainClaimJobStillActiveDefers(t *testing.T) {
	fixture := seedStaleClaimFixture(t, "stale-active-job")
	fixture.expireStaleClaim(t, false)
	_, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(fixture.second.ClientRequestID))
	if state, _, finalized := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "uncertain" || finalized {
		t.Fatalf("active-job claim state=%s finalized=%v, want uncertain/unfinalized", state, finalized)
	}
	if fixture.remote.lookups.Load() != 0 || fixture.remote.mutations.Load() != 0 {
		t.Fatalf("active-job claim reached provider: reads=%d writes=%d",
			fixture.remote.lookups.Load(), fixture.remote.mutations.Load())
	}
}

// A provider lookup failure must not release the zone: the claim stays
// uncertain and the competing site keeps getting provider_recovery_pending.
// Once the provider answers with a conflict, RecoverMutation finalizes the
// stale claim as conflict and the zone is released.
func TestReconcileStaleUncertainClaimLookupFailureAndConflict(t *testing.T) {
	fixture := seedStaleClaimFixture(t, "stale-lookup-failure")
	fixture.remote.staleState.Store("error")
	fixture.expireStaleClaim(t, true)
	_, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(fixture.second.ClientRequestID))
	if state, _, finalized := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "uncertain" || finalized {
		t.Fatalf("lookup-failure claim state=%s finalized=%v, want uncertain/unfinalized", state, finalized)
	}
	if fixture.remote.mutations.Load() != 0 {
		t.Fatalf("lookup failure caused %d provider writes, want 0", fixture.remote.mutations.Load())
	}
	// The failed lookup renewed the claim lease; age it past the stale
	// threshold again, as a later retry would find it.
	fixture.expireStaleClaim(t, true)
	fixture.remote.staleState.Store("conflict")
	result, err := fixture.adapter.Mutate(t.Context(), fixture.second)
	if err != nil || result.RecordID != "record-1" || fixture.remote.mutations.Load() != 1 {
		t.Fatalf("mutate after conflict recovery result=%+v error=%v writes=%d",
			result, err, fixture.remote.mutations.Load())
	}
	if state, _, finalized := fixture.claimOutcome(t, fixture.first.ClientRequestID); state != "conflict" || !finalized {
		t.Fatalf("conflict stale claim state=%s finalized=%v", state, finalized)
	}
	if state, _, _ := fixture.claimOutcome(t, fixture.second.ClientRequestID); state != "succeeded" {
		t.Fatalf("second claim state=%s, want succeeded", state)
	}
}

func backdateSourceClaim(t *testing.T, pool *pgxpool.Pool, tenantID uuid.UUID,
	clientRequestID string, age time.Duration) {
	t.Helper()
	connection, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(t.Context(), `SET session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	command, updateErr := connection.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET claimed_at=clock_timestamp()-make_interval(secs => $3::double precision)-interval '2 minutes',
		    lease_expires_at=clock_timestamp()-make_interval(secs => $3::double precision),
		    recovery_not_before=clock_timestamp()-make_interval(secs => $3::double precision)
		WHERE tenant_id=$1 AND client_request_id=$2 AND state='uncertain'`,
		tenantID, clientRequestID, int64(age/time.Second))
	_, resetErr := connection.Exec(t.Context(), `SET session_replication_role=origin`)
	if updateErr != nil || resetErr != nil || command.RowsAffected() != 1 {
		t.Fatalf("backdate claim rows=%d errors=(%v,%v)", command.RowsAffected(), updateErr, resetErr)
	}
}
