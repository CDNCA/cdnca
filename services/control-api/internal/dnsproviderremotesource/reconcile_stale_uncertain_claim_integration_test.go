//go:build integration

package dnsproviderremotesource

import (
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// An uncertain claim whose job already terminated is never retried with the
// same client_request_id, so without reaping it blocks the whole zone via
// the active-zone unique index forever. Once its lease and recovery window
// have both been expired well past staleUncertainClaimAge, the next mutation
// on the zone finalizes it as not_applied and proceeds; a fresh uncertain
// claim must not be reaped.
func TestReconcileStaleUncertainClaimIsReapedForOtherSite(t *testing.T) {
	pool := databasetest.MigratedPool(t, nil)
	tenant := seedSourceTenant(t, pool, "stale-uncertain-claim")
	cipher := mustSourceCipher(t, "stale-uncertain-key", 61)
	providerID := insertSourceProvider(t, pool, tenant, "cloudflare", "verified", cipher,
		`{"api_token":"isolated-stale-uncertain"}`)
	zoneID := insertSourceZone(t, pool, tenant, providerID, "example.test")
	firstSite := insertSourceReconcileSite(t, pool, tenant, "first.example.test")
	secondSite := insertSourceReconcileSite(t, pool, tenant, "second.example.test")
	first := dnscheck.ProviderMutation{
		ClientRequestID: "stale-first", TenantID: tenant.tenantID,
		SiteID: firstSite, ZoneID: zoneID, ExpectedRevision: 1,
		Operation: dnscheck.ProviderOperation{
			Sequence: 1, Action: dnscheck.ProviderCreate, Name: "first.example.test.",
			Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record",
		},
	}
	second := first
	second.ClientRequestID = "stale-second"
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
	remote := &claimPersistenceSourceRemote{}
	adapter, err := dnsproviderremote.NewReconcileAdapter(source, remote)
	if err != nil {
		t.Fatal(err)
	}
	// A fresh uncertain claim still defers the other site and is left alone.
	_, err = adapter.Mutate(t.Context(), second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(second.ClientRequestID))
	if state := staleClaimState(t, pool, tenant.tenantID, first.ClientRequestID); state != "uncertain" {
		t.Fatalf("fresh uncertain claim state=%s, want uncertain", state)
	}
	// Simulate the original job having terminated long ago: lease and
	// recovery window expired well past the stale threshold, nobody retries.
	backdateSourceClaim(t, pool, tenant.tenantID, first.ClientRequestID, 20*time.Minute)
	result, err := adapter.Mutate(t.Context(), second)
	if err != nil || result.Revision != 2 || result.RecordID != "record-1" || remote.mutations.Load() != 1 {
		t.Fatalf("mutate after stale reap result=%+v error=%v writes=%d", result, err, remote.mutations.Load())
	}
	var state string
	var finalRevision int64
	var finalized bool
	if err := pool.QueryRow(t.Context(), `SELECT state,COALESCE(final_zone_revision,0),finalized_at IS NOT NULL
		FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, first.ClientRequestID).
		Scan(&state, &finalRevision, &finalized); err != nil {
		t.Fatal(err)
	}
	if state != "not_applied" || finalRevision != 1 || !finalized {
		t.Fatalf("reaped claim state=%s final_revision=%d finalized=%v", state, finalRevision, finalized)
	}
	if state := staleClaimState(t, pool, tenant.tenantID, second.ClientRequestID); state != "succeeded" {
		t.Fatalf("second claim state=%s, want succeeded", state)
	}
}

func staleClaimState(t *testing.T, pool *pgxpool.Pool, tenantID uuid.UUID, clientRequestID string) string {
	t.Helper()
	var state string
	if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2`, tenantID, clientRequestID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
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
