//go:build integration

package dnsproviderremotesource

import (
	"errors"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
)

func TestReconcileStaleAppliedResumeDoesNotClaimNewRevision(t *testing.T) {
	fixture := seedStaleClaimFixture(t, "stale-applied-resume")
	fixture.remote.staleState.Store("applied")
	fixture.expireStaleClaim(t, true)
	second := fixture.second
	_, err := fixture.adapter.Mutate(t.Context(), second)
	assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
		dnsproviderremote.ProviderMutationRequestID(second.ClientRequestID))

	// A durable resume keeps the original revision until a new plan is built.
	reads := fixture.remote.lookups.Load()
	if _, err := fixture.adapter.Mutate(t.Context(), second); !errors.Is(err, dnscheck.ErrProviderRevisionConflict) {
		t.Fatalf("resuming an outdated plan: %v", err)
	}
	var active bool
	if err := fixture.pool.QueryRow(t.Context(), `SELECT EXISTS(
		SELECT 1 FROM dns_reconcile_provider_mutation_claims WHERE tenant_id=$1 AND zone_id=$2
		AND state IN ('claimed','uncertain'))`, second.TenantID, second.ZoneID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active || fixture.remote.lookups.Load() != reads || fixture.remote.mutations.Load() != 0 {
		t.Fatal("outdated plan reserved the zone or reached the provider")
	}
	second.ExpectedRevision = 2
	result, err := fixture.adapter.Mutate(t.Context(), second)
	if err != nil || result.Revision != 3 || fixture.remote.mutations.Load() != 1 {
		t.Fatalf("replanned operation: result=%+v err=%v writes=%d", result, err, fixture.remote.mutations.Load())
	}
}
