//go:build integration

package dnsproviderremotesource

import (
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/google/uuid"
)

func TestReconcileActiveZoneClaimDefersOtherSiteUntilReleased(t *testing.T) {
	pool := databasetest.MigratedPool(t, nil)
	for _, state := range []dnsproviderremote.MutationClaimState{
		dnsproviderremote.MutationClaimed, dnsproviderremote.MutationUncertain,
	} {
		t.Run(string(state), func(t *testing.T) {
			tenant := seedSourceTenant(t, pool, "zone-claim-"+string(state))
			cipher := mustSourceCipher(t, "zone-claim-key", 59)
			providerID := insertSourceProvider(t, pool, tenant, "cloudflare", "verified", cipher,
				`{"api_token":"isolated-zone-claim"}`)
			zoneID := insertSourceZone(t, pool, tenant, providerID, "example.test")
			firstSite := insertSourceReconcileSite(t, pool, tenant, "first.example.test")
			secondSite := insertSourceReconcileSite(t, pool, tenant, "second.example.test")
			first := dnscheck.ProviderMutation{
				ClientRequestID: "first-" + string(state), TenantID: tenant.tenantID,
				SiteID: firstSite, ZoneID: zoneID, ExpectedRevision: 1,
				Operation: dnscheck.ProviderOperation{
					Sequence: 1, Action: dnscheck.ProviderCreate, Name: "first.example.test.",
					Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record",
				},
			}
			second := first
			second.ClientRequestID = "second-" + string(state)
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
			if state == dnsproviderremote.MutationUncertain {
				if err := source.MarkMutationUncertain(t.Context(), first, claim, claim.ProviderRequestID); err != nil {
					t.Fatal(err)
				}
			}
			remote := &claimPersistenceSourceRemote{}
			adapter, err := dnsproviderremote.NewReconcileAdapter(source, remote)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				_, err := adapter.Mutate(t.Context(), second)
				assertSourceRecoveryErrorID(t, err, "provider_recovery_pending",
					dnsproviderremote.ProviderMutationRequestID(second.ClientRequestID))
				var pending *dnscheck.ProviderError
				if !errors.As(err, &pending) || pending.RetryAfter != time.Second {
					t.Fatalf("zone claim retry delay=%v, want one second", err)
				}
			}
			if remote.lookups.Load() != 0 || remote.mutations.Load() != 0 {
				t.Fatalf("competing site reached provider: reads=%d writes=%d", remote.lookups.Load(), remote.mutations.Load())
			}
			var storedClaim uuid.UUID
			var storedState string
			var claims int
			if err := pool.QueryRow(t.Context(), `SELECT claim_id,state FROM dns_reconcile_provider_mutation_claims
				WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, first.ClientRequestID).
				Scan(&storedClaim, &storedState); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM dns_reconcile_provider_mutation_claims
				WHERE tenant_id=$1 AND zone_id=$2`, tenant.tenantID, zoneID).Scan(&claims); err != nil {
				t.Fatal(err)
			}
			if storedClaim != claim.ClaimID || storedState != string(state) || claims != 1 {
				t.Fatalf("competing site changed claim: id=%s state=%s rows=%d", storedClaim, storedState, claims)
			}
			stale := second
			stale.ExpectedRevision += 2
			if _, err := adapter.Mutate(t.Context(), stale); !errors.Is(err, dnscheck.ErrProviderRevisionConflict) {
				t.Fatalf("actual revision conflict=%v", err)
			}
			// Resolve the first claim through the source's guarded terminal transition.
			// No timestamps, triggers or uncertain recovery windows are rewritten.
			outcome := dnsproviderremote.MutationNotApplied
			if state == dnsproviderremote.MutationUncertain {
				outcome = dnsproviderremote.MutationConflict
			}
			if revision, err := source.FinalizeMutationClaim(t.Context(), first, claim, outcome,
				claim.ProviderRequestID, ""); err != nil || revision != 1 {
				t.Fatalf("release first claim revision=%d error=%v", revision, err)
			}
			result, err := adapter.Mutate(t.Context(), second)
			if err != nil || result.Revision != 2 || result.RecordID != "record-1" || remote.mutations.Load() != 1 {
				t.Fatalf("retry after zone release result=%+v error=%v writes=%d", result, err, remote.mutations.Load())
			}
			if _, err := adapter.Mutate(t.Context(), second); err != nil || remote.mutations.Load() != 1 {
				t.Fatalf("successful replay error=%v writes=%d", err, remote.mutations.Load())
			}
			if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
				WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, second.ClientRequestID).
				Scan(&storedState); err != nil || storedState != "succeeded" {
				t.Fatalf("second site's durable claim state=%s error=%v", storedState, err)
			}
		})
	}
}
