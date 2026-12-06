//go:build integration

package dnsproviderremotesource

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
)

type countingWindowRemote struct {
	*responseLossSourceRemote
	reads atomic.Int32
}

func (remote *countingWindowRemote) Lookup(ctx context.Context, config dnsproviderremote.ProviderConfig,
	operation dnscheck.ProviderOperation) (dnsproviderremote.ReconcileLookup, error) {
	remote.reads.Add(1)
	return remote.responseLossSourceRemote.Lookup(ctx, config, operation)
}

func TestReconcileRecoveryDatabaseWindowDefersWithoutProviderReplay(t *testing.T) {
	pool := openSourcePG17(t)
	if err := database.Migrate(t.Context(), pool, "up"); err != nil {
		t.Fatal(err)
	}
	tenant := seedSourceTenant(t, pool, "recovery-window-52")
	cipher := mustSourceCipher(t, "recovery-window-52", 52)
	providerID := insertSourceProvider(t, pool, tenant, "cloudflare", "verified", cipher, `{"api_token":"isolated-recovery-window"}`)
	zoneID := insertSourceZone(t, pool, tenant, providerID, "example.test")
	siteID := insertSourceReconcileSite(t, pool, tenant, "recovery-window.example.test")
	mutation := dnscheck.ProviderMutation{
		ClientRequestID: "recovery-window-52", TenantID: tenant.tenantID, SiteID: siteID, ZoneID: zoneID, ExpectedRevision: 1,
		Operation: dnscheck.ProviderOperation{Sequence: 1, Action: dnscheck.ProviderCreate,
			Name: "www.example.test.", Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record"},
	}
	insertSourceReconcileOperation(t, pool, tenant, siteID, zoneID, mutation)
	remote := &countingWindowRemote{responseLossSourceRemote: &responseLossSourceRemote{}}
	source := New(pool, cipher)
	adapter, err := dnsproviderremote.NewReconcileAdapter(source, remote)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Mutate(t.Context(), mutation); err == nil {
		t.Fatal("lost write response was reported as success")
	}
	lookups := remote.reads.Load()
	claim, err := source.AcquireMutationClaim(t.Context(), mutation)
	if err != nil || claim.State != dnsproviderremote.MutationUncertain || claim.RecoveryReady {
		t.Fatalf("uncertain claim=(%+v,%v)", claim, err)
	}
	var remainingSeconds float64
	if err := pool.QueryRow(t.Context(), `SELECT extract(epoch FROM
		(GREATEST(lease_expires_at,recovery_not_before)-clock_timestamp()))::double precision
		FROM dns_reconcile_provider_mutation_claims WHERE tenant_id=$1 AND client_request_id=$2`,
		tenant.tenantID, mutation.ClientRequestID).Scan(&remainingSeconds); err != nil {
		t.Fatal(err)
	}
	remaining := time.Duration(remainingSeconds * float64(time.Second))
	if claim.RecoveryRetryAfter < 119*time.Second || claim.RecoveryRetryAfter < remaining ||
		claim.RecoveryRetryAfter-remaining > time.Second {
		t.Fatalf("authority hint=%s DB remaining=%s", claim.RecoveryRetryAfter, remaining)
	}
	for range 20 {
		_, err := adapter.Mutate(t.Context(), mutation)
		var pending *dnscheck.ProviderError
		if !errors.As(err, &pending) || pending.Code != "provider_recovery_pending" || pending.RetryAfter < 119*time.Second {
			t.Fatalf("safe wait error=%v", err)
		}
	}
	if remote.reads.Load() != lookups || remote.mutations.Load() != 1 {
		t.Fatalf("early replay lookups=%d/%d mutations=%d", remote.reads.Load(), lookups, remote.mutations.Load())
	}
	// Advance only the isolated fixture's clock fields. The source still owns
	// every claim transition, provider readback and zone revision change.
	forceSourceClaimRecoveryTime(t, pool, tenant.tenantID, mutation.ClientRequestID, true)
	var workers sync.WaitGroup
	errorsSeen := make(chan error, 2)
	for range 2 {
		workers.Go(func() { _, err := adapter.Mutate(t.Context(), mutation); errorsSeen <- err })
	}
	workers.Wait()
	close(errorsSeen)
	succeeded := 0
	for err := range errorsSeen {
		if err == nil {
			succeeded++
			continue
		}
		var pending *dnscheck.ProviderError
		if !errors.As(err, &pending) || pending.Code != "provider_recovery_pending" {
			t.Fatalf("concurrent recovery error=%v", err)
		}
	}
	got, err := adapter.Mutate(t.Context(), mutation)
	if err != nil || succeeded == 0 || got.RecordID != "record-1" || got.Revision != 2 || remote.mutations.Load() != 1 {
		t.Fatalf("recovery readback=(%+v,%v) successful workers=%d writes=%d", got, err, succeeded, remote.mutations.Load())
	}
	var state string
	if err := pool.QueryRow(t.Context(), `SELECT state FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, mutation.ClientRequestID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "succeeded" {
		t.Fatalf("durable recovery state=%s", state)
	}
}
