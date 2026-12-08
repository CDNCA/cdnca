//go:build integration

package dnsproviderremotesource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
)

func TestReconcileNotAppliedClaimRetriesAfterNaturalRecoveryWindow(t *testing.T) {
	pool := databasetest.MigratedPool(t, nil)
	tenant := seedSourceTenant(t, pool, "not-applied-retry")
	cipher := mustSourceCipher(t, "not-applied-retry-key", 47)
	providerID := insertSourceProvider(t, pool, tenant, "cloudflare", "verified", cipher,
		`{"api_token":"integration-only"}`)
	zoneID := insertSourceZone(t, pool, tenant, providerID, "example.test")
	siteID := insertSourceReconcileSite(t, pool, tenant, "retry.example.test")
	mutation := dnscheck.ProviderMutation{
		ClientRequestID: "not-applied-retry", TenantID: tenant.tenantID,
		SiteID: siteID, ZoneID: zoneID, ExpectedRevision: 1,
		Operation: dnscheck.ProviderOperation{
			Sequence: 1, Action: dnscheck.ProviderCreate, Name: "www.example.test.", Type: dnscheck.RecordCNAME,
			Value: "target.example.test.", TTL: 300, Reason: "missing_record",
		},
	}
	insertSourceReconcileOperation(t, pool, tenant, siteID, zoneID, mutation)
	remote := newNotAppliedHTTPRemote(t)
	source := New(pool, cipher)
	adapter, err := dnsproviderremote.NewReconcileAdapter(source, remote)
	if err != nil {
		t.Fatal(err)
	}
	_, err = adapter.Mutate(t.Context(), mutation)
	assertSourceRecoveryError(t, err, "provider_recovery_pending")
	var notBefore time.Time
	var firstClaim string
	if err := pool.QueryRow(t.Context(), `SELECT claim_id::text,recovery_not_before
		FROM dns_reconcile_provider_mutation_claims
		WHERE tenant_id=$1 AND client_request_id=$2 AND state='uncertain'`,
		tenant.tenantID, mutation.ClientRequestID).Scan(&firstClaim, &notBefore); err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(notBefore); remaining < 119*time.Second || remaining > 121*time.Second {
		t.Fatalf("database recovery window=%s, want two minutes", remaining)
	}
	lookups := remote.lookups.Load()
	_, err = adapter.Mutate(t.Context(), mutation)
	assertSourceRecoveryError(t, err, "provider_recovery_pending")
	if remote.lookups.Load() != lookups || remote.mutations.Load() != 1 {
		t.Fatal("recovery window permitted provider I/O or duplicate write")
	}
	claim, err := source.AcquireMutationClaim(t.Context(), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.FinalizeMutationClaim(t.Context(), mutation, claim,
		dnsproviderremote.MutationNotApplied, claim.ProviderRequestID, ""); !errors.Is(err, dnscheck.ErrProviderRevisionConflict) {
		t.Fatalf("early not-applied finalize=%v", err)
	}
	_, err = pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims SET recovery_not_before=NULL
		WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, mutation.ClientRequestID)
	assertSourcePGCode(t, err, "P8902")
	_, err = pool.Exec(t.Context(), `UPDATE dns_providers SET revision=revision+1 WHERE id=$1`, providerID)
	assertSourcePGCode(t, err, "P8903")
	wrongRevision := mutation
	wrongRevision.ExpectedRevision++
	if _, err := source.AcquireMutationClaim(t.Context(), wrongRevision); !errors.Is(err, dnscheck.ErrProviderRevisionConflict) {
		t.Fatalf("wrong-revision claim=%v", err)
	}
	t.Log("HTTP write response lost; real database recovery window and early-finalize fence retained")
	// Wait for the actual server-assigned window. Do not rewrite claim state,
	// timestamps, session_replication_role or trigger definitions to accelerate it.
	timer := time.NewTimer(time.Until(notBefore) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	_, err = adapter.Mutate(t.Context(), mutation)
	assertSourceRecoveryError(t, err, "provider_recovery_pending")
	var persistedWindow bool
	var state string
	if err := pool.QueryRow(t.Context(), `SELECT state,claim_id::text,recovery_not_before=$3
		FROM dns_reconcile_provider_mutation_claims WHERE tenant_id=$1 AND client_request_id=$2`,
		tenant.tenantID, mutation.ClientRequestID, notBefore).Scan(&state, &firstClaim, &persistedWindow); err != nil {
		t.Fatal(err)
	}
	if state != "not_applied" || !persistedWindow || remote.lookups.Load() != lookups+2 || remote.mutations.Load() != 1 {
		t.Fatalf("natural recovery state=%s window=%t lookups=%d mutations=%d", state, persistedWindow,
			remote.lookups.Load(), remote.mutations.Load())
	}
	t.Log("two consistent HTTP lookups finalized not_applied; next call must reclaim and write normally")
	_, err = pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims SET recovery_not_before=NULL
		WHERE tenant_id=$1 AND client_request_id=$2`, tenant.tenantID, mutation.ClientRequestID)
	assertSourcePGCode(t, err, "P8902")
	result, err := adapter.Mutate(t.Context(), mutation)
	if err != nil || result.Revision != 2 || result.RecordID != "retry-record" || remote.mutations.Load() != 2 {
		t.Fatalf("retry after not_applied result=%+v error=%v HTTP writes=%d", result, err, remote.mutations.Load())
	}
	var claimChanged, windowCleared bool
	if err := pool.QueryRow(t.Context(), `SELECT state,claim_id::text<>$3,recovery_not_before IS NULL
		FROM dns_reconcile_provider_mutation_claims WHERE tenant_id=$1 AND client_request_id=$2`,
		tenant.tenantID, mutation.ClientRequestID, firstClaim).Scan(&state, &claimChanged, &windowCleared); err != nil {
		t.Fatal(err)
	}
	if state != "succeeded" || !claimChanged || !windowCleared {
		t.Fatalf("retried claim state=%s changed=%t window_cleared=%t", state, claimChanged, windowCleared)
	}
	if _, err := adapter.Mutate(t.Context(), mutation); err != nil || remote.mutations.Load() != 2 {
		t.Fatalf("successful replay error=%v HTTP writes=%d", err, remote.mutations.Load())
	}
}

type notAppliedHTTPRemote struct {
	url       string
	client    *http.Client
	lookups   atomic.Int32
	mutations atomic.Int32
	applied   atomic.Bool
}

func newNotAppliedHTTPRemote(t *testing.T) *notAppliedHTTPRemote {
	t.Helper()
	remote := &notAppliedHTTPRemote{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet {
			remote.lookups.Add(1)
			result := dnsproviderremote.ReconcileLookup{}
			if remote.applied.Load() {
				result.TargetComplete, result.RecordID = true, "retry-record"
			}
			_ = json.NewEncoder(writer).Encode(result)
			return
		}
		if remote.mutations.Add(1) == 1 {
			connection, _, err := writer.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("interrupt HTTP mutation response: %v", err)
				return
			}
			_ = connection.Close()
			return
		}
		remote.applied.Store(true)
		_ = json.NewEncoder(writer).Encode("retry-record")
	}))
	t.Cleanup(server.Close)
	remote.url, remote.client = server.URL, server.Client()
	return remote
}

func (remote *notAppliedHTTPRemote) Lookup(ctx context.Context, _ dnsproviderremote.ProviderConfig,
	_ dnscheck.ProviderOperation) (dnsproviderremote.ReconcileLookup, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, remote.url, nil)
	if err != nil {
		return dnsproviderremote.ReconcileLookup{}, err
	}
	response, err := remote.client.Do(request)
	if err != nil {
		return dnsproviderremote.ReconcileLookup{}, err
	}
	defer response.Body.Close()
	var result dnsproviderremote.ReconcileLookup
	err = json.NewDecoder(response.Body).Decode(&result)
	return result, err
}

func (remote *notAppliedHTTPRemote) Mutate(ctx context.Context, _ dnsproviderremote.ProviderConfig,
	_ dnscheck.ProviderOperation) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, remote.url, nil)
	if err != nil {
		return "", err
	}
	response, err := remote.client.Do(request)
	if err != nil {
		return "", &dnsproviderremote.Error{Code: dnsproviderremote.CodeUnavailable, Temporary: true}
	}
	defer response.Body.Close()
	var recordID string
	err = json.NewDecoder(response.Body).Decode(&recordID)
	return recordID, err
}
