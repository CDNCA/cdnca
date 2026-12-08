//go:build integration

package dnsreconcile

import (
	"bytes"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
)

func TestPostgresRecordLimitFailsOnceAndKeepsSite(t *testing.T) {
	pool := openDNSReconcileStoreDatabase(t)
	clock := &dnsReconcileStoreClock{value: time.Now().UTC().Truncate(time.Microsecond)}
	store := newDNSReconcileStore(t, pool, clock)
	tenantID, siteID := seedDNSReconcileStoreSite(t, pool, "record_limit56")
	request, _ := dnsReconcileStoreRequest(t, pool, tenantID, siteID, "record-limit56", "192.0.2.10")
	_, checker := runtimeFixture(t, clock.Now())
	provider := &recordLimitRuntimeProvider{testProvider: testProvider{revision: request.Check.Provider.Revision}}
	config := testRuntimeConfig()
	config.Now = clock.Now
	runtime, err := NewRuntime(config, RuntimeDependencies{
		Store: store, CheckerResolver: &testCheckerResolver{checker: checker},
		ProviderResolver: &testProviderResolver{provider: provider}, Entitlement: testEntitlement{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var before []byte
	if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(site) FROM sites site WHERE id=$1`, siteID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	queued, err := runtime.Apply(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := runtime.RunOnce(t.Context(), tenantID, "record-limit56-worker", 1)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("RunOnce()=(%d tasks,%v), want one terminal failure", len(tasks), err)
	}
	persisted, err := newDNSReconcileStore(t, pool, clock).Get(t.Context(), tenantID, queued.ID)
	if err != nil || persisted.Job.State != jobstate.StateFailed || persisted.Job.Attempt != 1 ||
		persisted.Result.Status != dnscheck.TaskFailed || persisted.Result.ErrorClass != dnscheck.ProviderErrorPermanent ||
		persisted.Result.ErrorCode != "dns_provider_remote_record_limit_exceeded" || provider.calls != 1 {
		t.Fatalf("persisted state=%s attempt=%d result=%s/%s/%s calls=%d err=%v", persisted.Job.State, persisted.Job.Attempt,
			persisted.Result.Status, persisted.Result.ErrorClass, persisted.Result.ErrorCode, provider.calls, err)
	}
	clock.Advance(time.Hour)
	if tasks, err := runtime.RunOnce(t.Context(), tenantID, "record-limit56-other-worker", 1); err != nil || len(tasks) != 0 || provider.calls != 1 {
		t.Fatalf("retry=(%d tasks,%v) calls=%d, want no new claim", len(tasks), err, provider.calls)
	}
	var after []byte
	if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(site) FROM sites site WHERE id=$1`, siteID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a provider record-limit refusal changed the site's saved configuration or last working CNAME")
	}
}
