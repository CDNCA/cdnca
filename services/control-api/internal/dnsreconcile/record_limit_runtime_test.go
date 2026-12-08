package dnsreconcile

import (
	"context"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
)

type recordLimitRuntimeProvider struct {
	testProvider
	calls int
}

func (provider *recordLimitRuntimeProvider) Mutate(context.Context, dnscheck.ProviderMutation) (dnscheck.ProviderMutationResult, error) {
	provider.calls++
	return dnscheck.ProviderMutationResult{}, &dnscheck.ProviderError{
		Class: dnscheck.ProviderErrorPermanent, Code: "dns_provider_remote_record_limit_exceeded", ProviderRequestID: "record-limit-request",
	}
}

func TestRuntimeFinishesRecordLimitFailureWithoutRetry(t *testing.T) {
	request, checker := runtimeFixture(t, time.Now())
	store := &postgresRulesStore{propagationRuntimeStore: propagationRuntimeStore{memoryStore: newMemoryStore()}}
	provider := &recordLimitRuntimeProvider{testProvider: testProvider{revision: request.Check.Provider.Revision}}
	runtime, err := NewRuntime(testRuntimeConfig(), RuntimeDependencies{
		Store: store, CheckerResolver: &testCheckerResolver{checker: checker},
		ProviderResolver: &testProviderResolver{provider: provider}, Entitlement: testEntitlement{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Apply(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	tasks, err := runtime.RunOnce(t.Context(), request.TenantID, "record-limit-worker", 1)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("RunOnce()=(%d tasks,%v), want one completed failure", len(tasks), err)
	}
	result := tasks[0].Result
	if result.Status != dnscheck.TaskFailed || result.ErrorClass != dnscheck.ProviderErrorPermanent ||
		result.ErrorCode != "dns_provider_remote_record_limit_exceeded" || provider.calls != 1 || len(store.finished) != 1 || store.yields != 0 {
		t.Fatalf("result=%s/%s/%s calls=%d finished=%d yields=%d", result.Status, result.ErrorClass, result.ErrorCode, provider.calls, len(store.finished), store.yields)
	}
	if provider.revision != request.Check.Provider.Revision || len(result.CompensationPlan) != 0 {
		t.Fatal("a refused write changed provider revision or scheduled compensation")
	}
	if tasks, err := runtime.RunOnce(t.Context(), request.TenantID, "record-limit-worker", 1); err != nil || len(tasks) != 0 || provider.calls != 1 {
		t.Fatalf("second RunOnce()=(%d tasks,%v) calls=%d, want no retry", len(tasks), err, provider.calls)
	}
}
