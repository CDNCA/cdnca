package dnsreconcile

import (
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
)

func TestRecoveryFinalAttemptFinishesInsteadOfYielding(t *testing.T) {
	store := &postgresRulesStore{propagationRuntimeStore: propagationRuntimeStore{memoryStore: newMemoryStore()}}
	runtime := &Runtime{store: store, config: RuntimeConfig{Now: time.Now}}
	lease := ApplyLease{Task: Task{ID: uuid.New(), TenantID: uuid.New(),
		Job: jobstate.StoredJob{Attempt: 20, MaxAttempts: 20}}, Attempt: 20,
		LeaseID: uuid.New(), WorkerID: "final-attempt", LeaseExpiresAt: time.Now().Add(16 * time.Minute)}
	result := retryAfterResult(3 * time.Minute)
	result.ErrorClass, result.ErrorCode = dnscheck.ProviderErrorTransient, "provider_recovery_pending"
	result.Operations[0].ClientRequestID = "final-recovery-request"
	result.Operations[0].Attempts = 19
	result.Operations[0].ReportSequence = 21
	got, err := runtime.checkpointApply(t.Context(), lease, result)
	if err != nil {
		t.Fatal(err)
	}
	if store.yields != 0 || len(store.finished) != 1 || got.Result.Status != dnscheck.TaskFailed ||
		got.Result.ErrorCode != "provider_recovery_pending" ||
		got.Result.Operations[0].Status != dnscheck.OperationTransientFailed ||
		got.Result.Operations[0].ClientRequestID != "final-recovery-request" || got.Result.Operations[0].Attempts != 19 ||
		got.Result.Operations[0].ReportSequence != 22 {
		t.Fatalf("final attempt yields=%d finished=%d result=%+v", store.yields, len(store.finished), got.Result)
	}
}
