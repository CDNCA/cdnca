package cnameallocation

import (
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsreconcile"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
)

func TestWorkerPreservesDNSProviderRecordLimitFailure(t *testing.T) {
	const code = "dns_provider_remote_record_limit_exceeded"
	worker, targets, tenantID := childSettledFixture(t, dnsreconcile.Task{ID: uuid.New(), Revision: 5,
		Result: dnscheck.ReconcileResult{Status: dnscheck.TaskFailed, ErrorClass: dnscheck.ProviderErrorPermanent, ErrorCode: code,
			Operations: []dnscheck.OperationResult{{Status: dnscheck.OperationPermanentFailed, ErrorClass: dnscheck.ProviderErrorPermanent, ErrorCode: code}}},
		Job: jobstate.StoredJob{State: jobstate.StateFailed}})
	if _, err := worker.RunOnce(t.Context(), tenantID); err != nil {
		t.Fatal(err)
	}
	if targets.failCalls != 1 || targets.yieldCalls != 0 || targets.completed.FailureCode != code {
		t.Fatalf("fail=%d yield=%d code=%q, want immediate allocation failure with record limit", targets.failCalls, targets.yieldCalls, targets.completed.FailureCode)
	}
}
