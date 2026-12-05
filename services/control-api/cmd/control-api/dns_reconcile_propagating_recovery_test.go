package main

import (
	"reflect"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/google/uuid"
)

func TestPrepareDNSReconcilePropagatingRecoveryPreservesPartialApply(t *testing.T) {
	result := dnscheck.ReconcileResult{
		TenantID: uuid.New(), SiteID: uuid.New(), ZoneID: uuid.New(),
		Status: dnscheck.TaskPropagating, InitialRevision: 1, ProviderRevision: 3,
		ErrorClass: dnscheck.ProviderErrorTransient, ErrorCode: "provider_recovery_pending",
	}
	for index := 0; index < 5; index++ {
		operation := dnscheck.OperationResult{
			SourceSequence: index + 1, ClientRequestID: uuid.NewString(),
			Operation: dnscheck.ProviderOperation{
				Sequence: index + 1, Action: dnscheck.ProviderCreate, Name: "www.example.test.",
				Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record",
			},
			Status: dnscheck.OperationPlanned,
		}
		if index < 2 {
			operation.Status = dnscheck.OperationSucceeded
			operation.ProviderRecordID = uuid.NewString()
			operation.ProviderRevision = int64(index + 2)
			operation.Attempts, operation.ReportSequence = 1, 1
		}
		result.Operations = append(result.Operations, operation)
	}
	result.Operations[2].Status = dnscheck.OperationTransientFailed
	result.Operations[2].ErrorClass = dnscheck.ProviderErrorTransient
	result.Operations[2].ErrorCode = result.ErrorCode
	result.Operations[2].Attempts, result.Operations[2].ReportSequence = 3, 4
	candidate := dnsReconcileRecoveryCandidate{
		tenantID: result.TenantID, jobID: uuid.New(), siteID: result.SiteID, zoneID: result.ZoneID,
		claimID: uuid.New(), clientRequestID: result.Operations[2].ClientRequestID,
		phase: "apply", ordinal: 3, claimState: string(dnsproviderremote.MutationSucceeded),
		expectedRevision: 3, eventSequence: 20, serverNow: time.Now().UTC(),
		operationJSON:  mustDNSRecoveryJSON(t, result.Operations[2].Operation),
		resultSnapshot: mustDNSRecoveryJSON(t, result),
	}
	recovered, err := prepareDNSReconcileRecoveryResult(candidate)
	if err != nil {
		t.Fatal(err)
	}
	expected := result
	expected.Operations = append([]dnscheck.OperationResult(nil), result.Operations...)
	expected.Status, expected.ErrorClass, expected.ErrorCode = dnscheck.TaskApplying, dnscheck.ProviderErrorNone, ""
	expected.UpdatedAt, expected.CompensationPlan = candidate.serverNow, []dnscheck.ProviderOperation{}
	expected.Operations[2].Status = dnscheck.OperationPlanned
	expected.Operations[2].ErrorClass, expected.Operations[2].ErrorCode = dnscheck.ProviderErrorNone, ""
	if !reflect.DeepEqual(recovered, expected) {
		t.Fatalf("recovery changed unrelated operations or retry identity: got %+v, want %+v", recovered, expected)
	}
	for _, test := range []struct {
		name   string
		mutate func(*dnsReconcileRecoveryCandidate, *dnscheck.ReconcileResult)
	}{
		{"already successful", func(_ *dnsReconcileRecoveryCandidate, result *dnscheck.ReconcileResult) {
			result.Operations[2].Status = dnscheck.OperationSucceeded
		}},
		{"ordinary propagation", func(_ *dnsReconcileRecoveryCandidate, result *dnscheck.ReconcileResult) {
			result.ErrorCode, result.Operations[2].ErrorCode = "", ""
		}},
		{"different request", func(candidate *dnsReconcileRecoveryCandidate, _ *dnscheck.ReconcileResult) {
			candidate.clientRequestID = "another-operation"
		}},
		{"committed task", func(_ *dnsReconcileRecoveryCandidate, result *dnscheck.ReconcileResult) {
			result.Status = dnscheck.TaskCommitted
		}},
		{"commit phase", func(candidate *dnsReconcileRecoveryCandidate, result *dnscheck.ReconcileResult) {
			candidate.phase, candidate.ordinal = "commit", 1
			result.DeferredDeletes = []dnscheck.OperationResult{result.Operations[2]}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := result
			invalid.Operations = append([]dnscheck.OperationResult(nil), result.Operations...)
			invalidCandidate := candidate
			test.mutate(&invalidCandidate, &invalid)
			invalidCandidate.resultSnapshot = mustDNSRecoveryJSON(t, invalid)
			if _, err := prepareDNSReconcileRecoveryResult(invalidCandidate); err == nil {
				t.Fatal("unrelated propagation was accepted as a recoverable apply")
			}
		})
	}
}
