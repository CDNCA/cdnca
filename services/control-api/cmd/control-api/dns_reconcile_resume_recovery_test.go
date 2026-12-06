package main

import (
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/google/uuid"
)

func TestPrepareDNSReconcileRecoveryResumedRunningCheckpoint(t *testing.T) {
	for _, code := range []string{"provider_recovery_pending", "provider_recovery_persistence_failed"} {
		for _, status := range []dnscheck.TaskStatus{dnscheck.TaskApplying, dnscheck.TaskPropagating} {
			t.Run(code+"/"+string(status), func(t *testing.T) {
				candidate, snapshot := newDNSResumeRecoveryCandidate(t)
				snapshot.Status, snapshot.ErrorCode = status, code
				candidate.resultSnapshot = mustDNSRecoveryJSON(t, snapshot)
				got, err := prepareDNSReconcileRecoveryResult(candidate)
				if err != nil {
					t.Fatalf("recover persisted running checkpoint: %v", err)
				}
				if got.Status != dnscheck.TaskApplying || got.ErrorCode != "" ||
					got.Operations[0].Status != dnscheck.OperationPlanned ||
					got.Operations[0].ClientRequestID != snapshot.Operations[0].ClientRequestID ||
					got.Operations[0].Attempts != 19 || got.Operations[0].ReportSequence != 21 ||
					got.Operations[0].ProviderRecordID != "" {
					t.Fatalf("recovery changed operation history or projected success: %+v", got)
				}
			})
		}
	}
}

func TestPrepareDNSReconcileRecoveryResumedCheckpointRejectsUnrelatedFailures(t *testing.T) {
	for _, name := range []string{"task_error", "task_class", "operation_error", "operation_class", "request", "operation", "phase"} {
		t.Run(name, func(t *testing.T) {
			candidate, snapshot := newDNSResumeRecoveryCandidate(t)
			switch name {
			case "task_error":
				snapshot.ErrorCode = "provider_permission_denied"
			case "task_class":
				snapshot.ErrorClass = dnscheck.ProviderErrorPermanent
			case "operation_error":
				snapshot.Operations[0].ErrorCode = "provider_permission_denied"
			case "operation_class":
				snapshot.Operations[0].ErrorClass = dnscheck.ProviderErrorPermanent
			case "request":
				candidate.clientRequestID = "another-request"
			case "operation":
				snapshot.Operations[0].Operation.Value = "192.0.2.20"
			case "phase":
				candidate.phase = "commit"
				snapshot.Status = dnscheck.TaskReadyToCommit
				snapshot.DeferredDeletes, snapshot.Operations = snapshot.Operations, nil
			}
			candidate.resultSnapshot = mustDNSRecoveryJSON(t, snapshot)
			if _, err := prepareDNSReconcileRecoveryResult(candidate); err == nil {
				t.Fatal("unrelated or mismatched recovery checkpoint was accepted")
			}
		})
	}
}

func newDNSResumeRecoveryCandidate(t *testing.T) (dnsReconcileRecoveryCandidate, dnscheck.ReconcileResult) {
	t.Helper()
	operation := dnscheck.ProviderOperation{
		Sequence: 1, Action: dnscheck.ProviderCreate, Name: "www.example.test.",
		Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 300, Reason: "missing_record",
	}
	candidate := dnsReconcileRecoveryCandidate{
		tenantID: uuid.New(), jobID: uuid.New(), claimID: uuid.New(), siteID: uuid.New(), zoneID: uuid.New(),
		clientRequestID: "resume-recovery-operation", phase: "apply", ordinal: 1,
		claimState: string(dnsproviderremote.MutationNotApplied), expectedRevision: 1, finalRevision: 1,
		eventSequence: 41, serverNow: time.Now().UTC(), operationJSON: mustDNSRecoveryJSON(t, operation),
	}
	snapshot := dnscheck.ReconcileResult{
		TenantID: candidate.tenantID, SiteID: candidate.siteID, ZoneID: candidate.zoneID,
		Status: dnscheck.TaskPropagating, InitialRevision: 1, ProviderRevision: 1,
		ErrorClass: dnscheck.ProviderErrorTransient, ErrorCode: "provider_recovery_pending",
		Operations: []dnscheck.OperationResult{{
			SourceSequence: 1, Operation: operation, ClientRequestID: candidate.clientRequestID,
			Status: dnscheck.OperationRunning, Attempts: 19, ReportSequence: 21,
		}},
	}
	candidate.resultSnapshot = mustDNSRecoveryJSON(t, snapshot)
	return candidate, snapshot
}
