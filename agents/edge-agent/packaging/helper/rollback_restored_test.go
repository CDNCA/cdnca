package helper

import (
	"testing"

	"github.com/cdnca/cdnca/agents/edge-agent/packaging/helper/protocol"
)

// 98 (12-03, txn-cc9be66f): an explicit rollback 1.0.38 -> 1.0.37 (release 245 -> 236) failed
// its health and packaging restored 245. The accepted manifest stays at the restored, higher
// release, so the rolled-back journal was judged inconsistent: Current and the transaction's
// inspect answered STATE_UNCERTAIN forever and the Agent could not close the rollback.
func TestServiceV3ExplicitRollbackRestoredByPackagingStaysInspectable(t *testing.T) {
	fixture := newServiceFixture(t)
	baseline := fixture.current()
	forward := fixture.release(12, "2.0.0")
	active := fixture.activateV3("txn-v3-restored-downgrade-forward", 20, protocol.ActionUpgrade, forward, baseline)
	fixture.runner.autoRollback = true
	fixture.runner.upgradeErr = ErrPackagingCommand
	older := fixture.release(4, "1.5.0")
	request := fixture.prepareRequest("txn-v3-restored-downgrade", older, active)
	request.ProtocolVersion = protocol.JournalV3Version
	request.ExecutionSequence = 21
	request.Action = protocol.ActionRollback
	prepared := fixture.handle(request, fixture.artifact(older))
	if !prepared.OK || prepared.PreparedAck == nil {
		t.Fatalf("v3 prepare = %#v", prepared)
	}
	activate := fixture.activateRequest(*prepared.PreparedAck)
	activate.ProtocolVersion = protocol.JournalV3Version
	restored := fixture.handle(activate, nil)
	if !restored.OK || restored.Receipt == nil || restored.Receipt.Status != "rolled_back" ||
		restored.Receipt.CurrentVersion != forward.version || restored.Receipt.PreviousVersion != older.version {
		t.Fatalf("restored explicit rollback = %#v", restored)
	}
	for _, service := range []*Service{fixture.service, fixture.newService()} {
		fixture.service = service
		current := fixture.handle(protocol.Request{ProtocolVersion: protocol.Version, Operation: protocol.OperationCurrent}, nil)
		if !current.OK || current.Receipt == nil || current.Receipt.Status != "active" ||
			current.Receipt.CurrentVersion != forward.version || current.Receipt.ArtifactSHA256 != active.ArtifactSHA256 {
			t.Fatalf("current after restored explicit rollback = %#v %+v, want %+v", current, current.Receipt, active)
		}
		inspected := fixture.handle(protocol.Request{ProtocolVersion: protocol.JournalV3Version,
			Operation: protocol.OperationInspectTransaction, TransactionID: request.TransactionID}, nil)
		if !inspected.OK || inspected.TransactionStatus == nil ||
			inspected.TransactionStatus.Phase != protocol.TransactionRolledBack ||
			inspected.TransactionStatus.Receipt == nil || !sameReceipt(*inspected.TransactionStatus.Receipt, *restored.Receipt) {
			t.Fatalf("inspect after restored explicit rollback = %#v", inspected)
		}
	}
}
