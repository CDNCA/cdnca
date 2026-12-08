package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func restoredFailureFixture(t *testing.T) executionFixture {
	t.Helper()
	fixture := newExecutionV2Fixture(t)
	fixture.execution.CurrentVersion, fixture.execution.TargetVersion = "1.0.55", "1.0.56"
	fixture.execution.Compatibility.MinAgentVersion, fixture.execution.Compatibility.MaxAgentVersion = "1.0.55", "1.0.56"
	resignExecutionFixture(t, &fixture)
	return fixture
}

func TestFailedRestoredUpgradeStatusBindsExactSigned55To56Command(t *testing.T) {
	fixture := restoredFailureFixture(t)
	for _, name := range []string{"exact failure", "missing error", "missing alert", "wrong current", "wrong previous", "wrong transaction", "wrong command digest", "wrong plan", "wrong node", "healthy before target"} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "updater")
			store, err := NewDurableUpgradeStore(root)
			if err != nil {
				t.Fatal(err)
			}
			accepted := seedRuntimeInstalling(t, store, fixture)
			result := Result{CurrentVersion: "1.0.55", PreviousVersion: "1.0.56", InstallerTransactionID: "txn-runtime-test", ErrorCode: "INSTALLER_ROLLED_BACK", AlertRequired: true}
			status := runtimeStatus(t, accepted, fixture, 4, EdgeUpgradeStateFailed, result)
			switch name {
			case "missing error":
				status.ErrorCode = ""
			case "missing alert":
				status.AlertRequired = false
			case "wrong current":
				status.CurrentVersion = "1.0.54"
			case "wrong previous":
				status.PreviousVersion = "1.0.57"
			case "wrong transaction":
				status.InstallerTransactionID = "txn-other"
			case "wrong command digest":
				status.CommandSHA256 = fixtureDigest(0x99)
			case "wrong plan":
				status.PlanRevision++
			case "wrong node":
				status.NodeID = "00000000-0000-4000-8000-000000000099"
			case "healthy before target":
				status.State, status.ErrorCode, status.AlertRequired = EdgeUpgradeStateHealthy, "", false
			}
			wire, _ := json.Marshal(status)
			queued, err := store.EnqueueStatus(context.Background(), wire)
			if name != "exact failure" {
				if err == nil {
					t.Fatalf("invalid failed status accepted: %+v", status)
				}
				return
			}
			if err != nil || queued.Status.State != EdgeUpgradeStateFailed || queued.Status.CurrentVersion != "1.0.55" || queued.Status.PreviousVersion != "1.0.56" {
				t.Fatalf("exact restored failure not persisted: %+v, %v", queued, err)
			}
			restarted, err := NewDurableUpgradeStore(root)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := restarted.PendingStatuses(context.Background())
			if err != nil || len(pending) != 3 || !bytes.Equal(pending[2].Encoded, wire) {
				t.Fatalf("restarted outbox lost exact failure: %+v, %v", pending, err)
			}
		})
	}
}

func TestFailedRestoredUpgradeRejectsChangedExecutionSignatures(t *testing.T) {
	for _, name := range []string{"control", "edge", "signed target"} {
		t.Run(name, func(t *testing.T) {
			fixture := restoredFailureFixture(t)
			switch name {
			case "control":
				fixture.envelope.ControlSignature = fixture.envelope.EdgeSignature
			case "edge":
				fixture.envelope.EdgeSignature = fixture.envelope.ControlSignature
			case "signed target":
				fixture.envelope.Execution.TargetVersion = "1.0.57"
			}
			fixture.encoded, _ = json.Marshal(fixture.envelope)
			root := filepath.Join(t.TempDir(), "updater")
			store, err := NewDurableUpgradeStore(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.AcceptCommand(context.Background(), encodeUpgradeCommandFixture(t, fixture)); err != nil {
				return
			}
			if _, err := store.ClaimCommand(context.Background(), fixture.execution.CommandID, fixture.options()); err == nil {
				t.Fatal("tampered signed execution was claimed")
			}
		})
	}
}

func TestRecoverCompletedRestoredFailureResendsWithoutChangingOriginalTransaction(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "valid execution"
		if expired {
			name = "expired execution and grant"
		}
		t.Run(name, func(t *testing.T) {
			fixture, environment, storeRoot := newActualRuntimeEnvironment(t, restoredFailureFixture(t))
			store, runtime := newActualRuntime(t, environment, fixture, storeRoot)
			acceptAndAcknowledgeRuntimeCommand(t, runtime, fixture)
			commands, err := store.PendingCommands(context.Background())
			if err != nil || len(commands) != 1 {
				t.Fatalf("pending commands: %+v, %v", commands, err)
			}
			accepted := commands[0]
			options, err := runtime.verificationOptions(accepted.Command)
			if err != nil {
				t.Fatal(err)
			}
			options.Now = environment.now.Now()
			claimed, err := store.ClaimCommand(context.Background(), accepted.Command.CommandID, options)
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.emitStatus(context.Background(), accepted, EdgeUpgradeStateClaimed, Result{}, ""); err != nil {
				t.Fatal(err)
			}
			prepared, err := environment.manager.prepare(context.Background(), claimed.Plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.emitStatus(context.Background(), accepted, EdgeUpgradeStateInstalling, Result{InstallerTransactionID: prepared.InstallerTransactionID}, ""); err != nil {
				t.Fatal(err)
			}
			transaction, err := environment.manager.fs.loadTransaction()
			if err != nil || transaction == nil {
				t.Fatalf("transaction: %+v, %v", transaction, err)
			}
			// A real signed current receipt proves the restored source version. The
			// manager records a failed terminal when its observation cannot verify it.
			current, err := environment.installer.Current(context.Background())
			if err != nil || validateReceipt(current, environment.manager.config.ReceiptKeys, environment.now.Now()) != nil {
				t.Fatal("fixture current receipt is not trusted")
			}
			restored := environment.installer.restoredCurrent(prepared.InstallerTransactionID, claimed.Plan.ReleaseSequence, current, "1.0.56")
			if validateReceipt(restored, environment.manager.config.ReceiptKeys, environment.now.Now()) != nil {
				t.Fatal("fixture restored receipt is not trusted")
			}
			environment.installer.current = restored
			transaction.ErrorCode = "INSTALLER_ROLLED_BACK"
			result, processErr := environment.manager.rollbackFailed(transaction, &restored)
			if !errors.Is(processErr, ErrRollback) || result.State != StateFailed || result.CurrentVersion != "1.0.55" {
				t.Fatalf("completed failure: %+v, %v", result, processErr)
			}
			journalPath := filepath.Join(environment.root, "state", "transaction.json")
			before, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			if expired {
				environment.now.mu.Lock()
				environment.now.now = time.Unix(fixture.execution.GrantExpiresAt, 0).UTC().Add(time.Minute)
				environment.now.mu.Unlock()
				options.Now = environment.now.Now()
				if _, err := store.ResumeClaimedCommand(context.Background(), accepted.Command.CommandID, options); !errors.Is(err, ErrUpgradeExecutionExpired) {
					t.Fatalf("expired execution unexpectedly resumed: %v", err)
				}
			}
			_, restarted := newActualRuntime(t, environment, fixture, storeRoot)
			if err := restarted.Recover(context.Background()); err != nil {
				t.Fatalf("Recover completed restored failure: %v", err)
			}
			pending, err := restarted.PendingStatuses(context.Background())
			if err != nil || len(pending) != 3 {
				t.Fatalf("recovered statuses: %+v, %v", pending, err)
			}
			terminal := pending[2]
			if terminal.Status.State != EdgeUpgradeStateFailed || terminal.Status.CurrentVersion != "1.0.55" || terminal.Status.PreviousVersion != "1.0.56" || terminal.Status.ErrorCode != "INSTALLER_ROLLED_BACK" || !terminal.Status.AlertRequired {
				t.Fatalf("wrong terminal: %+v", terminal.Status)
			}
			if after, err := os.ReadFile(journalPath); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("recovery rewrote original done transaction: %v", err)
			}
			_, again := newActualRuntime(t, environment, fixture, storeRoot)
			if err := again.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			duplicates, err := again.PendingStatuses(context.Background())
			if err != nil || len(duplicates) != len(pending) || !bytes.Equal(duplicates[2].Encoded, terminal.Encoded) {
				t.Fatalf("duplicate recovery changed terminal: %+v, %v", duplicates, err)
			}
			if environment.installer.installCalls != 0 || environment.installer.rollbackCalls != 0 {
				t.Fatal("completed failure recovery executed a new install or rollback")
			}
		})
	}
}
