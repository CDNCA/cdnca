package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
)

// restoringInstaller is the helper failing an explicit rollback's target and restoring the
// running release: Activate answers a signed rolled_back receipt, after which the helper
// answers every inspect STATE_UNCERTAIN.
type restoringInstaller struct {
	*v2SandboxInstaller
	restoreOnActivate bool
	restored          bool
}

func (i *restoringInstaller) Activate(ctx context.Context, prepared PreparedInstall) (ActivationReceipt, error) {
	if !i.restoreOnActivate {
		return i.v2SandboxInstaller.Activate(ctx, prepared)
	}
	i.activateCalls++
	i.restored = true
	return i.base.sign(ActivationReceipt{
		SchemaVersion: receiptSchemaVersion, InstallerTransactionID: prepared.InstallerTransactionID,
		ReleaseSequence: prepared.ReleaseSequence, ArtifactSHA256: prepared.ArtifactSHA256,
		CurrentVersion: prepared.PreviousVersion, PreviousVersion: prepared.TargetVersion,
		Status: ReceiptStatusRolledBack, IssuedAt: i.base.now.Now(),
	}), nil
}

func (i *restoringInstaller) Inspect(ctx context.Context, transactionID string) (InstallerTransaction, error) {
	if i.restored {
		return InstallerTransaction{}, ErrInstallerUncertain
	}
	return i.v2SandboxInstaller.Inspect(ctx, transactionID)
}

// newRestoredRollback upgrades 1.0.0 -> 2.0.0, then runs an explicit 2.0.0 -> 1.0.0 rollback the
// helper restores, with the agent running agentVersion.
func newRestoredRollback(t *testing.T, agentVersion string) (*Manager, Result, error) {
	t.Helper()
	forward := []byte("signed-agent-v2-restored-rollback")
	environment := newTestEnvironment(t, forward)
	installer := &restoringInstaller{v2SandboxInstaller: newV2SandboxInstaller(environment.installer)}
	config := DefaultConfig(
		environment.root, "1.0.0", map[string]ed25519.PublicKey{"release-2026": environment.planPublicKey},
		map[string]ed25519.PublicKey{"sandbox-helper": environment.receiptPublicKey},
		environment.downloader, installer, environment.probe,
	)
	config.NodeID = "node-test-1"
	config.Platform = "linux"
	config.Architecture = "amd64"
	config.Clock = environment.now
	config.DiskReserveBytes = 0
	manager, err := NewManager(config)
	if err != nil {
		t.Fatal(err)
	}
	upgrade := v2PlanForEnvironment(t, environment, "upgrade-restored", 1, 2, "1.0.0", "2.0.0", ActionUpgrade, forward)
	if result, err := manager.Process(context.Background(), upgrade); err != nil || result.State != StateSucceeded {
		t.Fatalf("upgrade = %+v, %v", result, err)
	}
	previous := []byte("signed-agent-v1-restored-rollback")
	environment.downloader.content = previous
	installer.restoreOnActivate = true
	manager.config.AgentVersion = agentVersion
	rollback := v2PlanForEnvironment(t, environment, "rollback-restored", 2, 3, "2.0.0", "1.0.0", ActionRollback, previous)
	result, err := manager.Process(context.Background(), rollback)
	return manager, result, err
}

// The rollback closes as rolled back (reported failed for a rollback command) at the release it
// started from instead of retrying "installer state is uncertain" forever.
func TestManagerClosesExplicitRollbackRestoredByHelperWhenHelperCannotVouch(t *testing.T) {
	manager, result, err := newRestoredRollback(t, "2.0.0")
	if !errors.Is(err, ErrActivation) || result.State != StateRolledBack || result.ErrorCode != "INSTALLER_ROLLED_BACK" ||
		result.CurrentVersion != "2.0.0" || result.PreviousVersion != "1.0.0" || result.InstallerTransactionID == "" {
		t.Fatalf("restored rollback = %+v, %v", result, err)
	}
	if states := upgradeResultStates(string(ActionRollback), normalizeUpgradeResult(string(ActionRollback), result), true); !sameStates(states, []EdgeUpgradeState{EdgeUpgradeStateFailed}) {
		t.Fatalf("reported states = %v, want [failed]", states)
	}
	value, loadErr := manager.fs.loadTransaction()
	if loadErr != nil || value == nil || value.Phase != phaseDone || value.Result.State != StateRolledBack {
		t.Fatalf("manager transaction = (%+v, %v), want done", value, loadErr)
	}
}

// An agent that does not run the release the rollback started from cannot tell where the node
// is: the outcome stays uncertain.
func TestManagerKeepsRestoredRollbackUncertainWhenAgentLeftItsVersion(t *testing.T) {
	manager, result, err := newRestoredRollback(t, "1.0.0")
	if !errors.Is(err, ErrInstallerUncertain) || result.State != "" {
		t.Fatalf("restored rollback = %+v, %v, want uncertain", result, err)
	}
	value, loadErr := manager.fs.loadTransaction()
	if loadErr != nil || value == nil || value.Phase != phaseRollback || !value.RollbackStarted {
		t.Fatalf("manager transaction = (%+v, %v), want rollback still pending", value, loadErr)
	}
}
