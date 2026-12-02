package updater

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

// newClaimedPreparedRuntime reproduces a node where the helper prepared the
// transaction, then could not vouch for it at mark_installing (the 1.0.35 helper answered
// STATE_UNCERTAIN), so the command stayed claimed with a prepared, unstarted manager
// transaction. The replaced helper knows nothing of it (Inspect: unknown).
func newClaimedPreparedRuntime(t *testing.T) (executionFixture, *testEnvironment, *DurableUpgradeStore,
	*UpgradeRuntime, QueuedUpgradeStatus) {
	t.Helper()
	fixture, environment, _ := newJournalOrderEnvironment(t)
	installer := newV2SandboxInstaller(environment.installer)
	installer.beforeMarkInstalling = func(prepared PreparedInstall) {
		delete(installer.statuses, prepared.InstallerTransactionID)
		delete(installer.prepared, prepared.InstallerTransactionID)
	}
	store, runtime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	accepted := acceptAndAcknowledgeRuntimeCommand(t, runtime, fixture)
	if err := runtime.Recover(context.Background()); !errors.Is(err, ErrInstallerUncertain) {
		t.Fatalf("Recover() with an uncertain mark_installing = %v, want %v", err, ErrInstallerUncertain)
	}
	value, err := runtime.manager.(*Manager).fs.loadTransaction()
	if err != nil || value == nil || value.Phase != phaseInstall || value.PreparedInstall == nil ||
		value.InstallStarted || value.ActivationAttempts != 0 || value.RollbackStarted {
		t.Fatalf("manager transaction = (%+v, %v), want prepared and unstarted", value, err)
	}
	if got := queuedStates(t, runtime); !sameStates(got, []EdgeUpgradeState{EdgeUpgradeStateClaimed}) {
		t.Fatalf("queued states = %v, want [claimed]", got)
	}
	return fixture, environment, store, runtime, accepted
}

func expireExecution(environment *testEnvironment, fixture executionFixture) {
	environment.now.mu.Lock()
	environment.now.now = time.Unix(fixture.execution.ExpiresAt, 0).UTC().Add(time.Minute)
	environment.now.mu.Unlock()
}

// After the envelope expired every Recover reported claimed -> uncertain and
// failed with "invalid transition". The transaction never started installing, so it closes
// as installing -> failed and the plan ends instead of pausing.
func TestUpgradeRuntimeClosesExpiredClaimedUnstartedTransactionAsFailed(t *testing.T) {
	fixture, environment, store, runtime, accepted := newClaimedPreparedRuntime(t)
	expireExecution(environment, fixture)

	for attempt := 0; attempt < 2; attempt++ {
		if err := runtime.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() attempt %d = %v, want nil", attempt, err)
		}
	}
	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateFailed}
	if got := queuedStates(t, runtime); !sameStates(got, want) {
		t.Fatalf("queued states = %v, want %v", got, want)
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateFailed || last.ErrorCode != "PLAN_EXPIRED" ||
		last.InstallerTransactionID == "" || !last.AlertRequired {
		t.Fatalf("terminal status = (%+v, %t, %v)", last, found, err)
	}
	// The manager journal is closed too, or every later plan is refused as in progress.
	value, err := runtime.manager.(*Manager).fs.loadTransaction()
	if err != nil || value == nil || value.Phase != phaseDone || value.Result.State != StateFailed {
		t.Fatalf("manager transaction = (%+v, %v), want done and failed", value, err)
	}
}

// A transaction whose helper reported installing may have changed the node: it stays
// uncertain for reconciliation, reported as claimed -> installing -> uncertain, and a
// later Recover repeats the same error without a status conflict or a new status.
func TestUpgradeRuntimeKeepsExpiredClaimedStartedTransactionUncertain(t *testing.T) {
	fixture, environment, store, runtime, accepted := newClaimedPreparedRuntime(t)
	manager := runtime.manager.(*Manager)
	value, err := manager.fs.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	value.InstallStarted = true
	if err := manager.fs.saveTransaction(value); err != nil {
		t.Fatal(err)
	}
	expireExecution(environment, fixture)

	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateUncertain}
	for attempt := 0; attempt < 2; attempt++ {
		err := runtime.Recover(context.Background())
		if errors.Is(err, ErrUpgradeStatusConflict) || !errors.Is(err, ErrInstallerUncertain) {
			t.Fatalf("Recover() attempt %d = %v, want %v", attempt, err, ErrInstallerUncertain)
		}
		if got := queuedStates(t, runtime); !sameStates(got, want) {
			t.Fatalf("attempt %d queued states = %v, want %v", attempt, got, want)
		}
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateUncertain || last.InstallerTransactionID == "" ||
		!last.AlertRequired {
		t.Fatalf("last status = (%+v, %t, %v)", last, found, err)
	}
	if value, err := manager.fs.loadTransaction(); err != nil || value == nil || value.Phase == phaseDone {
		t.Fatalf("manager transaction = (%+v, %v), want still pending", value, err)
	}
}

// A plan for 1.0.35 agents, cancelled, stayed in the command journal after the
// node was moved to 1.0.37 out of band. Every Recover failed with "agent version range" and
// retried forever. With no manager transaction for it, it closes as failed.
func TestUpgradeRuntimeClosesIncompatibleUnstartedCommandAsFailed(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	installer := newV2SandboxInstaller(environment.installer)
	store, runtime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	accepted := acceptAndAcknowledgeRuntimeCommand(t, runtime, fixture)
	manager := runtime.manager.(*Manager)
	manager.config.AgentVersion = "99.0.0"

	for attempt := 0; attempt < 2; attempt++ {
		if err := runtime.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() attempt %d = %v, want nil", attempt, err)
		}
	}
	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateFailed}
	if got := queuedStates(t, runtime); !sameStates(got, want) {
		t.Fatalf("queued states = %v, want %v", got, want)
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateFailed || last.ErrorCode != planIncompatibleCode {
		t.Fatalf("terminal status = (%+v, %t, %v)", last, found, err)
	}
	if value, err := manager.fs.loadTransaction(); err != nil || value != nil {
		t.Fatalf("manager transaction = (%+v, %v), want none", value, err)
	}
}

// The 1.0.35 agent started activating a cancelled 1.0.35 -> 1.0.37 plan, the
// command ended uncertain, and node-rerelease-upgrade then installed 1.0.37. The plan's
// 1.0.35 range refused every recovery forever. Running the target version, the agent
// reconciles the command as failed and closes the transaction.
func TestUpgradeRuntimeClosesUncertainTransactionWhenAgentRunsTarget(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	// Like the 98 plan: only agents of the current version may run it.
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	installer := newV2SandboxInstaller(environment.installer)
	installer.beforeMarkInstalling = func(prepared PreparedInstall) {
		delete(installer.statuses, prepared.InstallerTransactionID)
		delete(installer.prepared, prepared.InstallerTransactionID)
	}
	store, runtime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	accepted := acceptAndAcknowledgeRuntimeCommand(t, runtime, fixture)
	if err := runtime.Recover(context.Background()); !errors.Is(err, ErrInstallerUncertain) {
		t.Fatalf("first Recover() = %v, want %v", err, ErrInstallerUncertain)
	}
	manager := runtime.manager.(*Manager)
	value, err := manager.fs.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	value.InstallStarted = true
	if err := manager.fs.saveTransaction(value); err != nil {
		t.Fatal(err)
	}
	environment.now.mu.Lock()
	before := environment.now.now
	environment.now.mu.Unlock()
	expireExecution(environment, fixture)
	if err := runtime.Recover(context.Background()); !errors.Is(err, ErrInstallerUncertain) {
		t.Fatalf("Recover() = %v, want %v", err, ErrInstallerUncertain)
	}
	// On 98 the claim still verified; the plan's agent range refused the recovery.
	environment.now.mu.Lock()
	environment.now.now = before
	environment.now.mu.Unlock()
	manager.config.AgentVersion = value.Plan.TargetVersion

	for attempt := 0; attempt < 2; attempt++ {
		if err := runtime.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() attempt %d = %v, want nil", attempt, err)
		}
	}
	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateUncertain,
		EdgeUpgradeStateFailed}
	if got := queuedStates(t, runtime); !sameStates(got, want) {
		t.Fatalf("queued states = %v, want %v", got, want)
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateFailed || last.ErrorCode != agentReplacedCode ||
		last.CurrentVersion != value.Plan.CurrentVersion || last.PreviousVersion != "" {
		t.Fatalf("terminal status = (%+v, %t, %v)", last, found, err)
	}
	if closed, err := manager.fs.loadTransaction(); err != nil || closed == nil || closed.Phase != phaseDone {
		t.Fatalf("manager transaction = (%+v, %v), want done", closed, err)
	}
}

// The same with the envelope expired: 98 took this path (claimed command, expired grant).
func TestUpgradeRuntimeClosesExpiredUncertainTransactionWhenAgentRunsTarget(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	// Like the 98 plan: only agents of the current version may run it.
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	installer := newV2SandboxInstaller(environment.installer)
	installer.beforeMarkInstalling = func(prepared PreparedInstall) {
		delete(installer.statuses, prepared.InstallerTransactionID)
		delete(installer.prepared, prepared.InstallerTransactionID)
	}
	store, runtime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	accepted := acceptAndAcknowledgeRuntimeCommand(t, runtime, fixture)
	if err := runtime.Recover(context.Background()); !errors.Is(err, ErrInstallerUncertain) {
		t.Fatalf("first Recover() = %v, want %v", err, ErrInstallerUncertain)
	}
	manager := runtime.manager.(*Manager)
	value, err := manager.fs.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	value.InstallStarted = true
	if err := manager.fs.saveTransaction(value); err != nil {
		t.Fatal(err)
	}
	expireExecution(environment, fixture)
	if err := runtime.Recover(context.Background()); !errors.Is(err, ErrInstallerUncertain) {
		t.Fatalf("Recover() = %v, want %v", err, ErrInstallerUncertain)
	}
	manager.config.AgentVersion = value.Plan.TargetVersion

	for attempt := 0; attempt < 2; attempt++ {
		if err := runtime.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() attempt %d = %v, want nil", attempt, err)
		}
	}
	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateUncertain,
		EdgeUpgradeStateFailed}
	if got := queuedStates(t, runtime); !sameStates(got, want) {
		t.Fatalf("queued states = %v, want %v", got, want)
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateFailed || last.ErrorCode != agentReplacedCode ||
		last.CurrentVersion != value.Plan.CurrentVersion || last.PreviousVersion != "" {
		t.Fatalf("terminal status = (%+v, %t, %v)", last, found, err)
	}
	if closed, err := manager.fs.loadTransaction(); err != nil || closed == nil || closed.Phase != phaseDone {
		t.Fatalf("manager transaction = (%+v, %v), want done", closed, err)
	}
}

// killedAfterActivateInstaller is the helper restarting the agent service during Activate: the
// release is active and journalled by the helper, and the calling agent never sees the answer.
type killedAfterActivateInstaller struct {
	*v2SandboxInstaller
}

func (i *killedAfterActivateInstaller) Activate(ctx context.Context, prepared PreparedInstall) (ActivationReceipt, error) {
	if _, err := i.v2SandboxInstaller.Activate(ctx, prepared); err != nil {
		return ActivationReceipt{}, err
	}
	runtime.Goexit()
	return ActivationReceipt{}, nil
}

// The 1.0.37 agent claimed a 1.0.37 -> 1.0.38 plan (agent range 1.0.37 only)
// and asked the helper to activate; the helper switched to 1.0.38 and restarted the service.
// The 1.0.38 agent replaying the command closed it as AGENT_REPLACED with current_version 1.0.37
// and the control plane rolled the node back. The helper's receipt for this very transaction
// proves the activation, so the restarted agent finishes the health gate and reports healthy.
func TestUpgradeRuntimeFinishesOwnActivationAfterAgentRestartAtTarget(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	installer := &killedAfterActivateInstaller{newV2SandboxInstaller(environment.installer)}
	store, upgradeRuntime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	accepted := acceptAndAcknowledgeRuntimeCommand(t, upgradeRuntime, fixture)
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = upgradeRuntime.Recover(context.Background())
	}()
	<-killed
	if got := queuedStates(t, upgradeRuntime); !sameStates(got,
		[]EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling}) {
		t.Fatalf("states before the restart = %v, want [claimed installing]", got)
	}
	manager := upgradeRuntime.manager.(*Manager)
	manager.config.AgentVersion = fixture.execution.TargetVersion

	for attempt := 0; attempt < 2; attempt++ {
		if err := upgradeRuntime.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() attempt %d = %v, want nil", attempt, err)
		}
	}
	want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateHealthy}
	if got := queuedStates(t, upgradeRuntime); !sameStates(got, want) {
		t.Fatalf("queued states = %v, want %v", got, want)
	}
	last, found, err := store.LastStatus(context.Background(), accepted.Status.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateHealthy || last.ErrorCode != "" || last.AlertRequired ||
		last.CurrentVersion != fixture.execution.TargetVersion || last.PreviousVersion != fixture.execution.CurrentVersion ||
		last.ActiveEvidence == nil {
		t.Fatalf("terminal status = (%+v, %t, %v)", last, found, err)
	}
	if installer.activateCalls != 1 {
		t.Fatalf("activate calls = %d, want 1", installer.activateCalls)
	}
	if done, err := manager.fs.loadTransaction(); err != nil || done == nil || done.Phase != phaseDone ||
		done.Result.State != StateSucceeded {
		t.Fatalf("manager transaction = (%+v, %v), want done and succeeded", done, err)
	}
}
