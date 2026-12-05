package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"
)

type heldObservationClock struct {
	*fakeClock
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (clock *heldObservationClock) Sleep(ctx context.Context, duration time.Duration) error {
	clock.once.Do(func() { close(clock.started) })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-clock.release:
		return clock.fakeClock.Sleep(ctx, duration)
	}
}

func TestUpgradeWireRemainsAvailableDuringRestartedAgentObservation(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	installer := &killedAfterActivateInstaller{newV2SandboxInstaller(environment.installer)}
	store, upgradeRuntime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	acceptAndAcknowledgeRuntimeCommand(t, upgradeRuntime, fixture)
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = upgradeRuntime.Recover(context.Background())
	}()
	<-killed
	statuses, err := store.PendingStatuses(context.Background())
	if err != nil || len(statuses) != 2 || statuses[1].Status.State != EdgeUpgradeStateInstalling {
		t.Fatalf("statuses before observation = (%+v, %v)", statuses, err)
	}
	installing := statuses[1]
	manager := upgradeRuntime.manager.(*Manager)
	manager.config.AgentVersion = fixture.execution.TargetVersion
	clock := &heldObservationClock{fakeClock: environment.now, started: make(chan struct{}), release: make(chan struct{})}
	manager.clock = clock
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer close(clock.release)
	done := make(chan error, 1)
	go func() {
		_, closed, err := manager.closeReplacedAtTarget(ctx, fixturePlan(fixture.envelope))
		if err == nil && !closed {
			err = errors.New("transaction was not resumed")
		}
		done <- err
	}()
	select {
	case <-clock.started:
	case err := <-done:
		t.Fatalf("observation ended early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("observation did not start")
	}
	readCtx, cancelRead := context.WithTimeout(context.Background(), time.Second)
	defer cancelRead()
	if _, err := store.PendingStatuses(readCtx); err != nil {
		t.Errorf("wire read blocked by manager observation: %v", err)
	}
	ackCtx, cancelAck := context.WithTimeout(context.Background(), time.Second)
	defer cancelAck()
	if acked, err := store.acknowledgeStatus(ackCtx, installing.Status.StatusID,
		installing.Status.CommandID, installing.SHA256); err != nil || !acked {
		t.Errorf("wire acknowledgement blocked by manager observation: (%t, %v)", acked, err)
	}
	select {
	case err := <-done:
		t.Fatalf("observation ended before release: %v", err)
	default:
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("observation cancellation = %v", err)
	}
}

func TestUpgradeWireLockSerializesSeparateStores(t *testing.T) {
	root := filepath.Join(t.TempDir(), "updater")
	first, err := NewDurableUpgradeStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer first.fs.close()
	second, err := NewDurableUpgradeStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer second.fs.close()
	unlock, err := first.lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = second.PendingStatuses(ctx)
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second wire store bypassed the held lock: %v", err)
	}
	if _, err := second.PendingStatuses(context.Background()); err != nil {
		t.Fatalf("second wire store after unlock: %v", err)
	}
}

// The process exits after the real manager persisted its completed result, before the
// runtime can write a terminal wire status. The restarted process must replay that result.
type exitBeforeTerminalStatusManager struct{ *Manager }

func (manager *exitBeforeTerminalStatusManager) processPrepared(ctx context.Context, plan Plan, transactionID string) (Result, error) {
	result, err := manager.Manager.processPrepared(ctx, plan, transactionID)
	if result.State != "" {
		runtime.Goexit()
	}
	return result, err
}

func completedRuntimeWithoutTerminalStatus(t *testing.T, rollback bool) (executionFixture, *testEnvironment,
	*UpgradeRuntime, *v2SandboxInstaller, *transaction) {
	t.Helper()
	fixture, environment, _ := newJournalOrderEnvironment(t)
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	if rollback {
		environment.probe.errors = []error{nil, errors.New("unhealthy after activation")}
	}
	installer := newV2SandboxInstaller(environment.installer)
	_, upgradeRuntime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	acceptAndAcknowledgeRuntimeCommand(t, upgradeRuntime, fixture)
	manager := upgradeRuntime.manager.(*Manager)
	upgradeRuntime.manager = &exitBeforeTerminalStatusManager{manager}
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = upgradeRuntime.Recover(context.Background())
	}()
	<-killed
	value, err := manager.fs.loadTransaction()
	wantState := StateSucceeded
	if rollback {
		wantState = StateRolledBack
	}
	if err != nil || value == nil || value.Phase != phaseDone || value.Result.State != wantState ||
		validateActiveProbeEvidence(value.InstallerTransactionID, value.Result.ActiveEvidence) != nil {
		t.Fatalf("completed manager transaction = (%+v, %v), want %s with probe evidence", value, err, wantState)
	}
	if got := queuedStates(t, upgradeRuntime); !sameStates(got,
		[]EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling}) {
		t.Fatalf("states at process exit = %v, want [claimed installing]", got)
	}
	return fixture, environment, upgradeRuntime, installer, value
}

func TestUpgradeRuntimeReplaysCompletedJournalAfterRestartBeforeTerminalStatus(t *testing.T) {
	for _, test := range []struct {
		name     string
		rollback bool
		expired  bool
	}{
		{name: "healthy"},
		{name: "healthy expired", expired: true},
		{name: "rolled back", rollback: true},
		{name: "rolled back expired", rollback: true, expired: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, environment, previous, installer, value := completedRuntimeWithoutTerminalStatus(t, test.rollback)
			if test.expired {
				expireExecution(environment, fixture)
			}
			config := previous.manager.(*exitBeforeTerminalStatusManager).config
			config.AgentVersion = value.Result.CurrentVersion
			manager, err := NewManager(config)
			if err != nil {
				t.Fatal(err)
			}
			defer manager.fs.close()
			store, err := NewDurableUpgradeStore(environment.root)
			if err != nil {
				t.Fatal(err)
			}
			defer store.fs.close()
			restarted, err := NewUpgradeRuntime(UpgradeRuntimeConfig{
				Store: store, Manager: manager, Options: fixture.options(), Now: environment.now.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			for attempt := 0; attempt < 2; attempt++ {
				if err := restarted.Recover(context.Background()); err != nil {
					t.Fatalf("Recover() attempt %d = %v", attempt, err)
				}
			}
			want := []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling, EdgeUpgradeStateHealthy}
			if test.rollback {
				want = []EdgeUpgradeState{EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling,
					EdgeUpgradeStateRollingBack, EdgeUpgradeStateRolledBack}
			}
			if got := queuedStates(t, restarted); !sameStates(got, want) {
				t.Fatalf("recovered states = %v, want %v", got, want)
			}
			last, found, err := store.LastStatus(context.Background(), fixture.execution.CommandID)
			if err != nil || !found || last.InstallerTransactionID != value.InstallerTransactionID ||
				last.CurrentVersion != value.Result.CurrentVersion || last.PreviousVersion != value.Result.PreviousVersion ||
				last.ErrorCode != value.Result.ErrorCode || last.AlertRequired != value.Result.AlertRequired ||
				!reflect.DeepEqual(last.ActiveEvidence, value.Result.ActiveEvidence) {
				t.Fatalf("recovered result = (%+v, %t, %v), want %+v", last, found, err, value.Result)
			}
			if installer.activateCalls != 1 || config.AgentVersion != manager.config.AgentVersion {
				t.Fatalf("recovery changed agent config or repeated activation: config=%s activations=%d",
					manager.config.AgentVersion, installer.activateCalls)
			}
		})
	}
}

func TestCompletedJournalReplayRejectsPlanAndTransactionDrift(t *testing.T) {
	fixture, _, upgradeRuntime, installer, value := completedRuntimeWithoutTerminalStatus(t, false)
	manager := upgradeRuntime.manager.(*exitBeforeTerminalStatusManager).Manager
	manager.config.AgentVersion = fixture.execution.TargetVersion
	for _, test := range []struct {
		name   string
		change func(*Plan, *Config)
		want   error
	}{
		{name: "unsigned plan", change: func(plan *Plan, _ *Config) { plan.TargetVersion = "2.0.1" }, want: ErrInvalidSignature},
		{name: "other signed payload", change: func(plan *Plan, _ *Config) {
			plan.Artifact.URL += "&changed=1"
			if err := Sign(plan, fixture.envelope.EdgeKeyID, executionFixtureKey(0x82)); err != nil {
				t.Fatal(err)
			}
		}, want: ErrIncompatible},
		{name: "other signed plan", change: func(plan *Plan, _ *Config) {
			plan.PlanID = "00000000-0000-4000-8000-000000000099"
			if err := Sign(plan, fixture.envelope.EdgeKeyID, executionFixtureKey(0x82)); err != nil {
				t.Fatal(err)
			}
		}, want: ErrIncompatible},
		{name: "other architecture", change: func(_ *Plan, config *Config) { config.Architecture = "arm64" }, want: ErrIncompatible},
		{name: "revoked key", change: func(_ *Plan, config *Config) {
			config.Keys = map[string]ed25519.PublicKey{"other": fixture.edgePublic}
		}, want: ErrUnknownKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, config := value.Plan, manager.config
			test.change(&plan, &config)
			restarted, err := NewManager(config)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.fs.close()
			if prepared, err := restarted.prepare(context.Background(), plan); !errors.Is(err, test.want) || prepared.Complete {
				t.Fatalf("prepare() = (%+v, %v), want %v", prepared, err, test.want)
			}
		})
	}
	if _, err := manager.processPrepared(context.Background(), value.Plan, "txn-other"); !errors.Is(err, ErrReplay) {
		t.Fatalf("other installer transaction = %v", err)
	}
	if installer.activateCalls != 1 {
		t.Fatalf("rejected replay activated helper %d times", installer.activateCalls)
	}
}

func TestExpiredCompletedJournalCannotSettleDifferentSignedCommand(t *testing.T) {
	fixture, environment, upgradeRuntime, _, value := completedRuntimeWithoutTerminalStatus(t, false)
	manager := upgradeRuntime.manager.(*exitBeforeTerminalStatusManager).Manager
	upgradeRuntime.manager = manager
	manager.config.AgentVersion = fixture.execution.TargetVersion
	other := fixture
	other.execution.CommandID = "00000000-0000-4000-8000-000000000098"
	other.execution.Nonce = "00000000-0000-4000-8000-000000000099"
	resignExecutionFixture(t, &other)
	accepted, err := upgradeRuntime.store.AcceptCommand(context.Background(), encodeUpgradeCommandFixture(t, other))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upgradeRuntime.store.ClaimCommand(context.Background(), other.execution.CommandID, other.options()); err != nil {
		t.Fatal(err)
	}
	for _, state := range []EdgeUpgradeState{EdgeUpgradeStateAccepted, EdgeUpgradeStateClaimed, EdgeUpgradeStateInstalling} {
		result := Result{}
		if state == EdgeUpgradeStateInstalling {
			result.InstallerTransactionID = "txn-other"
		}
		if err := upgradeRuntime.emitStatus(context.Background(), accepted, state, result, ""); err != nil {
			t.Fatal(err)
		}
	}
	expireExecution(environment, fixture)
	if err := upgradeRuntime.processCommand(context.Background(), accepted); !errors.Is(err, ErrReplay) {
		t.Fatalf("different expired command result = %v, want %v", err, ErrReplay)
	}
	last, found, err := upgradeRuntime.store.LastStatus(context.Background(), other.execution.CommandID)
	if err != nil || !found || last.State != EdgeUpgradeStateInstalling || last.InstallerTransactionID != "txn-other" {
		t.Fatalf("different command received the completed result: (%+v, %t, %v)", last, found, err)
	}
	journal, err := os.ReadFile(filepath.Join(environment.root, "state", "transaction.json"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded, err := manager.fs.loadTransaction(); err != nil || loaded == nil || loaded.Digest != value.Digest ||
		!reflect.DeepEqual(loaded.Result, value.Result) || len(journal) == 0 {
		t.Fatalf("completed journal changed: (%+v, %v)", loaded, err)
	}
}

func TestCompletedJournalReplayReverifiesExpiredEnvelope(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*UpgradeRuntime, executionFixture)
		want   error
	}{
		{name: "control signature", change: func(upgradeRuntime *UpgradeRuntime, fixture executionFixture) {
			upgradeRuntime.options.ControlKeys = map[string]ed25519.PublicKey{fixture.envelope.ControlKeyID: fixture.edgePublic}
		}, want: ErrInvalidUpgradeExecutionControlSignature},
		{name: "edge signature", change: func(upgradeRuntime *UpgradeRuntime, fixture executionFixture) {
			upgradeRuntime.options.EdgeKeys = map[string]ed25519.PublicKey{fixture.envelope.EdgeKeyID: fixture.controlPublic}
		}, want: ErrInvalidUpgradeExecutionEdgeSignature},
		{name: "node", change: func(upgradeRuntime *UpgradeRuntime, _ executionFixture) {
			upgradeRuntime.options.ExpectedNodeID = "00000000-0000-4000-8000-000000000099"
		}, want: ErrUpgradeExecutionTargetMismatch},
		{name: "architecture", change: func(upgradeRuntime *UpgradeRuntime, _ executionFixture) {
			upgradeRuntime.options.ExpectedArchitecture = "arm64"
		}, want: ErrUpgradeExecutionTargetMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, environment, upgradeRuntime, _, _ := completedRuntimeWithoutTerminalStatus(t, false)
			manager := upgradeRuntime.manager.(*exitBeforeTerminalStatusManager).Manager
			manager.config.AgentVersion = fixture.execution.TargetVersion
			upgradeRuntime.manager = manager
			expireExecution(environment, fixture)
			test.change(upgradeRuntime, fixture)
			if err := upgradeRuntime.Recover(context.Background()); !errors.Is(err, test.want) {
				t.Fatalf("Recover() = %v, want %v", err, test.want)
			}
			last, found, err := upgradeRuntime.store.LastStatus(context.Background(), fixture.execution.CommandID)
			if err != nil || !found || last.State != EdgeUpgradeStateInstalling {
				t.Fatalf("refused envelope changed the result: (%+v, %t, %v)", last, found, err)
			}
		})
	}
}

func TestManagerDoesNotRelaxAgentRangeForIncompleteTransaction(t *testing.T) {
	fixture, environment, _ := newJournalOrderEnvironment(t)
	fixture.execution.Compatibility.MaxAgentVersion = fixture.execution.CurrentVersion
	resignExecutionFixture(t, &fixture)
	installer := &killedAfterActivateInstaller{newV2SandboxInstaller(environment.installer)}
	_, upgradeRuntime := newJournalOrderRuntime(t, environment, fixture, environment.root, installer)
	acceptAndAcknowledgeRuntimeCommand(t, upgradeRuntime, fixture)
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = upgradeRuntime.Recover(context.Background())
	}()
	<-killed
	manager := upgradeRuntime.manager.(*Manager)
	value, err := manager.fs.loadTransaction()
	if err != nil || value == nil || value.Phase == phaseDone {
		t.Fatalf("unfinished transaction = (%+v, %v)", value, err)
	}
	manager.config.AgentVersion = fixture.execution.TargetVersion
	if prepared, err := manager.prepare(context.Background(), value.Plan); !errors.Is(err, ErrIncompatible) || prepared.Complete {
		t.Fatalf("unfinished prepare() = (%+v, %v), want %v", prepared, err, ErrIncompatible)
	}
	if _, err := manager.processPrepared(context.Background(), value.Plan, value.InstallerTransactionID); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("unfinished processPrepared() = %v, want %v", err, ErrIncompatible)
	}
}
