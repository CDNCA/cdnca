package nativebackup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupWaitsForRelease(t *testing.T) {
	for _, mode := range []string{"scheduled", "manual", "expired manual"} {
		t.Run(mode, func(t *testing.T) {
			rig := newRig(t)
			agent := rig.agent(nil)
			settings := DefaultSettings()
			var submitted Run
			var err error
			if mode == "scheduled" {
				settings.Schedule.Enabled, settings.Schedule.Hour = true, rig.clock.Hour()
				err = SaveSettings(agent.Layout, settings)
			} else {
				submitted, err = SubmitRequest(agent.Layout, Request{Kind: RequestBackup}, rig.now())
			}
			if err != nil {
				t.Fatal(err)
			}
			unlock, err := LockRelease(agent.Layout)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			var blocked error
			for range 12 {
				blocked = errors.Join(blocked, agent.Tick(t.Context()))
				rig.clock = rig.clock.Add(5 * time.Minute)
			}
			unlock()
			runs, err := ListRuns(agent.Layout, 20)
			t.Logf("12 busy ticks: %s, runs=%d, service operations=%d", time.Since(start), len(runs), len(rig.systemd.calls))
			if err != nil || blocked != nil || len(rig.systemd.calls) != 0 {
				t.Fatalf("busy lock must defer without running: %v %v", err, blocked)
			}
			if entries, err := os.ReadDir(requestsDirectory(agent.Layout)); err != nil || len(entries) != 0 {
				t.Fatalf("systemd DirectoryNotEmpty would immediately retrigger: %v %v", entries, err)
			}
			if mode == "scheduled" {
				if slot, err := agent.dueSlot(settings); err != nil || slot.IsZero() || len(runs) != 0 {
					t.Fatalf("consumed a blocked slot: slot=%v err=%v runs=%v", slot, err, runs)
				}
			} else if len(runs) != 1 || runs[0].ID != submitted.ID || runs[0].State != RunQueued || runs[0].StartedAt != nil {
				t.Fatalf("lost or started queued request: %v", runs)
			}
			if mode == "expired manual" {
				rig.clock = rig.clock.Add(6 * time.Hour)
				if err := agent.Tick(t.Context()); err == nil {
					t.Fatal("expired queued request was not reported")
				}
			}
			for range 2 {
				if err := agent.Tick(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			runs, err = ListRuns(agent.Layout, 20)
			if err != nil || len(runs) != 1 || (mode != "scheduled" && runs[0].ID != submitted.ID) {
				t.Fatalf("expected exactly one run with original identity: %v %v", runs, err)
			}
			if mode == "expired manual" {
				if runs[0].State != RunFailed || runs[0].StartedAt != nil || len(rig.systemd.calls) != 0 {
					t.Fatalf("expired request started: %v", runs)
				}
			} else if runs[0].State != RunSucceeded || runs[0].Reason != mode || runs[0].BackupID == "" {
				t.Fatalf("deferred backup did not succeed: %v", runs)
			}
		})
	}
}

func TestManualBackupRejectsReplay(t *testing.T) {
	rig := newRig(t)
	agent := rig.agent(nil)
	run, err := SubmitRequest(agent.Layout, Request{Kind: RequestBackup}, rig.now())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(requestsDirectory(agent.Layout), run.ID+".json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := len(rig.systemd.calls)
	if err := writeExclusive(path, body); err != nil {
		t.Fatal(err)
	}
	if err := agent.Tick(t.Context()); err == nil || len(rig.systemd.calls) != calls || fileExists(path) {
		t.Fatalf("completed backup accepted a duplicate request: %v", err)
	}
	finished, err := ReadRun(agent.Layout, run.ID)
	if err != nil || finished.State != RunSucceeded {
		t.Fatalf("duplicate overwrote terminal run: %+v %v", finished, err)
	}
}

func TestBackupClaimRunsUnderReleaseLock(t *testing.T) {
	rig := newRig(t)
	agent := rig.agent(nil)
	if err := ensurePrivateDirectory(runsDirectory(agent.Layout)); err != nil {
		t.Fatal(err)
	}
	run := Run{ID: newRunID(rig.now()), Kind: RequestBackup, Reason: "scheduled", State: RunQueued}
	refused := errors.New("cannot persist the slot")
	err := agent.runBackup(t.Context(), DefaultSettings(), &run, func() error {
		if unlock, err := LockRelease(agent.Layout); !errors.Is(err, ErrBusy) {
			if unlock != nil {
				unlock()
			}
			t.Fatalf("slot claimed outside the release lock: %v", err)
		}
		return refused
	})
	if !errors.Is(err, refused) || len(rig.systemd.calls) != 0 || run.State != RunFailed {
		t.Fatalf("failed claim entered capture: %v %+v", err, run)
	}
	unlock, err := LockRelease(agent.Layout)
	if err != nil {
		t.Fatalf("release lock leaked: %v", err)
	}
	unlock()
}

func TestBackupClaimFailures(t *testing.T) {
	for _, cause := range []string{"schedule write", "corrupt schedule", "busy during capture"} {
		t.Run(cause, func(t *testing.T) {
			rig := newRig(t)
			agent := rig.agent(nil)
			settings := DefaultSettings()
			settings.Schedule.Enabled, settings.Schedule.Hour = true, rig.clock.Hour()
			if err := SaveSettings(agent.Layout, settings); err != nil {
				t.Fatal(err)
			}
			if cause == "schedule write" {
				if err := os.MkdirAll(agent.schedulePath(), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if cause == "corrupt schedule" {
				if err := ensurePrivateDirectory(agent.Layout.Path(AgentRoot)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(agent.schedulePath(), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				agent.Backuper.Facts = func(context.Context, *Host) (ControlFacts, error) { return ControlFacts{}, ErrBusy }
			}
			if err := agent.Tick(t.Context()); err == nil {
				t.Fatal("expected failure")
			}
			if cause != "busy during capture" {
				if len(rig.systemd.calls) != 0 {
					t.Fatal("backup started without a persisted slot")
				}
				if err := os.Remove(agent.schedulePath()); err != nil {
					t.Fatal(err)
				}
			}
			if err := agent.Tick(t.Context()); err != nil {
				t.Fatal(err)
			}
			runs, err := ListRuns(agent.Layout, 20)
			if err != nil || len(runs) != 1 || (cause != "busy during capture" && runs[0].State != RunSucceeded) ||
				(cause == "busy during capture" && runs[0].State != RunFailed) {
				t.Fatalf("unexpected retry or missing recovery: %v %v", runs, err)
			}
		})
	}
}
