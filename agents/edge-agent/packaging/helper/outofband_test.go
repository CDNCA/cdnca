package helper

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cdnca/cdnca/agents/edge-agent/packaging/helper/protocol"
)

// installOutOfBand replaces the installed release the way node-rerelease-upgrade.sh
// (upgrade.sh --native) does: the helper is not involved, its current.json and
// journals are left as they were.
func (fixture *serviceFixture) installOutOfBand(release serviceRelease) {
	fixture.t.Helper()
	if err := os.RemoveAll(filepath.Join(fixture.paths.ReleaseRoot, "versions", release.version)); err != nil {
		fixture.t.Fatal(err)
	}
	fixture.installRelease(release, true)
}

// A v3 prepare was left prepared when the agent state was set aside, then the node was
// upgraded out of band to a newer release. Current
// answered STATE_UNCERTAIN forever, so every console upgrade failed before it started.
func TestServiceCurrentAbandonsPreparedTransactionAfterOutOfBandUpgrade(t *testing.T) {
	fixture, _ := newRereleaseFixture(t)
	baseline := fixture.current()
	stale := fixture.prepareV3("txn-stale-prepared", 2, protocol.ActionUpgrade, fixture.release(3, "1.0.0"), baseline)
	if !stale.OK || stale.PreparedAck == nil {
		t.Fatalf("stale prepare = %#v", stale)
	}
	fixture.installOutOfBand(fixture.release(4, "1.0.0"))

	current := fixture.current()
	if current.SchemaVersion != 1 || current.ReleaseSequence != 4 || current.CurrentVersion != "1.0.0" || current.Status != "active" {
		t.Fatalf("current after out-of-band upgrade = %#v", current)
	}
	if again := fixture.current(); !sameReceipt(again, current) {
		t.Fatalf("current is not stable: %#v then %#v", current, again)
	}
	record, err := fixture.service.journals.Load("txn-stale-prepared")
	if err != nil || record.Phase != JournalAborted {
		t.Fatalf("stale prepared journal = (%+v, %v), want aborted", record, err)
	}
	if _, err := os.Lstat(filepath.Join(fixture.paths.StateDirectory, "transactions", "txn-stale-prepared")); !os.IsNotExist(err) {
		t.Fatalf("stale transaction directory still present: %v", err)
	}
	// The aborted execution stays a floor: it cannot be replayed.
	if replay := fixture.prepareV3("txn-replay", 2, protocol.ActionUpgrade, fixture.release(5, "1.0.0"), current); replay.OK ||
		replay.ErrorCode != protocol.ErrorTransactionConflict {
		t.Fatalf("replayed execution prepare = %#v", replay)
	}
	active := fixture.activateV3("txn-after-out-of-band", 5, protocol.ActionUpgrade, fixture.release(6, "1.0.0"), current)
	if active.ExecutionSequence != 5 || active.ReleaseSequence != 6 || installedSequence(t, fixture, "1.0.0") != 6 {
		t.Fatalf("console upgrade after out-of-band upgrade = %#v", active)
	}
}

// A prepared transaction whose previous release is still installed may belong to an
// agent between Prepare and MarkInstalling; Current keeps refusing to guess.
func TestServiceCurrentKeepsPreparedTransactionWhilePreviousIsInstalled(t *testing.T) {
	fixture, _ := newRereleaseFixture(t)
	baseline := fixture.current()
	prepared := fixture.prepareV3("txn-live-prepared", 2, protocol.ActionUpgrade, fixture.release(3, "1.0.0"), baseline)
	if !prepared.OK || prepared.PreparedAck == nil {
		t.Fatalf("prepare = %#v", prepared)
	}
	response := fixture.handle(protocol.Request{ProtocolVersion: protocol.Version, Operation: protocol.OperationCurrent}, nil)
	if response.OK || response.ErrorCode != protocol.ErrorStateUncertain {
		t.Fatalf("current with a live prepared transaction = %#v", response)
	}
	record, err := fixture.service.journals.Load("txn-live-prepared")
	if err != nil || record.Phase != JournalPrepared {
		t.Fatalf("live prepared journal = (%+v, %v)", record, err)
	}
}

// newOutOfBandV3Fixture rebuilds, at a smaller scale, the helper state of a node with an
// aborted v3 prepare, a v3 upgrade rolled back, two active v3 upgrades and, last, a
// v3 upgrade rolled back whose restored receipt is current.json (release 15,
// execution 23).
func newOutOfBandV3Fixture(t *testing.T) (*serviceFixture, protocol.Receipt) {
	t.Helper()
	fixture := newServiceFixture(t)
	baseline := fixture.current()
	aborted := fixture.prepareV3("txn-oob-aborted", 10, protocol.ActionUpgrade, fixture.release(5, "1.5.0"), baseline)
	if !aborted.OK || aborted.PreparedAck == nil {
		t.Fatalf("prepare to abort = %#v", aborted)
	}
	abort := fixture.abortPreparedRequest(*aborted.PreparedAck)
	abort.ProtocolVersion = protocol.JournalV3Version
	if response := fixture.handle(abort, nil); !response.OK {
		t.Fatalf("abort = %#v", response)
	}
	rollBack := func(transactionID string, release serviceRelease, active, previous protocol.Receipt) {
		t.Helper()
		response := fixture.handle(fixture.rollbackRequest(transactionID, release, active, previous), nil)
		if !response.OK || response.Receipt == nil || response.Receipt.Status != "rolled_back" {
			t.Fatalf("rollback %s = %#v", transactionID, response)
		}
	}
	early := fixture.release(12, "2.0.0")
	rollBack("txn-oob-rolled-back-early", early, fixture.activateV3("txn-oob-rolled-back-early", 20, protocol.ActionUpgrade, early, baseline), baseline)
	first := fixture.activateV3("txn-oob-active-1", 21, protocol.ActionUpgrade, fixture.release(13, "2.1.0"), fixture.current())
	second := fixture.activateV3("txn-oob-active-2", 22, protocol.ActionUpgrade, fixture.release(14, "2.2.0"), first)
	last := fixture.release(15, "2.3.0")
	rollBack("txn-oob-rolled-back", last, fixture.activateV3("txn-oob-rolled-back", 23, protocol.ActionUpgrade, last, second), second)
	current := fixture.current()
	if current.SchemaVersion != 2 || current.ExecutionSequence != 23 || current.ReleaseSequence != 15 || current.CurrentVersion != "2.2.0" {
		t.Fatalf("restored current before the out-of-band install = %#v", current)
	}
	return fixture, current
}

// A toolset refresh installed a newer verified release without the
// helper. Current answered STATE_UNCERTAIN and every console upgrade failed with
// INSTALLER_CURRENT_UNAVAILABLE. The helper now adopts it at the execution high water.
func TestServiceCurrentAdoptsNewerOutOfBandReleaseOverV3Journals(t *testing.T) {
	fixture, before := newOutOfBandV3Fixture(t)
	fixture.installOutOfBand(fixture.release(17, "2.3.0"))
	facts, err := InspectInstalled(fixture.paths, fixture.packagePublic, fixture.uid, fixture.gid)
	if err != nil {
		t.Fatal(err)
	}

	adopted := fixture.current()
	if adopted.SchemaVersion != 2 || adopted.ExecutionSequence != before.ExecutionSequence || adopted.ReleaseSequence != 17 ||
		adopted.CurrentVersion != "2.3.0" || adopted.PreviousVersion != before.CurrentVersion || adopted.Status != "active" ||
		adopted.ArtifactSHA256 != facts.OuterArtifactSHA256 {
		t.Fatalf("adopted current = %#v", adopted)
	}
	stored, manifestDigest, err := fixture.service.current.Load()
	if err != nil || !sameReceipt(stored, adopted) || manifestDigest != facts.ManifestSHA256 {
		t.Fatalf("persisted current = (%#v, %s, %v)", stored, manifestDigest, err)
	}
	// The rolled_back recovery does not overwrite it, before or after a restart.
	for _, service := range []*Service{fixture.service, fixture.newService()} {
		fixture.service = service
		if again := fixture.current(); !sameReceipt(again, adopted) {
			t.Fatalf("current is not stable: %#v then %#v", adopted, again)
		}
	}
	// The execution floor did not move back: a replayed execution is refused.
	if replay := fixture.prepareV3("txn-oob-replay", before.ExecutionSequence, protocol.ActionUpgrade, fixture.release(18, "2.4.0"), adopted); replay.OK ||
		replay.ErrorCode != protocol.ErrorTransactionConflict {
		t.Fatalf("replayed execution prepare = %#v", replay)
	}
	// The next console plan is numbered above the receipt (the agent's replay check)
	// and upgrades from the adopted release.
	next := fixture.activateV3("txn-oob-next", before.ExecutionSequence+1, protocol.ActionUpgrade, fixture.release(18, "2.4.0"), adopted)
	if next.PreviousVersion != "2.3.0" || installedSequence(t, fixture, "2.4.0") != 18 {
		t.Fatalf("console upgrade after adoption = %#v", next)
	}
	if current := fixture.current(); !sameReceipt(current, next) {
		t.Fatalf("current after the console upgrade = %#v, want %#v", current, next)
	}
}

// A release not strictly above every known one, or with packaging's accepted
// manifest ahead of it, or below a persisted current, is not adopted.
func TestServiceCurrentRefusesOutOfBandReleaseNotAboveV3Journals(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(*serviceFixture, protocol.Receipt)
	}{
		{"lower release", func(fixture *serviceFixture, _ protocol.Receipt) {
			fixture.installOutOfBand(fixture.release(14, "2.9.0"))
		}},
		{"same release other content", func(fixture *serviceFixture, _ protocol.Receipt) {
			fixture.installOutOfBand(fixture.release(15, "2.4.0"))
		}},
		{"accepted manifest ahead", func(fixture *serviceFixture, _ protocol.Receipt) {
			fixture.installOutOfBand(fixture.release(17, "2.3.0"))
			if err := os.WriteFile(fixture.paths.AcceptedManifest, fixture.release(18, "2.4.0").manifest, 0o600); err != nil {
				fixture.t.Fatal(err)
			}
		}},
		{"persisted current not below", func(fixture *serviceFixture, current protocol.Receipt) {
			fixture.installOutOfBand(fixture.release(17, "2.3.0"))
			_, manifestDigest, err := fixture.service.current.Load()
			if err != nil {
				fixture.t.Fatal(err)
			}
			current.ReleaseSequence = 17
			if SignReceipt(&current, KeyMaterial{KeyID: fixture.receiptKeyID, PrivateKey: fixture.receiptPrivate}) != nil ||
				fixture.service.current.Save(current, manifestDigest) != nil {
				fixture.t.Fatal("persist current")
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, current := newOutOfBandV3Fixture(t)
			test.setup(fixture, current)
			stored, _, err := fixture.service.current.Load()
			if err != nil {
				t.Fatal(err)
			}
			response := fixture.handle(protocol.Request{ProtocolVersion: protocol.Version, Operation: protocol.OperationCurrent}, nil)
			if response.OK || response.ErrorCode != protocol.ErrorStateUncertain {
				t.Fatalf("current = %#v, want STATE_UNCERTAIN", response)
			}
			if after, _, err := fixture.service.current.Load(); err != nil || !sameReceipt(after, stored) {
				t.Fatalf("refused current rewrote current.json: (%#v, %v)", after, err)
			}
		})
	}
}
