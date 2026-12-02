package controlplaneupgradehttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/controlplaneupgrade"
)

func nativeCurrentRelease(t *testing.T, handler *NativeHandler) NativeCurrentRelease {
	t.Helper()
	response := httptest.NewRecorder()
	handler.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, nativePlanPath, nil))
	var body NativePlanStatus
	decodeBody(t, response, &body)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	return body.CurrentRelease
}

// The status names the running version's latest change: installed, switched
// outside the console (hot update), or applied by the console's own upgrade.
func TestNativeStatusReportsTheCurrentReleaseChange(t *testing.T) {
	handler, _, request, _ := nativeFixture(t)
	if release := nativeCurrentRelease(t, handler); release.Version != "1.4.0" || release.Method != "" || release.ChangedAt != nil {
		t.Fatalf("without a release root: %+v", release)
	}
	root := t.TempDir()
	handler.config.ReleaseRoot = root
	for _, name := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(root, "releases", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "releases", "a", "release.manifest.json"), []byte(`{"version":"1.3.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "releases", "b"), filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	release := nativeCurrentRelease(t, handler)
	if release.Method != "installed" || release.ChangedAt == nil || release.PreviousVersion != "" {
		t.Fatalf("installed: %+v", release)
	}
	if err := os.Symlink(filepath.Join(root, "releases", "a"), filepath.Join(root, "previous")); err != nil {
		t.Fatal(err)
	}
	link, err := os.Lstat(filepath.Join(root, "current"))
	if err != nil {
		t.Fatal(err)
	}
	switched := link.ModTime()
	release = nativeCurrentRelease(t, handler)
	if release.Method != "outside_console" || release.ChangedAt == nil || !release.ChangedAt.Equal(switched) || release.PreviousVersion != "1.3.0" {
		t.Fatalf("outside the console: %+v", release)
	}

	// The console's applied upgrade to the running version is named with its receipt.
	publication, err := handler.Publish(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	handler.config.CurrentVersion = publication.TargetVersion
	handler.readStatus = func(string, string, time.Time) (controlplaneupgrade.NativeStandaloneStatus, error) {
		return controlplaneupgrade.NativeStandaloneStatus{}, controlplaneupgrade.ErrCorruptState
	}
	handler.readState = func(string) (controlplaneupgrade.State, error) {
		return controlplaneupgrade.State{Schema: controlplaneupgrade.StateSchema, PlanID: publication.PlanID,
			BundleSHA256: publication.BundleSHA256, Sequence: publication.ReleaseSequence, Phase: controlplaneupgrade.PhaseCompleted,
			Receipt: &controlplaneupgrade.Receipt{ID: "execution-1", PlanID: publication.PlanID, BundleSHA256: publication.BundleSHA256,
				Sequence: publication.ReleaseSequence, Target: controlplaneupgrade.TargetNativeStandalone,
				CurrentVersion: publication.CurrentVersion, TargetVersion: publication.TargetVersion,
				Result: controlplaneupgrade.ResultApplied, CompletedAt: 1_800_000_020}}, nil
	}
	release = nativeCurrentRelease(t, handler)
	if release.Method != "console_upgrade" || release.ChangedAt == nil || release.ChangedAt.Unix() != 1_800_000_020 ||
		release.PreviousVersion != publication.CurrentVersion || release.Version != publication.TargetVersion {
		t.Fatalf("console upgrade: %+v", release)
	}
}

// Without a run log of the current publication the last captured service logs are still shown.
func TestNativeRunLogShowsTheLastServiceLogsWithoutACurrentRun(t *testing.T) {
	handler, _, _, _ := nativeFixture(t)
	handler.readRunLog = func(string) (controlplaneupgrade.RunLog, error) {
		return controlplaneupgrade.RunLog{Schema: controlplaneupgrade.RunLogSchema, PlanID: "older-plan", Sequence: 1,
			Programs: []controlplaneupgrade.RunLogProgram{{Unit: "cdnca-control-api.service", CapturedAt: 1_799_000_000,
				Trigger: "run_completed", Lines: []string{"started"}}}}, nil
	}
	response := httptest.NewRecorder()
	handler.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, nativeRunLogPath, nil))
	var body NativeRunLogStatus
	decodeBody(t, response, &body)
	if body.State != "unavailable" || body.RunLog != nil || len(body.Programs) != 1 || body.Programs[0].Lines[0] != "started" {
		t.Fatalf("run log without a current run: %s", response.Body.String())
	}
}
