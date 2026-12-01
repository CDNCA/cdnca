package main

import (
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/config"
	"github.com/cdnca/cdnca/services/control-api/internal/nodedownloads"
)

// The /downloads node package sync is on by default and
// reports why it is off; bad settings stop control-api.
func TestNodeDownloadsRuntimeSettings(t *testing.T) {
	for _, tc := range []struct {
		sync, interval, source, license, version string
		reason                                   string
		fails                                    bool
	}{
		{sync: "false", license: "https://auth.example", version: "1.0.35", reason: "switched_off"},
		{license: "", version: "1.0.35", reason: "no_release_server"},
		// This test host has no native /var/lib/cdnca-control/downloads.
		{license: "https://auth.example", version: "1.0.35", reason: "no_native_downloads"},
		{source: "https://www.cdnca.com/downloads/ce", version: "1.0.35", reason: "no_native_downloads"},
		{sync: "yes", fails: true},
		{interval: "1m", fails: true},
		{interval: "25h", fails: true},
	} {
		t.Setenv(nodeDownloadsSyncEnv, tc.sync)
		t.Setenv(nodeDownloadsIntervalEnv, tc.interval)
		t.Setenv(nodeDownloadsSourceEnv, tc.source)
		syncer, off, err := nodeDownloadsRuntime(tc.license, tc.version)
		if tc.fails {
			if err == nil {
				t.Errorf("%+v accepted", tc)
			}
			continue
		}
		if err != nil || syncer != nil || off != nodedownloads.DisabledStatus(tc.reason) {
			t.Errorf("%+v: syncer=%v off=%+v err=%v", tc, syncer != nil, off, err)
		}
	}
}

// After a native upgrade CONTROL_VERSION still names the installed version;
// the mirror must follow the running build or it waits forever for a
// management upgrade that already happened (1.0.35 env on 1.0.37 consoles).
func TestNodeDownloadsControlVersionFollowsRunningNativeBuild(t *testing.T) {
	t.Setenv("CDNCA_NATIVE_UPGRADE_ENABLED", "true")
	t.Setenv("CDNCA_NATIVE_UPGRADE_STATUS_FILE", "/run/cdnca-upgrade/status.json")
	t.Setenv("CDNCA_NATIVE_UPGRADE_STATE_FILE", "/run/cdnca-upgrade/status.json.state.json")
	t.Setenv("CDNCA_NATIVE_UPGRADE_MAINTENANCE_FILE", "/run/cdnca-upgrade/maintenance.json")
	t.Setenv("CONTROL_UPGRADE_PLAN_WRITER_ENABLED", "false")
	t.Setenv(controlUpgradePlanEnabledEnv, "true")
	t.Setenv(controlUpgradePlanTokenFileEnv, "/etc/cdnca-upgrade/plan-source-token")
	t.Setenv("CONTROL_UPGRADE_PROTOCOL_VERSION", "2")
	t.Setenv("CONTROL_UPGRADE_EXPECTED_REPLICAS", "")
	t.Setenv("CONTROL_UPGRADE_QUORUM", "")
	original := controlVersion
	t.Cleanup(func() { controlVersion = original })
	controlVersion = "1.0.37"
	if got, err := nodeDownloadsControlVersion(config.Config{ControlVersion: "1.0.35"}); err != nil || got != "1.0.37" {
		t.Fatalf("native: got %q err=%v, want the running 1.0.37", got, err)
	}
	t.Setenv("CDNCA_NATIVE_UPGRADE_ENABLED", "false")
	if got, err := nodeDownloadsControlVersion(config.Config{ControlVersion: "1.0.35"}); err != nil || got != "1.0.35" {
		t.Fatalf("not native: got %q err=%v, want CONTROL_VERSION", got, err)
	}
	if got, err := nodeDownloadsControlVersion(config.Config{}); err != nil || got != "1.0.37" {
		t.Fatalf("no CONTROL_VERSION: got %q err=%v, want the compiled version", got, err)
	}
}
