package nativebackup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Native upgrades switch current/ and never rewrite control.env (pinned by
// runtime-receipt.json), so CONTROL_VERSION lags the active release. The
// facts must follow the active release instead of refusing the backup.
func TestNativeFactsFollowsActiveReleaseAfterNativeUpgrade(t *testing.T) {
	layout := Layout{Root: t.TempDir()}
	write := func(path, content string) {
		t.Helper()
		full := layout.Path(path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(ConfigDirectory+"/control.env", "CONTROL_VERSION=1.0.35\nCONTROL_INSTALLATION_ID=11111111-1111-4111-8111-111111111111\n")
	write(NativeRoot+"/current/release.manifest.json", `{"version":"1.0.38","source":{"commit":"abc123"}}`)
	facts, err := NativeFacts(context.Background(), &Host{Layout: layout})
	if err != nil {
		t.Fatalf("NativeFacts after native upgrade: %v", err)
	}
	if facts.Version != "1.0.38" || facts.SourceCommit != "abc123" || facts.InstallationID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("facts = %+v", facts)
	}
}
