// clockupgradeprobe is used only by clock_sync_upgrade_e2e.sh. It drives the
// same Prepare/MarkInstalling/Activate helper calls as the production updater.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/updater"
)

func main() {
	if err := upgrade(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func upgrade() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: clockupgradeprobe PREPARED_BUNDLE_DIRECTORY")
	}
	root := os.Args[1]
	installer, err := updater.NewPackagingInstaller()
	if err != nil {
		return err
	}
	if root == "current" {
		receipt, err := installer.Current(ctx)
		if err != nil {
			return err
		}
		if receipt.CurrentVersion != "1.0.56" {
			return fmt.Errorf("unexpected current %s", receipt.CurrentVersion)
		}
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(root, "bundle.json"))
	if err != nil {
		return err
	}
	var facts struct {
		Version         string `json:"version"`
		ReleaseSequence uint64 `json:"release_sequence"`
		BundleFile      string `json:"bundle_file"`
		SHA256          string `json:"sha256"`
		Size            int64  `json:"size"`
	}
	if err := json.Unmarshal(raw, &facts); err != nil {
		return err
	}
	artifact, err := os.Open(filepath.Join(root, facts.BundleFile))
	if err != nil {
		return err
	}
	defer artifact.Close()
	current, err := installer.Current(ctx)
	if err != nil {
		return err
	}
	if current.CurrentVersion != "1.0.55" || facts.Version != "1.0.56" {
		return fmt.Errorf("unexpected upgrade %s -> %s", current.CurrentVersion, facts.Version)
	}
	ack, err := installer.Prepare(ctx, updater.InstallRequest{
		InstallerTransactionID: "clock-sync-upgrade", ExecutionSequence: 10, Action: updater.ActionUpgrade,
		ReleaseSequence: facts.ReleaseSequence, CurrentVersion: current.CurrentVersion, TargetVersion: facts.Version,
		Platform: "linux", Architecture: runtime.GOARCH, ArtifactSHA256: facts.SHA256, ArtifactSize: facts.Size,
		StagedPath: artifact.Name(), Artifact: artifact, CurrentReceipt: current,
	})
	if err != nil {
		return err
	}
	if _, err = installer.MarkInstalling(ctx, ack); err != nil {
		return err
	}
	receipt, err := installer.Activate(ctx, ack)
	if err != nil {
		return err
	}
	if receipt.CurrentVersion != "1.0.56" {
		return fmt.Errorf("unexpected receipt %s", receipt.CurrentVersion)
	}
	fmt.Println("production helper activation: 1.0.55 -> 1.0.56 PASS")
	return nil
}
