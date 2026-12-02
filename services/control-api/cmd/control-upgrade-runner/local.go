package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/controlplaneupgrade"
	"github.com/cdnca/cdnca/services/control-api/internal/entitlementguard"
)

// localUpgradeCommand is run by `install-control.sh upgrade --package`, with
// the service's environment file and the service stopped (it holds runner.lock):
//
//	control-upgrade-runner local-upgrade --archive <native-management.tar>
//
// The archive must be signed by a release key this installation trusts. The
// run is the licensing plan's run: backup, migrations, switch, health and
// automatic rollback. It prints each step and finally the receipt as JSON.
const localUpgradeCommand = "local-upgrade"

var errLocalUpgradeNotApplied = errors.New("control upgrade was not applied")

func runLocalUpgrade(ctx context.Context, arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet(localUpgradeCommand, flag.ContinueOnError)
	flags.SetOutput(output)
	archive := flags.String("archive", "", "signed native management release archive (absolute path)")
	if err := flags.Parse(arguments); err != nil || *archive == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: control-upgrade-runner %s --archive <native-management.tar>", localUpgradeCommand)
	}
	if controlplaneupgrade.Target(requiredEnv("CONTROL_UPGRADE_TARGET")) != controlplaneupgrade.TargetNativeStandalone {
		return fmt.Errorf("%s needs the native standalone runner environment", localUpgradeCommand)
	}
	installationID, err := readRequiredFile("CONTROL_UPGRADE_INSTALLATION_ID_FILE", 4096)
	if err != nil {
		return err
	}
	// The licensing trust only satisfies the runner constructor; a local run
	// never reads a licensing plan. The release keys below decide.
	trustedKeys, err := readRequiredBytes("CONTROL_UPGRADE_TRUST_FILE", 1<<20)
	if err != nil {
		return err
	}
	trust, err := entitlementguard.DecodeTrustedKeys(trustedKeys)
	if err != nil {
		return fmt.Errorf("load upgrade trust: %w", err)
	}
	store, err := controlplaneupgrade.NewFileStore(requiredEnv("CONTROL_UPGRADE_STATE_DIR"))
	if err != nil {
		return err
	}
	config, err := nativeStandaloneConfig(installationID)
	if err != nil {
		return err
	}
	if len(config.ArtifactPublicKeys) == 0 {
		return errors.New("no release signing key is installed (CDNCA_NATIVE_UPGRADE_ARTIFACT_TRUST_FILE)")
	}
	runner, err := controlplaneupgrade.NewNativeStandaloneRunner(config, trust, store, time.Now)
	if err != nil {
		return fmt.Errorf("open control upgrade runner: %w", err)
	}
	defer runner.Close()
	runner.ObserveRunLog(func(entry controlplaneupgrade.RunLogEntry) {
		fmt.Fprintln(output, formatLocalUpgradeEntry(entry))
	})
	receipt, runErr := runner.RunLocal(ctx, *archive)
	if status := requiredEnv("CDNCA_NATIVE_UPGRADE_STATUS_FILE"); status != "" {
		probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), nativeProbeTimeout)
		_ = runner.PublishStatus(probeCtx, status)
		cancel()
	}
	if receipt.ID != "" {
		encoded, _ := json.Marshal(receipt)
		fmt.Fprintf(output, "receipt %s\n", encoded)
	}
	if runErr != nil {
		return runErr
	}
	if receipt.Result != controlplaneupgrade.ResultApplied {
		return fmt.Errorf("%w: %s %s", errLocalUpgradeNotApplied, receipt.Result, receipt.ErrorCode)
	}
	return nil
}

func formatLocalUpgradeEntry(entry controlplaneupgrade.RunLogEntry) string {
	parts := []string{time.Unix(entry.At, 0).UTC().Format(time.RFC3339), entry.Level, entry.Event}
	for _, field := range []struct{ name, value string }{
		{"step", entry.Step}, {"version", entry.Version}, {"reason", entry.Reason}, {"error", entry.ErrorCode},
		{"unit", entry.Unit}, {"host", entry.Host},
	} {
		if field.value != "" {
			parts = append(parts, field.name+"="+field.value)
		}
	}
	if len(entry.Migrations) > 0 {
		parts = append(parts, "migrations="+strings.Join(entry.Migrations, ","))
	}
	if entry.HTTPStatus > 0 {
		parts = append(parts, fmt.Sprintf("http=%d", entry.HTTPStatus))
	}
	if entry.DurationMS > 0 {
		parts = append(parts, fmt.Sprintf("ms=%d", entry.DurationMS))
	}
	return strings.Join(parts, " ")
}
