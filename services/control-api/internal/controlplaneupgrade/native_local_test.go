//go:build !windows

package controlplaneupgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var nativeLocalTestKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x37}, ed25519.SeedSize))

// nativeLocalPackage builds a signed archive outside the release root from
// base's manifest and files after edit, as an operator would upload it.
func nativeLocalPackage(t *testing.T, fixture *nativeFixture, base Artifact, key ed25519.PrivateKey,
	edit func(manifest *NativeManifest, files map[string][]byte)) (string, Artifact) {
	t.Helper()
	manifest := fixture.manifests[base.Digest]
	files := make(map[string][]byte)
	for name, content := range fixture.contents[base.Digest] {
		files[name] = content
	}
	manifest.Source = NativeSource{Commit: strings.Repeat("d", 40), Tree: strings.Repeat("e", 40)}
	manifest.BuiltAt = "2026-12-03T01:00:00Z"
	files["bin/control-api"] = append(append([]byte(nil), files["bin/control-api"]...), []byte("-rebuilt")...)
	if edit != nil {
		edit(&manifest, files)
	}
	manifest.Schema, manifest.KeyID = NativeManifestSignedSchema, "release-test"
	manifest.Files = nativeFilesForTest(files)
	raw, _ := json.Marshal(manifest)
	signature := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(NativeManifestSignedSchema+"\n"), raw...))))
	built, artifact := nativeSignedReleaseArchiveFixture(t, raw, signature, 0o644, files)
	filename := filepath.Join(t.TempDir(), "native-management.tar")
	encoded, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	// The fake service manager and health server look releases up by digest.
	fixture.manifests[artifact.Digest], fixture.contents[artifact.Digest] = manifest, files
	return filename, artifact
}

func nativeArtifactNames(t *testing.T, fixture *nativeFixture) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(fixture.runner.executor.config.ReleaseRoot, "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestNativeLocalUpgradeRejectsPackageNotSignedByTrustedKey(t *testing.T) {
	fixture := newNativeSignedFixture(t)
	before := nativeArtifactNames(t, fixture)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x52}, ed25519.SeedSize))
	filename, _ := nativeLocalPackage(t, fixture, fixture.old, other, nil)
	receipt, err := fixture.runner.RunLocal(t.Context(), filename)
	if !errors.Is(err, ErrLocalPackageRejected) || receipt.ID != "" {
		t.Fatalf("untrusted package: %+v %v", receipt, err)
	}
	if after := nativeArtifactNames(t, fixture); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("rejected package left files: %v -> %v", before, after)
	}
	if _, err := fixture.runner.runner.store.Load(); !errors.Is(err, ErrStateNotFound) {
		t.Fatalf("rejected package wrote state: %v", err)
	}
	if current, _, err := fixture.runner.executor.current(); err != nil || current.Digest != fixture.old.Digest {
		t.Fatalf("current release changed: %+v %v", current, err)
	}
	if fixture.commands.restarts != 0 {
		t.Fatalf("rejected package restarted services %d times", fixture.commands.restarts)
	}
}

func TestNativeLocalUpgradeSameVersionNewerBuild(t *testing.T) {
	fixture := newNativeSignedFixture(t)
	var printed []string
	fixture.runner.ObserveRunLog(func(entry RunLogEntry) { printed = append(printed, entry.Event) })
	// Same version, another commit, built later; the previous console asset is
	// gone (community packages do not carry old assets forward).
	filename, target := nativeLocalPackage(t, fixture, fixture.old, nativeLocalTestKey, func(manifest *NativeManifest, files map[string][]byte) {
		delete(files, "static/web/assets/old-hash.js")
		files["static/web/assets/new-hash.js"] = []byte("window.rebuilt = true;")
		files["static/web/index.html"] = []byte("<html>1.4.0 rebuilt</html>")
	})
	receipt, err := fixture.runner.RunLocal(t.Context(), filename)
	if err != nil || receipt.Result != ResultApplied || receipt.CurrentVersion != "1.4.0" || receipt.TargetVersion != "1.4.0" ||
		receipt.Sequence != 1 || receipt.BundleSHA256 != target.Digest {
		t.Fatalf("same version newer build: %+v %v", receipt, err)
	}
	fixture.assertLinks(t, target.Digest, fixture.old.Digest)
	if status, err := fixture.runner.Probe(t.Context()); err != nil || !status.Ready || status.CurrentArtifactSHA256 != target.Digest {
		t.Fatalf("probe after local upgrade: %+v %v", status, err)
	}
	if len(printed) == 0 || printed[len(printed)-1] != "run_completed" {
		t.Fatalf("run log not observed: %v", printed)
	}
	// Running the installed package again, or an older build of it, is refused
	// before anything changes.
	if _, err := fixture.runner.RunLocal(t.Context(), filename); !errors.Is(err, ErrCandidateRejected) ||
		!strings.Contains(err.Error(), "same_source_commit") {
		t.Fatalf("same package again: %v", err)
	}
	for name, edit := range map[string]func(*NativeManifest, map[string][]byte){
		"build_not_newer": func(manifest *NativeManifest, _ map[string][]byte) {
			manifest.Source.Commit, manifest.BuiltAt = strings.Repeat("f", 40), "2026-12-02T01:00:00Z"
		},
		"version_older": func(manifest *NativeManifest, _ map[string][]byte) {
			manifest.Source.Commit, manifest.Version = strings.Repeat("f", 40), "1.3.9"
		},
		"migrations_not_append_only": func(manifest *NativeManifest, files map[string][]byte) {
			manifest.Source.Commit = strings.Repeat("f", 40)
			files["migrations/001.up.sql"] = []byte("SELECT 'changed';")
		},
	} {
		older, _ := nativeLocalPackage(t, fixture, target, nativeLocalTestKey, func(manifest *NativeManifest, files map[string][]byte) {
			manifest.BuiltAt = "2026-12-04T01:00:00Z"
			edit(manifest, files)
		})
		if _, err := fixture.runner.RunLocal(t.Context(), older); !errors.Is(err, ErrCandidateRejected) || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	fixture.assertLinks(t, target.Digest, fixture.old.Digest)
}

func TestNativeLocalUpgradeKeepsLicensingSequence(t *testing.T) {
	fixture := newNativeSignedFixture(t)
	applied, err := fixture.runner.Run(t.Context(), fixture.bundle)
	if err != nil || applied.Result != ResultApplied {
		t.Fatalf("licensing plan: %+v %v", applied, err)
	}
	filename, target := nativeLocalPackage(t, fixture, fixture.next, nativeLocalTestKey, nil)
	receipt, err := fixture.runner.RunLocal(t.Context(), filename)
	if err != nil || receipt.Result != ResultApplied || receipt.Sequence != applied.Sequence {
		t.Fatalf("local after licensing plan: %+v %v", receipt, err)
	}
	fixture.assertLinks(t, target.Digest, fixture.next.Digest)
}

func TestNativeLocalUpgradeMigrationFailureRollsBack(t *testing.T) {
	fixture := newNativeSignedFixtureWith(t, func(_ int, files map[string][]byte) { nativeMigrationFiles(files, 1, 2, 3) })
	database := &nativeFakeDatabase{head: 3, target: 5, marker: "original", size: 1 << 20, failAt: 5}
	executor := fixture.runner.executor
	executor.database = database
	executor.controlDSN = func(context.Context) (string, error) {
		return "postgres://cdnca:secret@127.0.0.1:5432/cdnca?sslmode=disable", nil
	}
	executor.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	filename, target := nativeLocalPackage(t, fixture, fixture.old, nativeLocalTestKey, func(manifest *NativeManifest, files map[string][]byte) {
		manifest.Version = "1.6.0"
		files["bin/control-api"] = nativeELF("1.6.0control")
		nativeMigrationFiles(files, 4, 5)
	})
	receipt, err := fixture.runner.RunLocal(t.Context(), filename)
	if !errors.Is(err, ErrRolledBack) || receipt.Result != ResultRolledBack || receipt.ErrorCode != "database_migration_failed" {
		t.Fatalf("migration failure: %+v %v", receipt, err)
	}
	if database.head != 3 || database.marker != "original" || database.restore != 1 {
		t.Fatalf("database not restored: %+v", database)
	}
	if receipt.Migration == nil || !receipt.Migration.Restored || strings.Join(receipt.Migration.Applied, ",") != "004_step_4,005_step_5" {
		t.Fatalf("receipt migration: %+v", receipt.Migration)
	}
	if current, _, err := fixture.runner.executor.current(); err != nil || current.Digest != fixture.old.Digest {
		t.Fatalf("not rolled back to the old release: %+v %v", current, err)
	}
	// The same package may be tried again once the cause is fixed.
	database.failAt = 0
	retried, err := fixture.runner.RunLocal(t.Context(), filename)
	if err != nil || retried.Result != ResultApplied || retried.PlanID == receipt.PlanID {
		t.Fatalf("retry after rollback: %+v %v", retried, err)
	}
	fixture.assertLinks(t, target.Digest, fixture.old.Digest)
	if database.head != 5 {
		t.Fatalf("retry did not migrate: %+v", database)
	}
}

// The relaxed lineage belongs to RunLocal only: a licensing plan for the same
// package (same version, built later, previous assets dropped, no
// previous_commit link) is still refused by the console upgrade rules.
func TestNativeLicensingPlanKeepsStrictLineage(t *testing.T) {
	fixture := newNativeSignedFixture(t)
	_, target := nativeLocalPackage(t, fixture, fixture.old, nativeLocalTestKey, func(_ *NativeManifest, files map[string][]byte) {
		delete(files, "static/web/assets/old-hash.js")
	})
	manifest := fixture.manifests[target.Digest]
	if reason := nativeLineageReason(fixture.manifests[fixture.old.Digest], manifest); reason != "version_not_newer" {
		t.Fatalf("strict lineage reason: %q", reason)
	}
	if reason := nativeLocalLineageReason(fixture.manifests[fixture.old.Digest], manifest); reason != "" {
		t.Fatalf("local lineage reason: %q", reason)
	}
	// Expand and Preflight of a licensing plan call candidateLineage with
	// local unset; only RunLocal sets it, and resets it afterwards.
	executor := fixture.runner.executor
	if err := executor.candidateLineage(fixture.manifests[fixture.old.Digest], manifest); !errors.Is(err, ErrCandidateRejected) {
		t.Fatalf("licensing lineage accepted the local package: %v", err)
	}
	filename, _ := nativeLocalPackage(t, fixture, fixture.old, nativeLocalTestKey, func(_ *NativeManifest, files map[string][]byte) {
		delete(files, "static/web/assets/old-hash.js")
	})
	if receipt, err := fixture.runner.RunLocal(t.Context(), filename); err != nil || receipt.Result != ResultApplied || executor.local {
		t.Fatalf("local run: %+v %v local=%v", receipt, err, executor.local)
	}
	if err := executor.candidateLineage(fixture.manifests[fixture.old.Digest], manifest); !errors.Is(err, ErrCandidateRejected) {
		t.Fatalf("local lineage leaked into licensing plans: %v", err)
	}
}
