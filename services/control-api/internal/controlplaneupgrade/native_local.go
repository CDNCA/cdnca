//go:build !windows

package controlplaneupgrade

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/google/uuid"
)

// ErrLocalPackageRejected means the supplied package is not a release signed
// by a key this installation trusts; nothing on the host was changed.
var ErrLocalPackageRejected = errors.New("control upgrade package rejected")

// LocalPackageArtifactID marks the target of a plan assembled from a package
// supplied on this host.
const LocalPackageArtifactID = "local-package"

// ObserveRunLog sends every run log entry of this runner to observe (called
// with the run log locked: it must not block or call back into the runner).
func (runner *NativeStandaloneRunner) ObserveRunLog(observe func(RunLogEntry)) {
	runner.runner.runLog.mu.Lock()
	defer runner.runner.runLog.mu.Unlock()
	runner.runner.runLog.observe = observe
}

// RunLocal upgrades to the signed release archive at filename without a
// licensing server: the archive must verify with the configured release keys,
// then the plan is assembled here and executed by the same steps as a
// licensing plan (backup, migrations, switch, health, rollback on failure).
// Rerunning the same archive after an interruption resumes that run.
func (runner *NativeStandaloneRunner) RunLocal(ctx context.Context, filename string) (Receipt, error) {
	if !runner.mu.TryLock() {
		return Receipt{}, ErrPlanInProgress
	}
	defer runner.mu.Unlock()
	executor := runner.executor
	if runner.closed.Load() || len(executor.config.ArtifactPublicKeys) == 0 || !filepath.IsAbs(filename) {
		return Receipt{}, ErrInvalidConfig
	}
	lock, err := openNativeLock(executor.config.LockPath, executor.owner, true)
	if err != nil {
		return Receipt{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return Receipt{}, ErrPlanInProgress
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	runner.busy.Store(true)
	defer runner.busy.Store(false)

	target, candidate, err := executor.importLocalArchive(filename)
	if err != nil {
		return Receipt{}, err
	}
	plan := Plan{ID: uuid.NewString(), BundleSHA256: target.Digest, InstallationID: executor.config.InstallationID,
		Component: "control-api", TargetVersion: candidate.Version, ProtocolVersion: executor.config.ProtocolVersion,
		Sequence: 1, Target: target}
	state, err := runner.runner.store.Load()
	if err != nil && !errors.Is(err, ErrStateNotFound) {
		return Receipt{}, err
	}
	resume := false
	if err == nil {
		// Keep the licensing sequence: a later licensing plan must not look stale.
		plan.Sequence = state.Sequence
		terminal := state.Phase == PhaseCompleted || state.Phase == PhaseRolledBack || state.Phase == PhaseFailed
		resume = !terminal && state.BundleSHA256 == target.Digest && digestPattern.MatchString(state.PreviousDigest)
	}
	var rollback Artifact
	var current NativeManifest
	if resume {
		plan.ID = state.PlanID
		rollback, current, err = executor.installed(state.PreviousDigest)
	} else {
		rollback, current, err = executor.current()
	}
	if err != nil {
		return Receipt{}, err
	}
	plan.CurrentVersion, plan.Rollback = current.Version, rollback
	plan.Target.Sequence, plan.Rollback.Sequence = plan.Sequence, plan.Sequence
	if !resume {
		// Refuse here, before any state is written, what the steps would refuse.
		executor.local = true
		reason := executor.lineageReason(current, candidate)
		executor.local = false
		if reason != "" {
			return Receipt{}, fmt.Errorf("%w: %s", ErrCandidateRejected, reason)
		}
	}
	executor.local = true
	defer func() { executor.local = false }()
	return runner.runner.RunLocal(ctx, plan)
}

// importLocalArchive copies the archive into artifacts/<sha256>.tar and
// verifies the copy (digest, layout, release signature). A rejected archive
// leaves nothing behind.
func (executor *nativeExecutor) importLocalArchive(filename string) (Artifact, NativeManifest, error) {
	directory := filepath.Join(executor.config.ReleaseRoot, "artifacts")
	source, err := os.OpenFile(filename, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Artifact{}, NativeManifest{}, fmt.Errorf("%w: %v", ErrLocalPackageRejected, err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1024 || info.Size() > nativeArchiveLimit {
		return Artifact{}, NativeManifest{}, fmt.Errorf("%w: not a release archive", ErrLocalPackageRejected)
	}
	copied, err := os.CreateTemp(directory, ".local-*.tar")
	if err != nil {
		return Artifact{}, NativeManifest{}, err
	}
	temporary := copied.Name()
	defer os.Remove(temporary)
	_, err = io.Copy(copied, io.LimitReader(source, nativeArchiveLimit+1))
	if err == nil {
		err = copied.Chmod(0o600)
	}
	if err == nil {
		err = copied.Sync()
	}
	if closeErr := copied.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Artifact{}, NativeManifest{}, err
	}
	digest, size, err := digestRegularFile(temporary, nativeArchiveLimit)
	if err != nil {
		return Artifact{}, NativeManifest{}, fmt.Errorf("%w: %v", ErrLocalPackageRejected, err)
	}
	version, err := nativeArchiveVersion(temporary)
	if err != nil {
		return Artifact{}, NativeManifest{}, fmt.Errorf("%w: %v", ErrLocalPackageRejected, err)
	}
	artifact := Artifact{ID: LocalPackageArtifactID, Version: version, Digest: digest, Size: size}
	manifest, err := ValidateSignedNativeReleaseArchive(temporary, artifact, executor.platform, executor.config.ArtifactPublicKeys)
	if err != nil {
		return Artifact{}, NativeManifest{}, fmt.Errorf("%w: %v", ErrLocalPackageRejected, err)
	}
	destination := filepath.Join(directory, digest+".tar")
	if _, err := os.Lstat(destination); err == nil {
		// Already imported (an interrupted run): Expand re-verifies that copy.
		return artifact, manifest, nil
	} else if !os.IsNotExist(err) {
		return Artifact{}, NativeManifest{}, err
	}
	if err := os.Rename(temporary, destination); err != nil {
		return Artifact{}, NativeManifest{}, err
	}
	return artifact, manifest, syncDirectory(directory)
}

// nativeArchiveVersion reads the version the archive's manifest claims; the
// signed validation that follows binds it.
func nativeArchiveVersion(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer file.Close()
	encoded, err := nativeArchiveMember(file, NativeManifestFilename, nativeManifestLimit)
	if err != nil {
		return "", err
	}
	var manifest NativeManifest
	if err := decodeNativeJSON(encoded, &manifest); err != nil || !nativeVersion(manifest.Version) {
		return "", ErrInvalidPlan
	}
	return manifest.Version, nil
}

func nativeArchiveMember(file io.Reader, name string, maximum int64) ([]byte, error) {
	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if err != nil {
			return nil, ErrInvalidPlan
		}
		if header.Name != name {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > maximum {
			return nil, ErrInvalidPlan
		}
		return io.ReadAll(io.LimitReader(reader, header.Size))
	}
}
