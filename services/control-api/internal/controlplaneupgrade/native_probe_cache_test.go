//go:build !windows

package controlplaneupgrade

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// newNativeScaleFixture builds a current release of production size: about
// 230MB of files (two large ELF binaries plus 3000 small assets) and the
// matching tar. Inspection hashes the real staged binaries like /proc/<pid>/exe.
func newNativeScaleFixture(t *testing.T) (*nativeFixture, string) {
	t.Helper()
	random := rand.New(rand.NewChaCha8([32]byte{7}))
	block := func(size int) []byte {
		value := make([]byte, size)
		for index := 0; index+8 <= size; index += 8 {
			v := random.Uint64()
			for shift := 0; shift < 8; shift++ {
				value[index+shift] = byte(v >> (8 * shift))
			}
		}
		return value
	}
	fixture := newNativeFixtureWith(t, func(index int, files map[string][]byte) {
		if index != 0 {
			return
		}
		files["bin/control-api"] = append(files["bin/control-api"], block(100<<20)...)
		files["bin/agent-gateway"] = append(files["bin/agent-gateway"], block(50<<20)...)
		files["bin/control-upgrade-runner"] = block(20 << 20)
		for item := 0; item < 3000; item++ {
			files[fmt.Sprintf("static/web/assets/d%02d/f%04d.js", item%30, item)] = block(20 << 10)
		}
	})
	executable := filepath.Join(filepath.Dir(fixture.runner.executor.config.ReleaseRoot), "runner-exe")
	content, err := os.ReadFile(filepath.Join(fixture.runner.executor.config.ReleaseRoot, "current", "bin/control-upgrade-runner"))
	if err != nil {
		t.Fatal(err)
	}
	mustWriteMode(t, executable, content, 0o755)
	return fixture, executable
}

// TestNativeProbeCostAtProductionScale times each Probe stage on a release of
// production size. Opt-in: CDNCA_NATIVE_PROBE_SCALE=1.
func TestNativeProbeCostAtProductionScale(t *testing.T) {
	if os.Getenv("CDNCA_NATIVE_PROBE_SCALE") != "1" {
		t.Skip("set CDNCA_NATIVE_PROBE_SCALE=1 to time Probe on a production-size release")
	}
	fixture, executable := newNativeScaleFixture(t)
	executor := fixture.runner.executor
	current := filepath.Join(executor.config.ReleaseRoot, "current")
	exe := map[int]string{os.Getpid(): executable, 601: filepath.Join(current, "bin/control-api"), 602: filepath.Join(current, "bin/agent-gateway")}
	// Same digest path as inspectNativeServiceProcessWith on /proc/<pid>/exe.
	executor.inspect = func(pid int) (nativeProcess, error) {
		file, err := os.Open(exe[pid])
		if err != nil {
			return nativeProcess{}, err
		}
		defer file.Close()
		digest, _, err := executor.digests.digest(file, nativeArchiveLimit, "")
		return nativeProcess{startID: fmt.Sprintf("boot:%d", pid), digest: digest}, err
	}
	time.Sleep(executor.digests.settle + 100*time.Millisecond)
	timed := func(name string, run func() error) {
		started := time.Now()
		err := run()
		t.Logf("%-22s %8.1fms err=%v", name, float64(time.Since(started).Microseconds())/1000, err)
	}
	for round := 0; round < 3; round++ {
		t.Logf("round %d", round)
		timed("inspect(runner exe)", func() error { _, err := executor.inspect(os.Getpid()); return err })
		var manifest NativeManifest
		artifact := fixture.old
		timed("  tar(uncached ref)", func() error {
			_, err := validateNativeReleaseArchive(filepath.Join(executor.config.ReleaseRoot, "artifacts", artifact.Digest+".tar"),
				artifact, executor.platform, executor.config.ArtifactPublicKeys)
			return err
		})
		timed("  verifyDirectory", func() error {
			return executor.verifyDirectory(executor.release(artifact), fixture.manifests[artifact.Digest])
		})
		timed("current()", func() error { var err error; _, manifest, err = executor.current(); return err })
		timed("verifySourceTree", func() error { return executor.verifySourceTree(t.Context(), manifest.Source) })
		timed("verifyServices", func() error { return executor.verifyServices(t.Context(), manifest) })
		timed("checkHTTP", func() error { return executor.checkHTTP(t.Context(), manifest) })
		timed("Probe", func() error {
			status, err := fixture.runner.Probe(t.Context())
			if err == nil && !status.Ready {
				err = fmt.Errorf("not ready: %s", status.Reason)
			}
			return err
		})
	}
}

// probeReads runs one Probe and returns whether it was ready and how many
// uncached verifications it needed.
func probeReads(t *testing.T, fixture *nativeFixture) (bool, int64) {
	t.Helper()
	before := fixture.runner.executor.digests.reads.Load()
	status, err := fixture.runner.Probe(t.Context())
	ready := err == nil && status.Ready
	if !ready && err == nil {
		t.Fatalf("probe not ready without error: %+v", status)
	}
	return ready, fixture.runner.executor.digests.reads.Load() - before
}

// rewriteKeepingTimes replaces content in place and restores the old mtime,
// as a careless or hostile edit might; only ctime still moves.
func rewriteKeepingTimes(t *testing.T, path string, content []byte) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
}

// nativeTestSettle exceeds any filesystem timestamp tick (Linux ctime follows
// the coarse clock, a few milliseconds): with no window a rewrite in the same
// tick keeps the identity, which is exactly what the window guards against.
const nativeTestSettle = 50 * time.Millisecond

func newCachedNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	fixture := newNativeFixture(t)
	fixture.runner.executor.digests.settle = nativeTestSettle
	time.Sleep(2 * nativeTestSettle)
	if ready, reads := probeReads(t, fixture); !ready || reads == 0 {
		t.Fatalf("first probe must verify in full: ready=%v reads=%d", ready, reads)
	}
	if ready, reads := probeReads(t, fixture); !ready || reads != 0 {
		t.Fatalf("unchanged release must be reused: ready=%v reads=%d", ready, reads)
	}
	return fixture
}

func TestNativeProbeCacheDetectsSameMTimeContentChange(t *testing.T) {
	fixture := newCachedNativeFixture(t)
	path := filepath.Join(fixture.runner.executor.config.ReleaseRoot, "current", "static/web/assets/old-hash.js")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), original...)
	tampered[0] ^= 1
	rewriteKeepingTimes(t, path, tampered)
	// A failed verdict is never remembered: every probe re-reads and refuses.
	for attempt := 0; attempt < 2; attempt++ {
		status, err := fixture.runner.Probe(t.Context())
		if err == nil || status.Ready || status.Reason != NativeReasonCurrentReleaseUnverified {
			t.Fatalf("tampered release accepted (attempt %d): %+v %v", attempt, status, err)
		}
	}
	reads := fixture.runner.executor.digests.reads.Load()
	if _, err := fixture.runner.Probe(t.Context()); err == nil || fixture.runner.executor.digests.reads.Load() == reads {
		t.Fatal("failed verification was cached")
	}
	rewriteKeepingTimes(t, path, original)
	if ready, reads := probeReads(t, fixture); !ready || reads == 0 {
		t.Fatalf("restored release: ready=%v reads=%d", ready, reads)
	}
}

func TestNativeProbeCacheDetectsReplacedFileAndArchive(t *testing.T) {
	fixture := newCachedNativeFixture(t)
	release := filepath.Join(fixture.runner.executor.config.ReleaseRoot, "current")
	path := filepath.Join(release, "bin/control-api")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	replace := func(content []byte) {
		temporary := path + ".new"
		mustWriteMode(t, temporary, content, 0o755)
		if err := os.Chtimes(temporary, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temporary, path); err != nil {
			t.Fatal(err)
		}
	}
	// A new inode with identical content and times is verified again.
	replace(original)
	if ready, reads := probeReads(t, fixture); !ready || reads == 0 {
		t.Fatalf("replaced identical file: ready=%v reads=%d", ready, reads)
	}
	tampered := append([]byte(nil), original...)
	tampered[len(tampered)-1] ^= 1
	replace(tampered)
	if ready, _ := probeReads(t, fixture); ready {
		t.Fatal("replaced binary accepted")
	}
	replace(original)
	if ready, _ := probeReads(t, fixture); !ready {
		t.Fatal("restored binary refused")
	}
	archive := filepath.Join(fixture.runner.executor.config.ReleaseRoot, "artifacts", fixture.old.Digest+".tar")
	encoded, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	tamperedArchive := append([]byte(nil), encoded...)
	tamperedArchive[len(tamperedArchive)-1] ^= 1
	rewriteKeepingTimes(t, archive, tamperedArchive)
	if ready, _ := probeReads(t, fixture); ready {
		t.Fatal("tampered archive accepted")
	}
	rewriteKeepingTimes(t, archive, encoded)
	if ready, _ := probeReads(t, fixture); !ready {
		t.Fatal("restored archive refused")
	}
}

func TestNativeProbeCacheDetectsAddedAndRemovedFiles(t *testing.T) {
	fixture := newCachedNativeFixture(t)
	release := filepath.Join(fixture.runner.executor.config.ReleaseRoot, "current")
	extra := filepath.Join(release, "static/web/assets/extra.js")
	mustWriteMode(t, extra, []byte("extra"), 0o644)
	if ready, _ := probeReads(t, fixture); ready {
		t.Fatal("file outside the manifest accepted")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if ready, _ := probeReads(t, fixture); !ready {
		t.Fatal("release refused after removing the extra file")
	}
	worker := filepath.Join(release, "bin/license-worker")
	content, err := os.ReadFile(worker)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(worker); err != nil {
		t.Fatal(err)
	}
	if ready, _ := probeReads(t, fixture); ready {
		t.Fatal("release missing a manifest file accepted")
	}
	mustWriteMode(t, worker, content, 0o755)
	if ready, _ := probeReads(t, fixture); !ready {
		t.Fatal("restored release refused")
	}
}

func TestNativeProbeCacheRechecksChangedSourceTree(t *testing.T) {
	fixture := newCachedNativeFixture(t)
	git := fixture.runner.executor.config.SourceGitDirectory
	mustWriteMode(t, filepath.Join(git, "description"), []byte("changed\n"), 0o644)
	if ready, reads := probeReads(t, fixture); !ready || reads != 1 {
		t.Fatalf("changed Git directory must re-run only the source check: ready=%v reads=%d", ready, reads)
	}
	objects := filepath.Join(git, "objects")
	if err := os.Rename(objects, objects+".moved"); err != nil {
		t.Fatal(err)
	}
	if ready, _ := probeReads(t, fixture); ready {
		t.Fatal("source tree without objects accepted")
	}
	if err := os.Rename(objects+".moved", objects); err != nil {
		t.Fatal(err)
	}
	if ready, _ := probeReads(t, fixture); !ready {
		t.Fatal("restored source tree refused")
	}
}

func TestNativeProbeCacheSkipsUnsettledFiles(t *testing.T) {
	fixture := newNativeFixture(t)
	fixture.runner.executor.digests.settle = time.Hour
	for attempt := 0; attempt < 2; attempt++ {
		if ready, reads := probeReads(t, fixture); !ready || reads == 0 {
			t.Fatalf("recently changed files must not be remembered: ready=%v reads=%d", ready, reads)
		}
	}
}

func TestNativeProbeCacheConcurrentProbes(t *testing.T) {
	fixture := newNativeFixture(t)
	fixture.runner.executor.digests.settle = nativeTestSettle
	time.Sleep(2 * nativeTestSettle)
	errs := make(chan error, 32)
	for worker := 0; worker < 8; worker++ {
		go func() {
			for attempt := 0; attempt < 4; attempt++ {
				status, err := fixture.runner.Probe(t.Context())
				if err == nil && !status.Ready {
					err = fmt.Errorf("not ready: %s", status.Reason)
				}
				errs <- err
			}
		}()
	}
	for range 32 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if ready, reads := probeReads(t, fixture); !ready || reads != 0 {
		t.Fatalf("after concurrent probes: ready=%v reads=%d", ready, reads)
	}
}

func TestNativeDigestCacheExecutableIdentity(t *testing.T) {
	cache := newNativeDigestCache()
	cache.settle = nativeTestSettle
	path := filepath.Join(t.TempDir(), "exe")
	mustWriteMode(t, path, []byte("binary-one"), 0o755)
	time.Sleep(2 * nativeTestSettle)
	digestOf := func() string {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		digest, _, err := cache.digest(file, 1<<20, "")
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	if digestOf() != digestBytes([]byte("binary-one")) || digestOf() != digestBytes([]byte("binary-one")) || cache.reads.Load() != 1 {
		t.Fatalf("executable digest not reused: reads=%d", cache.reads.Load())
	}
	rewriteKeepingTimes(t, path, []byte("binary-two"))
	if digestOf() != digestBytes([]byte("binary-two")) {
		t.Fatal("same-mtime rewrite served a stale digest")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mustWriteMode(t, path, []byte("binary-one"), 0o755)
	if digestOf() != digestBytes([]byte("binary-one")) {
		t.Fatal("replaced executable served a stale digest")
	}
}

func TestNativeProcessEvidenceReusesExecutableDigest(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires a Linux root process for actual /proc evidence")
	}
	cache := newNativeDigestCache()
	cache.settle = nativeTestSettle
	time.Sleep(2 * nativeTestSettle) // the test binary may be freshly linked
	first, err := inspectNativeServiceProcessWith(os.Getpid(), cache)
	if err != nil {
		t.Fatal(err)
	}
	second, err := inspectNativeServiceProcessWith(os.Getpid(), cache)
	plain, plainErr := inspectNativeServiceProcess(os.Getpid())
	if err != nil || plainErr != nil || second != first || plain != first || cache.reads.Load() != 1 {
		t.Fatalf("cached /proc evidence: %+v %+v %+v reads=%d %v %v", first, second, plain, cache.reads.Load(), err, plainErr)
	}
}
