package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenReleaseDirectoriesOpensDirectoriesStagedUnderUmask0077(t *testing.T) {
	release := filepath.Join(t.TempDir(), "releases", strings.Repeat("a", 64))
	for _, dir := range []string{"bin", "static/web/assets", "docs"} {
		if err := os.MkdirAll(filepath.Join(release, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{release, filepath.Join(release, "static"), filepath.Join(release, "static/web"),
		filepath.Join(release, "static/web/assets"), filepath.Join(release, "bin"), filepath.Join(release, "docs")} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(release, 0o755); err != nil { // the runner chmods the stage root itself
		t.Fatal(err)
	}
	keep := filepath.Join(release, "docs", "private")
	if err := os.Mkdir(keep, 0o750); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(release, "static/web/index.html")
	if err := os.WriteFile(index, []byte("<html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(release, "bin", "control-api")
	if err := os.WriteFile(executable, nil, 0o755); err != nil {
		t.Fatal(err)
	}

	changed, err := openReleaseDirectories(executable)
	if err != nil || changed != 5 {
		t.Fatalf("changed=%d err=%v, want 5 directories", changed, err)
	}
	for _, dir := range []string{"static", "static/web", "static/web/assets", "bin", "docs"} {
		if mode := stat(t, filepath.Join(release, dir)); mode != 0o755 {
			t.Errorf("%s mode %o, want 755", dir, mode)
		}
	}
	if mode := stat(t, keep); mode != 0o750 {
		t.Errorf("non-0700 directory changed to %o", mode)
	}
	if mode := stat(t, index); mode != 0o600 {
		t.Errorf("file mode changed to %o", mode)
	}
}

func TestOpenReleaseDirectoriesLeavesOtherLayoutsAlone(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "build", "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "build"), 0o700); err != nil {
		t.Fatal(err)
	}
	changed, err := openReleaseDirectories(filepath.Join(dir, "control-api"))
	if err != nil || changed != 0 {
		t.Fatalf("changed=%d err=%v, want nothing outside releases/<digest>/bin", changed, err)
	}
	if mode := stat(t, filepath.Join(root, "build")); mode != 0o700 {
		t.Fatalf("mode %o changed", mode)
	}
}

func stat(t *testing.T, name string) os.FileMode {
	t.Helper()
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}
