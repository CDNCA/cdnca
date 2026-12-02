package main

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
)

var nativeReleaseDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// healReleaseDirectoryModes: the native upgrade runner of 1.0.37 and earlier stages a release under its
// systemd UMask=0077, so every directory of a release it expands is 0700 and the console web server (nginx,
// nobody) cannot read current/static/web: the upgrade's console check fails and the runner rolls back.
// serve runs as root from releases/<digest>/bin/control-api right after the switch, before that check
// gives up, so it opens the directories of its own release (0700 -> 0755). Only directories that are
// exactly 0700 change; files keep the modes their signed manifest gives them.
func healReleaseDirectoryModes() {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	changed, err := openReleaseDirectories(executable)
	if err != nil {
		slog.Warn("cannot open the release directories for the console web server", "error", err)
	}
	if changed > 0 {
		slog.Info("opened release directories staged under umask 0077", "directories", changed)
	}
}

// openReleaseDirectories chmods the 0700 directories of the release holding executable
// (<root>/releases/<digest>/bin/control-api) to 0755. Any other layout is left alone.
func openReleaseDirectories(executable string) (int, error) {
	bin := filepath.Dir(executable)
	release := filepath.Dir(bin)
	if filepath.Base(bin) != "bin" || !nativeReleaseDigest.MatchString(filepath.Base(release)) ||
		filepath.Base(filepath.Dir(release)) != "releases" {
		return 0, nil
	}
	changed := 0
	err := filepath.WalkDir(release, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0o700 {
			return nil
		}
		if err := os.Chmod(name, 0o755); err != nil {
			return err
		}
		changed++
		return nil
	})
	return changed, err
}
