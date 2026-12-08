package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// The signed toolset is installed before a new helper starts. Submit the fixed
// host operation through systemd; the helper keeps ProtectClock/PrivateNetwork.
// No network or clock operation, Agent restart, or waiting for NTP happens here.
func configureHostClock(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := requestClockSync(ctx, func(path string) error {
		return validateClockScriptTree(path, "/", 0)
	}, func(command *exec.Cmd) error { return command.Run() }); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "CLOCK_SYNC_SUBMIT_FAILED: run install-node.sh repair-clock on the host")
	}
}

func requestClockSync(ctx context.Context, validate func(string) error, run func(*exec.Cmd) error) error {
	const script = "/usr/libexec/cdnca-edge-agent/install.sh"
	for _, path := range []string{script, "/usr/libexec/cdnca-edge-agent/lib.sh"} {
		if err := validate(path); err != nil {
			return err
		}
	}
	command := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--no-block",
		"--unit=cdnca-node-clock-sync", "-p", "Type=oneshot", "-p", "TimeoutStartSec=90", script, "--configure-clock-sync")
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}
	return run(command)
}

func validateClockScriptTree(path, root string, uid uint32) error {
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uid || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe clock configuration script")
		}
		if current == path && (!info.Mode().IsRegular() || info.Mode().Perm() != 0555 || owner.Nlink != 1) ||
			current != path && !info.IsDir() {
			return fmt.Errorf("unsafe clock configuration script")
		}
		if current == root {
			return nil
		}
		if current == "/" {
			return fmt.Errorf("clock script outside expected root")
		}
	}
}
