package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestClockSyncSubmitsOnlyFixedHostCommandWithCleanEnvironment(t *testing.T) {
	t.Setenv("PATH", "/tmp/attacker")
	t.Setenv("CDNCA_CLOCK_COMMAND", "/tmp/attacker")
	calls := 0
	err := requestClockSync(context.Background(), func(path string) error {
		if path != "/usr/libexec/cdnca-edge-agent/install.sh" && path != "/usr/libexec/cdnca-edge-agent/lib.sh" {
			t.Fatalf("unexpected script %q", path)
		}
		return nil
	}, func(command *exec.Cmd) error {
		calls++
		want := []string{"/usr/bin/systemd-run", "--quiet", "--collect", "--no-block", "--unit=cdnca-node-clock-sync", "-p", "Type=oneshot", "-p", "TimeoutStartSec=90", "/usr/libexec/cdnca-edge-agent/install.sh", "--configure-clock-sync"}
		if !reflect.DeepEqual(command.Args, want) || command.Path != want[0] || command.Dir != "/" {
			t.Fatalf("unsafe command: path=%q args=%v dir=%q", command.Path, command.Args, command.Dir)
		}
		if !reflect.DeepEqual(command.Env, []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}) {
			t.Fatalf("unexpected environment %v", command.Env)
		}
		if command.Stdin != nil || command.ExtraFiles != nil {
			t.Fatal("command inherited caller descriptors")
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("clock sync = %v; calls %d", err, calls)
	}
}

func TestClockSyncDoesNotRunForUnsafeScriptsAndKeepsExecutionFailure(t *testing.T) {
	want := errors.New("unsafe")
	called := false
	err := requestClockSync(context.Background(), func(string) error { return want }, func(*exec.Cmd) error { called = true; return nil })
	if !errors.Is(err, want) || called {
		t.Fatalf("unsafe path: err %v; called %v", err, called)
	}
	err = requestClockSync(context.Background(), func(string) error { return nil }, func(*exec.Cmd) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("submission failure lost: %v", err)
	}
}

func TestClockScriptPolicyRejectsWritableAndSymlinkedPaths(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "install.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0555); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Lstat(path)
	owner := info.Sys().(*syscall.Stat_t).Uid
	if err := validateClockScriptTree(path, root, owner); err != nil {
		t.Fatalf("safe script rejected: %v", err)
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if err := validateClockScriptTree(path, root, owner); err == nil {
		t.Fatal("writable script accepted")
	}
	link := filepath.Join(root, "link.sh")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := validateClockScriptTree(link, root, owner); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(path, 0555); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(root, "hardlink.sh")); err != nil {
		t.Fatal(err)
	}
	if err := validateClockScriptTree(path, root, owner); err == nil {
		t.Fatal("hardlinked script accepted")
	}
}

func TestHelperClockInitializationDoesNotWidenSandboxOrRestartAgent(t *testing.T) {
	data, err := os.ReadFile("../../../systemd/cdnca-edge-agent-helper.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"ProtectClock=yes", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"} {
		if !strings.Contains(string(data), required) {
			t.Fatalf("helper sandbox lost %q", required)
		}
	}
}
