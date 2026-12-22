package nodesshinstall

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type exitStatus int

func (status exitStatus) Error() string   { return fmt.Sprintf("exit %d", int(status)) }
func (status exitStatus) ExitStatus() int { return int(status) }

// Exit 3 with the installer's last "install-state: <state>" is an installed
// node that does not serve yet (waiting for its first ticket, installation
// banned, or ticket expired), each shown on its own, not install_failed.
func TestInstalledNotServing(t *testing.T) {
	for _, test := range []struct {
		name  string
		err   error
		state string
		want  string
	}{
		{"exit 3 pending initialization", exitStatus(3), "installed_pending_initialization", ResultPendingInitialization},
		{"exit 1 with pending initialization line", exitStatus(1), "installed_pending_initialization", ""},
		{"exit 3 pending ticket", exitStatus(3), "installed_pending_ticket", ResultPendingTicket},
		{"wrapped exit 3", fmt.Errorf("run: %w", exitStatus(3)), "installed_pending_ticket", ResultPendingTicket},
		{"exit 3 banned", exitStatus(3), "installed_banned", ResultBanned},
		{"exit 3 ticket expired", exitStatus(3), "installed_ticket_expired", ResultTicketExpired},
		{"exit 3 resume failed", exitStatus(3), "installed_resume_failed", ResultResumeFailed},
		{"exit 3 serving line", exitStatus(3), "serving", ""},
		{"exit 3 unknown state", exitStatus(3), "installed_other", ""},
		{"exit 3 without state line", exitStatus(3), "", ""},
		{"exit 1 with banned line", exitStatus(1), "installed_banned", ""},
		{"exit 1 with pending line", exitStatus(1), "installed_pending_ticket", ""},
		{"network error", errors.New("dial tcp: refused"), "installed_ticket_expired", ""},
	} {
		if got := installedNotServing(test.err, test.state); got != test.want {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
	if ResultBanned != "installed_banned" || ResultTicketExpired != "installed_ticket_expired" || ResultResumeFailed != "installed_resume_failed" ||
		ResultPendingInitialization != "installed_pending_initialization" {
		t.Fatalf("result codes drifted from install-node.sh: %q %q %q", ResultBanned, ResultTicketExpired, ResultPendingInitialization)
	}
	// The SSH session returns *ssh.ExitError (ExitStatus via Waitmsg).
	var real error = &ssh.ExitError{}
	var exit interface{ ExitStatus() int }
	if !errors.As(real, &exit) {
		t.Fatal("*ssh.ExitError does not expose ExitStatus")
	}
	if installStatePrefix != "[cdnca-edge] install-state: " {
		t.Fatalf("installStatePrefix = %q", installStatePrefix)
	}
}

func TestSafeInstallerProgress(t *testing.T) {
	tests := []struct {
		name, input, want string
	}{
		{"stage", "[cdnca-edge] ✗ [4/8] Download and verify the node package failed; PRIVATE_MARKER", "[cdnca-edge] event: stage:4"},
		{"existing CDNCA path", "[cdnca-edge] error: first install refused: existing path /var/lib/cdnca-edge-agent", "[cdnca-edge] event: existing_cdnca"},
		{"other path", "[cdnca-edge] error: first install refused: existing path /usr/local/openresty", "[cdnca-edge] event: existing_path"},
		{"CDNCA-like path outside known roots", "[cdnca-edge] error: first install refused: existing path /tmp/my-cdnca-backup", "[cdnca-edge] event: existing_path"},
		{"ports passed", "[cdnca-edge]   [PASS] Ports: free", ""},
		{"ports skipped", "[cdnca-edge]   [通过] 端口占用：续装：跳过", ""},
		{"preflight failed", "[cdnca-edge]   [FAIL] Memory: PRIVATE_MARKER", "[cdnca-edge] event: preflight_failed"},
		{"unknown marker", "[cdnca-edge] event: PRIVATE_MARKER", ""},
		{"structured port", "[cdnca-edge] [NODE_CONFLICT_PORT] 端口占用 80 PRIVATE_MARKER", "[cdnca-edge] event: port_conflict"},
		{"structured unit", "[cdnca-edge] [NODE_CONFLICT_CDNCA_UNIT] service PRIVATE_MARKER", "[cdnca-edge] event: existing_cdnca"},
		{"structured path", "[cdnca-edge] [NODE_CONFLICT_CDNCA_PATH] path PRIVATE_MARKER", "[cdnca-edge] event: existing_cdnca"},
		{"structured foreign unit", "[cdnca-edge] [NODE_CONFLICT_OTHER_UNIT] service PRIVATE_MARKER", "[cdnca-edge] event: third_party_service"},
		{"structured foreign path", "[cdnca-edge] [NODE_CONFLICT_OTHER_PATH] path PRIVATE_MARKER", "[cdnca-edge] event: existing_path"},
		{"structured unknown", "[cdnca-edge] [NODE_CONFLICT_UNKNOWN_UNIT] service PRIVATE_MARKER", "[cdnca-edge] event: unknown_service"},
		{"legacy port", "[cdnca-edge]   port in use 443 PRIVATE_MARKER", "[cdnca-edge] event: port_conflict"},
		{"legacy service", "[cdnca-edge]   服务 [归属：非 CDNCA] PRIVATE_MARKER", "[cdnca-edge] event: third_party_service"},
		{"legacy path", "[cdnca-edge]   path [owner: CDNCA] PRIVATE_MARKER", "[cdnca-edge] event: existing_cdnca"},
		{"nginx service", "[cdnca-edge] error: first install refused: existing service nginx.service", "[cdnca-edge] event: nginx_service"},
		{"CDNCA service", "[cdnca-edge] error: first install refused: existing service cdnca-edge-agent.service", "[cdnca-edge] event: existing_cdnca"},
		{"port conflict", "[cdnca-edge]   [不通过] 端口占用：已被占用：443/tcp by PRIVATE_MARKER", "[cdnca-edge] event: port_conflict"},
		{"unsupported system", "[cdnca-edge]   [FAIL] Operating system: Ubuntu 26.04: unsupported distribution ubuntu 26.04", "[cdnca-edge] event: unsupported_os"},
		{"download failure", "[cdnca-edge] error: unable to download a valid native node release", "[cdnca-edge] event: download_failed"},
		{"unknown error is reduced to a static event", "[cdnca-edge] error: PRIVATE_MARKER password=hunter2", "[cdnca-edge] event: install_failed"},
		{"unknown non-error output", "[cdnca-edge] PRIVATE_MARKER password=hunter2", ""},
		{"untrusted prefix", "installer output: password=hunter2", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := safeInstallerProgress(test.input); got != test.want || safeInstallerProgress(got) != got {
				t.Fatalf("safeInstallerProgress() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSanitizedInstallStatePreservesExitContract(t *testing.T) {
	for _, state := range []string{ResultPendingInitialization, ResultPendingTicket, ResultBanned, ResultTicketExpired, ResultResumeFailed, "serving"} {
		line := safeInstallerProgress(installStatePrefix + state)
		if line != installStatePrefix+state || installedNotServing(exitStatus(3), strings.TrimPrefix(line, installStatePrefix)) != installedNotServing(exitStatus(3), state) {
			t.Errorf("lost state %q: %q", state, line)
		}
	}
	if safeInstallerProgress(installStatePrefix+"installed_banned PRIVATE_MARKER") != "" {
		t.Fatal("unrecognized installer state escaped the allowlist")
	}
}

type legacyJobRow []string

func (lines legacyJobRow) Scan(dest ...any) error {
	*dest[11].(*[]string) = lines
	return nil
}

func TestScanJobReducesLegacyOutputBeforeServing(t *testing.T) {
	job, err := scanJob(legacyJobRow{"[cdnca-edge] warning: PRIVATE_MARKER", "[cdnca-edge] [4/8] PRIVATE_MARKER", "[cdnca-edge] event: stage:4", "[cdnca-edge]   [PASS] Ports: free", "[cdnca-edge] event: download_failed", "[cdnca-edge] event: PRIVATE_MARKER"})
	if err != nil || strings.Join(job.Progress, "|") != "[cdnca-edge] event: stage:4|[cdnca-edge] event: download_failed" {
		t.Fatal("legacy progress was not reduced to safe events")
	}
}
