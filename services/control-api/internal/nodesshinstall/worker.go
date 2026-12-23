package nodesshinstall

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/node"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// progressPrefix marks install-node.sh's own log lines; nothing else of the
// remote output is kept (it could echo anything the shell printed).
const progressPrefix = "[cdnca-edge] "

const eventPrefix = progressPrefix + "event: "

var installerStageLine = regexp.MustCompile(`^(?:[✓✗!] )?\[([1-8])/8\] `)

// Reduce even old, free-form progress to fixed diagnostic events. The same
// allowlist applies to both persistence and API reads (including old jobs).
func safeInstallerProgress(line string) string {
	line = strings.TrimSpace(line)
	body, ok := strings.CutPrefix(line, progressPrefix)
	if !ok {
		return ""
	}
	body = strings.TrimSpace(body)
	if event, ok := strings.CutPrefix(body, "event: "); ok {
		switch event {
		case "stage:1", "stage:2", "stage:3", "stage:4", "stage:5", "stage:6", "stage:7", "stage:8",
			"downloading", "installed", "existing_cdnca", "existing_path", "nginx_service", "third_party_service", "unknown_service",
			"port_conflict", "unsupported_os", "preflight_failed", "download_failed", "package_rejected", "install_failed",
			"permission_denied", "ssh_disconnected", "script_download_failed":
			return eventPrefix + event
		}
		return ""
	}
	if state, ok := strings.CutPrefix(line, installStatePrefix); ok {
		switch state {
		case "serving", ResultPendingInitialization, ResultPendingTicket, ResultBanned, ResultTicketExpired, ResultResumeFailed:
			return line
		}
		return ""
	}
	if stage := installerStageLine.FindStringSubmatch(body); stage != nil {
		return eventPrefix + "stage:" + stage[1]
	}
	if strings.HasPrefix(body, "[不通过] ") || strings.HasPrefix(body, "[FAIL] ") {
		_, item, _ := strings.Cut(body, "] ")
		switch {
		case strings.HasPrefix(item, "端口占用："), strings.HasPrefix(item, "Ports: "):
			return eventPrefix + "port_conflict"
		case strings.HasPrefix(item, "操作系统：") && strings.Contains(item, "未适配的发行版"),
			strings.HasPrefix(item, "Operating system: ") && strings.Contains(item, "unsupported distribution"):
			return eventPrefix + "unsupported_os"
		default:
			return eventPrefix + "preflight_failed"
		}
	}
	switch {
	case body == "downloading signed native node release", body == "downloading":
		return eventPrefix + "downloading"
	case body == "edge-agent installed and enrolled":
		return eventPrefix + "installed"
	case strings.HasPrefix(body, "[NODE_CONFLICT_PORT] "), strings.HasPrefix(body, "端口占用 "), strings.HasPrefix(body, "port in use "):
		return eventPrefix + "port_conflict"
	case strings.HasPrefix(body, "[NODE_CONFLICT_CDNCA_UNIT] "), strings.HasPrefix(body, "[NODE_CONFLICT_CDNCA_PATH] "),
		strings.HasPrefix(body, "服务 [归属：CDNCA] "), strings.HasPrefix(body, "service [owner: CDNCA] "),
		strings.HasPrefix(body, "路径 [归属：CDNCA] "), strings.HasPrefix(body, "path [owner: CDNCA] "):
		return eventPrefix + "existing_cdnca"
	case strings.HasPrefix(body, "[NODE_CONFLICT_UNKNOWN_UNIT] "):
		return eventPrefix + "unknown_service"
	case strings.HasPrefix(body, "[NODE_CONFLICT_OTHER_UNIT] "), strings.HasPrefix(body, "服务 [归属：非 CDNCA] "), strings.HasPrefix(body, "service [owner: not CDNCA] "):
		return eventPrefix + "third_party_service"
	case strings.HasPrefix(body, "[NODE_CONFLICT_OTHER_PATH] "), strings.HasPrefix(body, "路径 [归属：非 CDNCA] "), strings.HasPrefix(body, "path [owner: not CDNCA] "):
		return eventPrefix + "existing_path"
	}
	reason, ok := strings.CutPrefix(body, "error: ")
	if !ok {
		return ""
	}
	switch {
	case strings.HasPrefix(reason, "first install refused: existing path "):
		path := strings.TrimPrefix(reason, "first install refused: existing path ")
		for _, root := range []string{"/etc/cdnca", "/etc/cdnca-edge-agent", "/opt/cdnca", "/opt/cdnca-node",
			"/usr/lib/cdnca-edge-agent", "/usr/local/bin/cdnca", "/usr/local/share/cdnca", "/usr/sbin/cdnca",
			"/var/lib/cdnca-edge", "/var/lib/cdnca-edge-agent",
			"/var/lib/cdnca-edge-agent-backups", "/var/lib/cdnca-edge-agent-helper", "/var/lib/cdnca-edge-agent-packaging",
			"/var/lib/cdnca-node-monitoring", "/var/lib/site-runtime", "/var/log/cdnca-edge-agent"} {
			if path == root || strings.HasPrefix(path, root+"/") {
				return eventPrefix + "existing_cdnca"
			}
		}
		return eventPrefix + "existing_path"
	case strings.HasPrefix(reason, "first install refused: existing service cdnca-"):
		return eventPrefix + "existing_cdnca"
	case reason == "first install refused: existing service nginx.service":
		return eventPrefix + "nginx_service"
	case strings.HasPrefix(reason, "first install refused: existing service "):
		return eventPrefix + "third_party_service"
	case reason == "unable to download a valid native node release", strings.HasPrefix(reason, "cannot download the Ed25519 tool matching this installer"):
		return eventPrefix + "download_failed"
	case strings.HasPrefix(reason, "native node signature or package validation failed"):
		return eventPrefix + "package_rejected"
	}
	return eventPrefix + "install_failed"
}

// installStatePrefix / installerFirstTicketExitCode: install-node.sh
// wait_first_ticket ("[cdnca-edge] install-state: <state>", exit 3).
const (
	installStatePrefix           = progressPrefix + "install-state: "
	installerFirstTicketExitCode = 3
)

// Run claims pending jobs until ctx ends, at most `concurrency` at once.
func (service *Service) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var running sync.WaitGroup
	defer running.Wait()
	slots := make(chan struct{}, concurrency)
	for {
		service.dispatch(ctx, slots, &running)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// dispatch starts jobs while a slot is free and a job is pending.
func (service *Service) dispatch(ctx context.Context, slots chan struct{}, running *sync.WaitGroup) {
	for {
		select {
		case slots <- struct{}{}:
		default:
			return
		}
		job, ok, err := service.claim(ctx)
		if err != nil || !ok {
			<-slots
			if err != nil && ctx.Err() == nil {
				service.logger.Warn("node SSH install claim failed", "error", err)
			}
			return
		}
		running.Add(1)
		go func(job claimed) {
			defer running.Done()
			defer func() { <-slots }()
			service.execute(ctx, job, installTimeout)
		}(job)
	}
}

// RunOnce claims and runs every pending job (tests).
func (service *Service) RunOnce(ctx context.Context) error {
	for {
		job, ok, err := service.claim(ctx)
		if err != nil || !ok {
			return err
		}
		service.execute(ctx, job, installTimeout)
	}
}

type claimed struct {
	id, scopeID, createdBy         uuid.UUID
	host, username, authKind, name string
	controlPlane, hostKey, keyID   string
	language                       string
	port, attempts                 int
	ciphertext                     []byte
	batchID                        uuid.UUID
}

func (service *Service) claim(ctx context.Context) (claimed, bool, error) {
	var job claimed
	now := service.now().UTC()
	err := service.pool.QueryRow(ctx, `UPDATE node_ssh_install_jobs SET state='running',lease_owner=$1,lease_until=$2,
			attempts=attempts+1,started_at=COALESCE(started_at,$3),updated_at=$3
		WHERE id=(SELECT id FROM node_ssh_install_jobs
			WHERE (state='pending' OR state='running' AND lease_until<$3) AND attempts<$4
			ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING id,scope_id,batch_id,created_by_user_id,host,port,username,auth_kind,node_name,
			control_plane,host_key_sha256,credential_key_id,credential_ciphertext,attempts,language`,
		service.worker, now.Add(leaseDuration), now, maxAttempts).Scan(&job.id, &job.scopeID, &job.batchID, &job.createdBy,
		&job.host, &job.port, &job.username, &job.authKind, &job.name, &job.controlPlane, &job.hostKey,
		&job.keyID, &job.ciphertext, &job.attempts, &job.language)
	if errors.Is(err, pgx.ErrNoRows) {
		// Jobs that ran out of attempts while running are failed.
		_, err = service.pool.Exec(ctx, `UPDATE node_ssh_install_jobs SET state='failed',failure_code='install_timeout',
			credential_key_id='',credential_ciphertext=NULL,finished_at=$1,lease_owner='',lease_until=NULL,updated_at=$1
			WHERE state='running' AND lease_until<$1 AND attempts>=$2`, now, maxAttempts)
		return claimed{}, false, err
	}
	return job, err == nil, err
}

func (service *Service) execute(ctx context.Context, job claimed, timeout time.Duration) {
	defer clear(job.ciphertext)
	fail := func(code string) { service.finish(ctx, job, StateFailed, code) }
	credential, err := service.open(job.id, job.username, job.keyID, job.ciphertext)
	if err != nil {
		fail(FailCredential)
		return
	}
	defer clear([]byte(credential.Password))
	registration, err := service.registration.RegistrationCredential(ctx, node.Actor{UserID: job.createdBy, ScopeID: job.scopeID},
		"node-ssh-install-"+job.id.String())
	if err != nil {
		fail(FailRegistration)
		return
	}
	root := job.username == "root"
	command, err := InstallCommand(job.controlPlane, registration.Credential, job.host, job.name, root,
		!root && credential.Password != "", service.controlCASHA256(), job.language, service.installGateway(ctx))
	if err != nil {
		fail(FailInstall)
		return
	}
	sudoPassword := ""
	if !root {
		sudoPassword = credential.Password
	}
	stdin := InstallInput(registration.Credential, sudoPassword)
	defer clear(stdin)
	var mu sync.Mutex
	var lines []string
	var last, installState string
	flush := func() {
		mu.Lock()
		pending := lines
		lines = nil
		mu.Unlock()
		if len(pending) > 0 {
			service.appendProgress(ctx, job.id, pending)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				flush()
				if service.cancelled(ctx, job.id) {
					cancel()
				}
			case <-runCtx.Done():
				return
			}
		}
	}()
	record := func(line string) {
		mu.Lock()
		defer mu.Unlock()
		if line == "" || line == last {
			return
		}
		last = line
		if len(lines) == MaxProgressLines {
			lines = lines[1:]
		}
		lines = append(lines, line)
		if state, ok := strings.CutPrefix(line, installStatePrefix); ok {
			installState = state
		}
	}
	err = service.dialer.Run(runCtx, job.host, job.port, credential, job.hostKey, command, stdin, func(line string) {
		line = strings.TrimSpace(line)
		// Accept only safe diagnostic events; never persist remote text or a secret.
		if !strings.HasPrefix(line, progressPrefix) || strings.Contains(line, registration.Credential) ||
			credential.Password != "" && strings.Contains(line, credential.Password) {
			return
		}
		record(safeInstallerProgress(line))
	})
	cancel()
	<-stopped // A periodic write must not race the final flush or job completion.
	if errors.Is(err, errInstallDisconnected) {
		record(eventPrefix + "ssh_disconnected")
	}
	flush()
	if service.cancelled(ctx, job.id) {
		return
	}
	finalState := installedNotServing(err, installState)
	switch {
	case err == nil:
		service.finish(ctx, job, StateSucceeded, "")
	case finalState != "":
		// Installed, enrolled and connected, but not serving yet: not
		// initialized, waiting for the first license ticket, installation
		// banned, or ticket expired.
		// The node serves once the cause is fixed (not a failure).
		service.finish(ctx, job, StateSucceeded, finalState)
	case errors.Is(err, errHostKeyMismatch):
		fail(FailHostKeyMismatch)
	case isAuthFailure(err):
		fail(FailAuth)
	case errors.Is(err, context.DeadlineExceeded):
		fail(FailTimeout)
	case isNetwork(err):
		if job.attempts < maxAttempts {
			service.retry(ctx, job)
			return
		}
		fail(FailUnreachable)
	default:
		fail(FailInstall)
	}
}

// installedNotServing: install-node.sh exits with FIRST_TICKET_EXIT_CODE and
// prints "install-state: <state>" as its last state line when the Agent runs
// but the node does not serve: installed_pending_initialization (registered as
// pending, not initialized yet), installed_pending_ticket (no first
// ServiceTicket yet), installed_banned, installed_ticket_expired,
// installed_resume_failed (ticket valid, resuming the servers failed). It returns
// that state as the job's result code, or "" for any other outcome.
func installedNotServing(err error, installState string) string {
	var exit interface{ ExitStatus() int }
	if !errors.As(err, &exit) || exit.ExitStatus() != installerFirstTicketExitCode {
		return ""
	}
	switch installState {
	case ResultPendingInitialization, ResultPendingTicket, ResultBanned, ResultTicketExpired, ResultResumeFailed:
		return installState
	}
	return ""
}

func isAuthFailure(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

func isNetwork(err error) bool {
	var netErr net.Error
	var opErr *net.OpError
	return errors.As(err, &netErr) || errors.As(err, &opErr) || errors.Is(err, errBlockedAddress)
}

func (service *Service) cancelled(ctx context.Context, jobID uuid.UUID) bool {
	var state string
	if err := service.pool.QueryRow(ctx, `SELECT state FROM node_ssh_install_jobs WHERE id=$1`, jobID).Scan(&state); err != nil {
		return false
	}
	return state == StateCancelled
}

func (service *Service) appendProgress(ctx context.Context, jobID uuid.UUID, lines []string) {
	_, _ = service.pool.Exec(ctx, `UPDATE node_ssh_install_jobs SET progress=(
			SELECT COALESCE(array_agg(line ORDER BY position),'{}') FROM (
				SELECT line,position FROM unnest(progress || $2::text[]) WITH ORDINALITY AS item(line,position)
				ORDER BY position DESC LIMIT $3) newest),
		updated_at=$4 WHERE id=$1 AND state='running'`, jobID, lines, MaxProgressLines, service.now().UTC())
}

func (service *Service) retry(ctx context.Context, job claimed) {
	_, _ = service.pool.Exec(ctx, `UPDATE node_ssh_install_jobs SET state='pending',lease_owner='',lease_until=NULL,updated_at=$2
		WHERE id=$1 AND state='running'`, job.id, service.now().UTC())
}

// finish ends a job, wipes its secret, links the node the install
// registered (by the target IP) and audits the outcome.
func (service *Service) finish(ctx context.Context, job claimed, state, code string) {
	err := pgx.BeginFunc(ctx, service.pool, func(tx pgx.Tx) error {
		now := service.now().UTC()
		var nodeID *uuid.UUID
		var restrict bool
		var allow []string
		err := tx.QueryRow(ctx, `UPDATE node_ssh_install_jobs SET state=$2,failure_code=$3,credential_key_id='',
			credential_ciphertext=NULL,finished_at=$4,lease_owner='',lease_until=NULL,updated_at=$4,
			node_id=CASE WHEN $2='succeeded' THEN (SELECT node.id FROM nodes node WHERE node.scope_id=$5
				AND (host(node.ipv4)=$6 OR host(node.ipv6)=$6) ORDER BY node.created_at DESC LIMIT 1) END
			WHERE id=$1 AND state='running' RETURNING node_id,restrict_ssh,restrict_ssh_allow_cidrs`, job.id, state, code, now,
			job.scopeID, job.host).Scan(&nodeID, &restrict, &allow)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// "Only the controller may SSH" chosen at install time: the node it
		// registered gets the restriction (on the port the install used),
		// letting in the job's allowlist too; without a known controller
		// egress the allowlist alone (the node reverts it unless confirmed).
		if restrict && nodeID != nil {
			if allow == nil {
				allow = []string{}
			}
			controller, _ := service.ControllerEgress(ctx)
			if len(controller) == 0 && len(allow) <= maxControllerCIDRs {
				controller = allow
			}
			if len(controller) > 0 {
				var access Access
				if err := service.setAccessTx(ctx, tx, Actor{ScopeID: job.scopeID}, *nodeID,
					AccessChange{Enabled: true, SSHPort: job.port}, allow, controller, &access); err != nil {
					return err
				}
			}
		}
		result := "success"
		if state == StateFailed {
			result = "failure"
		}
		extra := map[string]any{"attempts": job.attempts}
		if state == StateSucceeded && code != "" {
			extra["install_state"] = code
		}
		view := Job{ID: job.id, BatchID: job.batchID, Host: job.host, Port: job.port, Username: job.username}
		reason := code
		if state == StateSucceeded {
			reason = ""
		}
		return service.audit(ctx, tx, Actor{ScopeID: job.scopeID}, "node.ssh_install."+state, view, result, reason, extra)
	})
	if err != nil && ctx.Err() == nil {
		service.logger.Warn("node SSH install finish failed", "job_id", job.id, "error", err)
	}
}
