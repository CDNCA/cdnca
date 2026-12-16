package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/acmehttp01"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/certstore"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/dynroute"
	"github.com/cdnca/cdnca/libs/edgeconfig"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
)

// An HTTPS site's next revision cannot go live until its certificate covers
// the new alias. Exercise the agent's actual loopback check before then.
func checkPendingAlias(h *harness, ca *authority, store *certstore.Manager, roots *x509.CertPool) {
	const host, alias = "old.d13.test", "added.d13.test"
	const token = "token123456789012345678901"
	const path = acmehttp01.ChallengePathPrefix + token
	root := filepath.Join(*state, "acme")
	// Retire the static fixture from checkNodeLocations, then let the
	// manager own the current symlink, its immutable snapshots and probes.
	if err := os.Rename(filepath.Dir(edgeconfig.ACMEHTTP01OverlayRoot(root)), filepath.Join(root, "fixture")); err != nil {
		check("acme-test-fixture", false, "%v", err)
		return
	}
	cfg := acmehttp01.DefaultConfig()
	cfg.RuntimeConfigPaths = []string{filepath.Join(h.config.SharedRoot, "nginx.conf")}
	manager, err := acmehttp01.NewManagerWithConfig(root, cfg)
	if err != nil {
		check("acme-manager", false, "%v", err)
		return
	}
	site := withTLS(makeSite(71, host, 1, portTLS), siteID(711), false)
	chain, key, old := ca.issue(host)
	if err := deliver(store, site, siteID(711), chain, key); err != nil {
		check("acme-old-cert", false, "%v", err)
		return
	}
	h.apply("acme-tls-only", site)
	if err := checkAliasUpgrade(h, root, alias, path); err != nil {
		check("acme-upgrade", false, "%v", err)
		return
	}
	now := time.Now().UTC()
	entry := acmehttp01.Entry{Host: alias, Token: token, Value: token + "." + strings.Repeat("a", 43), ExpiresAt: now.Add(time.Hour)}
	apply := func(rev uint64, want acmehttp01.State, entries ...acmehttp01.Entry) {
		snap := acmehttp01.Snapshot{SchemaVersion: acmehttp01.ArtifactSchemaVersion, OverlayVersionID: siteID(720 + int(rev)),
			OverlayRevision: rev, GeneratedAt: now, Entries: entries}
		raw, _ := acmehttp01.CanonicalSnapshot(snap)
		cmd := acmehttp01.Command{DeploymentID: siteID(730 + int(rev)), Attempt: 1, OverlayVersionID: snap.OverlayVersionID,
			OverlayRevision: rev, ArtifactSHA256: sha256.Sum256(raw), CommandSHA256: sha256.Sum256([]byte(snap.OverlayVersionID)),
			Snapshot: snap, Purpose: acmehttp01.PurposeApply, Deadline: now.Add(time.Minute),
			Health: acmehttp01.HealthPolicy{ActivationTimeout: 2 * time.Second, RequiredConsecutiveSuccesses: 1}}
		if prev, err := manager.Current(); err == nil && prev.Revision != 0 {
			cmd.PreviousVersionID, cmd.PreviousRevision = &prev.VersionID, &prev.Revision
		}
		if want == acmehttp01.StateReverted {
			// Force observation to time out. Rollback must probe both the
			// restored token and the failed revision's removal over HTTP.
			cmd.Health.ActivationTimeout = 300 * time.Millisecond
			cmd.Health.ObservationWindow = time.Second
		}
		start := time.Now()
		result, err := manager.Apply(h.ctx, cmd)
		ok := err == nil
		if want == acmehttp01.StateReverted {
			ok = errors.Is(err, acmehttp01.ErrHealthFailed) && result.Active.Revision == rev-1
		}
		check("acme-alias-health", ok && result.State == want, "revision %d state %s %s %v", rev, result.State, time.Since(start), err)
	}
	apply(1, acmehttp01.StateHealthy, entry)
	a := get(80, alias, path)
	check("acme-probe-server-alias", a.status == 200 && a.body == entry.Value, "%d %s", a.status, a.err)
	site.Revision++
	site.Listeners = append([]edgesite.Listener{{Port: 80, AddressFamily: edgesite.FamilyIPv4}}, site.Listeners...)
	h.apply("acme-shared-port", site)
	apply(2, acmehttp01.StateHealthy, entry)
	a = get(80, alias, path)
	check("acme-pending-alias", a.status == 200 && a.body == entry.Value, "%d %s", a.status, a.err)
	for _, other := range []string{host, "unknown.d13.test"} {
		a = get(80, other, path)
		check("acme-host-isolation", a.status == 404, "%s %d", other, a.status)
	}
	a = get(80, alias, path+"x")
	check("acme-token-isolation", a.status == 404, "%d", a.status)
	for _, other := range []string{"/", acmehttp01.ChallengePathPrefix + "short", path + "/extra"} {
		a = get(80, alias, other)
		check("acme-no-origin", a.status == 421, "%s %d", other, a.status)
	}
	a = request(http.MethodPost, 80, alias, path)
	check("acme-no-post", a.status == 421, "%d", a.status)
	a = getTLS(host, "/", roots)
	check("acme-keeps-old-https", a.status == 200 && a.serial == old.SerialNumber.Int64(), "%d %s", a.status, a.err)
	a = getTLS(alias, "/", roots)
	check("acme-no-uncovered-https", a.err != "" && a.serial == 0, "%d %s", a.status, a.err)
	replacement := entry
	replacement.Token += "x"
	replacement.Value = replacement.Token + "." + strings.Repeat("b", 43)
	apply(3, acmehttp01.StateReverted, replacement)
	a = get(80, alias, path)
	check("acme-rollback-restores-token", a.status == 200 && a.body == entry.Value, "%d", a.status)
	a = get(80, alias, path+"x")
	check("acme-rollback-removes-replacement", a.status == 404, "%d", a.status)
	fallback := makeSite(72, "fallback.d13.test", 1, 80)
	fallback.Default, fallback.Origin.ACMEPassthrough = true, true
	h.apply("acme-default-site", site, fallback)
	a = get(80, fallback.Hosts.Primary, path)
	check("acme-explicit-origin", a.status == 200 && strings.HasPrefix(a.body, "origin "), "%d", a.status)
	apply(4, acmehttp01.StateHealthy)
	a = get(80, alias, path)
	check("acme-withdrawn", a.status == 404, "%d", a.status)
	site.Revision++
	site.Hosts.Aliases = []string{alias}
	site.Listeners[1].TLS.CertificateVersionID = siteID(712)
	chain, key, both := ca.issue(host, alias)
	if err := deliver(store, site, siteID(712), chain, key); err != nil {
		check("acme-new-cert", false, "%v", err)
		return
	}
	h.apply("acme-covered-alias", site)
	for _, name := range []string{host, alias} {
		a = getTLS(name, "/", roots)
		check("acme-full-https", a.status == 200 && a.serial == both.SerialNumber.Int64(), "%s %d %s", name, a.status, a.err)
	}
}

// Start with the last release's skeleton and a running master. No new site
// publication or certificate order should be needed to upgrade the routes.
func checkAliasUpgrade(h *harness, root, alias, path string) error {
	config := h.config
	config.ACMEOverlayRoot, config.MarketProbe, config.MarketBenchmark = root, true, true
	conf := filepath.Join(config.SharedRoot, "nginx.conf")
	state := filepath.Join(config.StateRoot, "state.json")
	want, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	legacy := strings.Replace(string(want), edgeconfig.RenderACMEHTTP01Location(root), "", 1)
	start := strings.Index(legacy, `  map "$scheme:`)
	end := strings.Index(legacy, "  map $uri $cdnca_node_location")
	if start < 0 || end < start {
		return errors.New("missing ACME node map")
	}
	legacy = legacy[:start] + legacy[end:]
	lines := strings.Split(legacy, "\n")
	for i, line := range lines {
		if strings.Contains(line, "$cdnca_acme_node;") {
			legacy = strings.Join(append(lines[:i], lines[i+1:]...), "\n")
			break
		}
	}
	before, err := os.ReadFile(state)
	if err != nil {
		return err
	}
	oldState := bytes.Replace(before, fmt.Appendf(nil, "%x", sha256.Sum256(want)), fmt.Appendf(nil, "%x", sha256.Sum256([]byte(legacy))), 1)
	if err := h.runtime.Stop(h.ctx); err != nil {
		return err
	}
	if err := os.WriteFile(conf, []byte(legacy), 0o640); err != nil {
		return err
	}
	generation := h.runtime.Generation()
	recoverNode := func() error {
		r, err := dynroute.New(config)
		if err != nil {
			return err
		}
		h.runtime = r
		return r.Recover(h.ctx)
	}
	// The digest still names the new file. A mismatch must not be migrated.
	if err := recoverNode(); err != nil {
		return err
	}
	pid := masterPID()
	a := get(80, alias, path)
	check("acme-upgrade-digest-guard", a.status == 421, "%d", a.status)
	if err := os.WriteFile(state, oldState, 0o600); err != nil {
		return err
	}
	// Fail persistence after the worker switch and demand a real rollback.
	if err := os.Mkdir(state+".tmp", 0o700); err != nil {
		return err
	}
	if err := recoverNode(); err != nil {
		return err
	}
	installed, _ := os.ReadFile(conf)
	a = get(80, alias, path)
	check("acme-upgrade-rollback", a.status == 421 && string(installed) == legacy && masterPID() == pid, "%d", a.status)
	if err := os.Remove(state + ".tmp"); err != nil {
		return err
	}
	started := time.Now()
	if err := recoverNode(); err != nil {
		return err
	}
	installed, _ = os.ReadFile(conf)
	saved, _ := os.ReadFile(state)
	a = get(80, alias, path)
	check("acme-upgrade-live", a.status == 404 && bytes.Equal(installed, want) && bytes.Equal(saved, before) &&
		masterPID() == pid && generation == h.runtime.Generation(), "%d generation %d %s", a.status, generation, time.Since(started))
	guard, err := os.Stat(conf)
	if err != nil {
		return err
	}
	if err := recoverNode(); err != nil {
		return err
	}
	after, err := os.Stat(conf)
	check("acme-upgrade-once", err == nil && os.SameFile(guard, after) && masterPID() == pid && generation == h.runtime.Generation(), "generation %d", h.runtime.Generation())
	return err
}
