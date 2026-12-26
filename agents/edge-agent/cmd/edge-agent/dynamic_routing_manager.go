package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/deployment"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/dynroute"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/dynwaf"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/gatewayclient"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/objectstore"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/siteindex"
	"github.com/cdnca/cdnca/libs/edgeconfig"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	"github.com/cdnca/cdnca/libs/rulepack"
)

// dynamicRoutingManager is the deployment manager of a dynamic routing node:
// each scope's last release (site objects, referenced objects, CRS files) is
// kept by digest under <state>/scopes, and every apply or rollback merges all
// scopes into one dynroute.Runtime.Apply. It answers the gateway client's
// deployment manager questions (scope pointers, results by deployment) from
// its own journal; there is no bundle and no deployment.Manager.
type dynamicRoutingManager struct {
	runtime *dynroute.Runtime
	objects *objectstore.Store
	root    string
	now     func() time.Time
	// remaining counts the still running workers of a reload's replaced
	// set (dynroute.Runtime.RemainingWorkers; tests override it).
	remaining func([]string) int

	mu sync.Mutex
	// ScopeForSite's partition index and the scope journals it was built from.
	indexJournals map[string][sha256.Size]byte
	siteScopes    map[string]string
	streamIndex   *streamScopeIndex

	// adaptive is the adaptive WAF (ADR 0011 ; nil without the local
	// auto defense runtime): its node exclusion hooks go into the input, the
	// applied managed WAF sites go to it.
	adaptive dynamicRoutingAdaptive

	// apply, activeVersion and serves are the runtime's Apply, ScopeVersion
	// and ServesGeneration (tests replace them).
	apply         func(context.Context, dynroute.Input) (dynroute.Result, error)
	activeVersion func(scopeID string) string
	serves        func(context.Context, uint64) bool
}

// dynamicRoutingAdaptive is wafadaptAssembly's side the manager uses.
type dynamicRoutingAdaptive interface {
	NodeTargets() map[string][]edgeconfig.DynamicWAFTarget
	Applied(input dynroute.Input, probe *dynwaf.Probe)
}

// dynamicRoutingScope is one scope's journal (<root>/<scope>.json).
type dynamicRoutingScope struct {
	Current  *dynamicRoutingRelease `json:"current,omitempty"`
	Previous *dynamicRoutingRelease `json:"previous,omitempty"`
	// Results: the last results by deployment ID (bounded).
	Results []dynamicRoutingResult `json:"results"`
	// Accepted is the newest release an apply activated: its source revision
	// is the scope's high-water mark . An
	// explicit rollback runs older content but keeps the mark; an apply below
	// it, or at it with another root, is refused before activation.
	Accepted *dynamicRoutingAccepted `json:"accepted,omitempty"`
	// RolledBack: the root an explicit rollback left. A late apply of that
	// root (same revision as the mark) must not undo the rollback; only a
	// newer revision supersedes it.
	RolledBack string `json:"rolled_back_root,omitempty"`
	// Pending is an apply's release saved before activation
	// when the journal after activation cannot
	// be written, the next load settles it against what the runtime serves.
	Pending *dynamicRoutingPending `json:"pending,omitempty"`
	// ReferencesOwed: a rollback ran but the object store references of
	// Current were not committed; the next write of the scope commits them.
	ReferencesOwed bool `json:"references_owed,omitempty"`
	// ServingAfterRollbackFailure: Current is the release of this apply,
	// whose compensation failed while its generation kept serving
	// (dynroute.Runtime.ServesGeneration). The
	// scope reports it as current next to the rollback_failed result, so the
	// control plane can reconcile with what runs (agent_observed); the next
	// apply or rollback that activates replaces it.
	ServingAfterRollbackFailure *dynamicRoutingServing `json:"serving_after_rollback_failure,omitempty"`
	// HeldVersions are configuration versions of applies whose rollback
	// failed: they may have served (generation 1 kept serving with
	// no current release), but the control plane has not confirmed them, so
	// the Gateway's authorization may not carry their telemetry, which waits
	// (HeldVersion). An activated apply of the
	// version, or one whose command names it as the previous version (an
	// operator reconciled the scope with it), releases it; so does any apply
	// command listing it in released_config_version_ids (an operator
	// confirmed it, also after a later deployment). nil: a journal from
	// before the field, derived from its results on read.
	HeldVersions *[]string `json:"held_versions,omitempty"`
}

// dynamicRoutingServing names the apply a ServingAfterRollbackFailure
// release came from.
type dynamicRoutingServing struct {
	DeploymentID string `json:"deployment_id"`
	Attempt      uint32 `json:"attempt"`
}

type dynamicRoutingAccepted struct {
	SourceRevision int64  `json:"source_revision"`
	RootSHA256     string `json:"root_sha256"`
}

type dynamicRoutingPending struct {
	DeploymentID string `json:"deployment_id"`
	// Action: "" or apply; rollback = an explicit rollback to Release (the
	// scope's previous one): settling it swaps current and previous and
	// keeps the mark.
	Action  deployment.Action      `json:"action,omitempty"`
	Release *dynamicRoutingRelease `json:"release"`
	// Result is the deployment's result as if activated; recorded when the
	// runtime turns out to serve Release.
	Result deployment.Result `json:"result"`
}

// Stable codes of an apply refused before activation (running config unchanged).
const (
	dynamicRoutingStaleRevision    = "STALE_CONFIGURATION_REVISION"
	dynamicRoutingRevisionConflict = "CONFIGURATION_REVISION_CONFLICT"
	dynamicRoutingRolledBack       = "CONFIGURATION_ROLLED_BACK"
)

type dynamicRoutingRelease struct {
	ConfigVersionID string `json:"config_version_id"`
	// PreviousConfigVersionID: its command's previous version (what the
	// control plane recorded as in effect; "" = none).
	PreviousConfigVersionID string            `json:"previous_config_version_id,omitempty"`
	RootSHA256              string            `json:"root_sha256"`
	Sites                   []string          `json:"sites"`
	Referenced              []string          `json:"referenced"`
	ScopeFiles              map[string]string `json:"scope_files"`
	// System is the release's platform system configuration (nginx base,
	// DDoS protection); the node runs the highest revision of all scopes.
	System *edgeconfig.SiteRuntimeSystem `json:"system,omitempty"`
	// SourceRevision and Streams: the release's L4 forwards, merged into
	// the node's L4 runtime.
	SourceRevision int64                     `json:"source_revision,omitempty"`
	Streams        *edgeconfig.StreamRuntime `json:"streams,omitempty"`
	// NodePages: the release's node pages (bodies among Referenced).
	NodePages []siteobject.NodePageV2 `json:"node_pages,omitempty"`
	// InstallationID: the scope's telemetry installation.
	InstallationID string `json:"installation_id,omitempty"`
	// NodeRegion: this node's region code as the release's key document
	// gave it (NODE_REGION; "" = none).
	NodeRegion string `json:"node_region,omitempty"`
	// NodeStorage: this node's storage settings as the release's key
	// document gave them (NODE_STORAGE; nil = none).
	NodeStorage *siteobject.NodeStorage `json:"node_storage,omitempty"`
	// NodeFactsAt: when control read NodeRegion and NodeStorage for the
	// release (NODE_STORAGE v2; 0 = a key document without it, or a release
	// saved before it was kept).
	NodeFactsAt int64 `json:"node_facts_at,omitempty"`
	// PeerRings: the release's node peer cache rings (ADR 0035), ring keys
	// included (this file is 0600 in the agent's private state directory).
	PeerRings []edgeskeleton.PeerRing `json:"peer_rings,omitempty"`
	// OldWorkers are the workers the activation's reload replaced (none
	// without a reload): a drain plan waits for them.
	OldWorkers []string             `json:"old_workers,omitempty"`
	Drain      *dynamicRoutingDrain `json:"drain,omitempty"`
}

// dynamicRoutingDrain is a drain plan's record on the release it drains to.
type dynamicRoutingDrain struct {
	Revision        uint64                       `json:"revision"`
	Digest          string                       `json:"digest"`
	OldVersionID    string                       `json:"old_version_id"`
	Phase           deployment.DrainPhase        `json:"phase"`
	StartedAt       time.Time                    `json:"started_at"`
	Deadline        time.Time                    `json:"deadline"`
	CommandDeadline time.Time                    `json:"command_deadline"`
	Remaining       int                          `json:"remaining"`
	Transitions     []deployment.DrainTransition `json:"transitions"`
}

type dynamicRoutingResult struct {
	DeploymentID string            `json:"deployment_id"`
	Result       deployment.Result `json:"result"`
	// Only when a release leaves Previous. Older journals without a roster
	// give no evidence of which streams belonged to that version.
	StreamIDs []string `json:"stream_ids,omitempty"`
}

const dynamicRoutingKeptResults = 32

var scopeIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func newDynamicRoutingManager(runtime *dynroute.Runtime, objects *objectstore.Store, root string) (*dynamicRoutingManager, error) {
	if runtime == nil || objects == nil || !filepath.IsAbs(root) {
		return nil, errors.New("dynamic routing manager: runtime, object store and absolute root are required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("dynamic routing manager root: %w", err)
	}
	return &dynamicRoutingManager{runtime: runtime, objects: objects, root: root, now: time.Now,
		remaining: runtime.RemainingWorkers, apply: runtime.Apply, activeVersion: runtime.ScopeVersion,
		serves: runtime.ServesGeneration}, nil
}

func (m *dynamicRoutingManager) scopePath(scopeID string) string {
	return filepath.Join(m.root, scopeID+".json")
}

func (m *dynamicRoutingManager) load(scopeID string) (dynamicRoutingScope, error) {
	scope, err := m.read(scopeID)
	if err == nil {
		m.settle(scopeID, &scope, false)
	}
	return scope, err
}

func (m *dynamicRoutingManager) read(scopeID string) (dynamicRoutingScope, error) {
	var scope dynamicRoutingScope
	content, err := os.ReadFile(m.scopePath(scopeID))
	if errors.Is(err, os.ErrNotExist) {
		return scope, nil
	}
	if err != nil {
		return scope, fmt.Errorf("read dynamic routing scope %s: %w", scopeID, err)
	}
	if err := json.Unmarshal(content, &scope); err != nil {
		return scope, fmt.Errorf("decode dynamic routing scope %s: %w", scopeID, err)
	}
	if scope.Accepted == nil && scope.Current != nil {
		// journal from before the high-water mark: its current release
		scope.Accepted = &dynamicRoutingAccepted{SourceRevision: scope.Current.SourceRevision, RootSHA256: scope.Current.RootSHA256}
	}
	if scope.HeldVersions == nil {
		// journal from before HeldVersions (an agent that left a
		// rollback_failed result): its rollback_failed applies not followed
		// by an activated apply of the same version
		held := []string{}
		for _, entry := range scope.Results {
			if entry.Result.Action == deployment.ActionApply && entry.Result.State == deployment.StateRollbackFailed {
				held = appendVersion(held, entry.Result.ConfigVersionID)
			} else if entry.Result.Action == deployment.ActionApply && entry.Result.State == deployment.StateHealthy {
				held = removeVersions(held, entry.Result.ConfigVersionID)
			}
		}
		scope.HeldVersions = &held
	}
	return scope, nil
}

func appendVersion(versions []string, version string) []string {
	if version == "" || slices.Contains(versions, version) {
		return versions
	}
	return append(versions, version)
}

func removeVersions(versions []string, remove ...string) []string {
	return slices.DeleteFunc(versions, func(version string) bool { return slices.Contains(remove, version) })
}

// hold records the version of an apply whose rollback failed as held.
func (scope *dynamicRoutingScope) hold(version string) {
	held := appendVersion(slices.Clone(scope.heldVersions()), version)
	scope.HeldVersions = &held
}

// release stops holding versions the control plane confirmed.
func (scope *dynamicRoutingScope) release(versions ...string) {
	if len(versions) == 0 || !slices.ContainsFunc(scope.heldVersions(), func(version string) bool {
		return slices.Contains(versions, version)
	}) {
		return
	}
	held := removeVersions(slices.Clone(scope.heldVersions()), versions...)
	scope.HeldVersions = &held
}

func (scope *dynamicRoutingScope) heldVersions() []string {
	if scope.HeldVersions == nil {
		return nil
	}
	return *scope.HeldVersions
}

// settle resolves a pending activation: when the runtime serves its release
// it becomes current with its result (pointers and lookups see what runs;
// nothing runs again). With drop (an apply or rollback holding m.mu, nothing
// in flight) an intent the runtime does not serve never activated and goes.
// It reports whether the scope changed.
func (m *dynamicRoutingManager) settle(scopeID string, scope *dynamicRoutingScope, drop bool) bool {
	pending := scope.Pending
	if pending == nil || m.activeVersion == nil {
		return false
	}
	serves := m.activeVersion(scopeID) == pending.Release.ConfigVersionID
	if !serves && !drop {
		return false
	}
	scope.Pending = nil
	if serves {
		if pending.Action == deployment.ActionRollback {
			m.rolledBack(scope)
		} else {
			m.accept(scope, pending.Release)
		}
		if _, found := scope.result(pending.DeploymentID, pending.Result.Attempt); !found {
			scope.record(pending.DeploymentID, pending.Result)
		}
	}
	return true
}

// rolledBack makes the previous release current after an explicit rollback
// activated it. The mark stays (a rollback runs older content); a late apply
// of the release rolled away from is refused until a newer revision arrives.
// The object store references are owed until committed.
func (m *dynamicRoutingManager) rolledBack(scope *dynamicRoutingScope) {
	scope.ServingAfterRollbackFailure = nil
	scope.Current, scope.Previous = scope.Previous, scope.Current
	scope.RolledBack = scope.Previous.RootSHA256
	scope.ReferencesOwed = true
}

// commitReferences makes Current the object store owner's current
// generation (it keeps an owner's current and previous: the next apply then
// keeps the restored release); clears ReferencesOwed on success.
func (m *dynamicRoutingManager) commitReferences(scopeID string, scope *dynamicRoutingScope) error {
	if err := m.objects.Commit("site-"+scopeID, scope.Current.digests()); err != nil {
		return err
	}
	scope.ReferencesOwed = false
	return nil
}

// loadForWrite is load for an apply or rollback (m.mu held): it also drops
// an intent that never activated, commits references a rollback owes, and
// writes the settled journal back (best effort: a journal that cannot be
// written settles again on the next load).
func (m *dynamicRoutingManager) loadForWrite(scopeID string) (dynamicRoutingScope, error) {
	scope, err := m.read(scopeID)
	if err != nil {
		return scope, err
	}
	changed := m.settle(scopeID, &scope, true)
	if scope.ReferencesOwed && scope.Current != nil && m.commitReferences(scopeID, &scope) == nil {
		changed = true
	}
	if changed {
		_ = m.save(scopeID, scope)
	}
	return scope, nil
}

// accept makes release (activated by an apply) current and raises the mark.
func (m *dynamicRoutingManager) accept(scope *dynamicRoutingScope, release *dynamicRoutingRelease) {
	scope.ServingAfterRollbackFailure = nil
	if scope.Current == nil || scope.Current.ConfigVersionID != release.ConfigVersionID {
		if previous := scope.Previous; previous != nil {
			for i := len(scope.Results) - 1; i >= 0; i-- {
				entry := &scope.Results[i]
				if entry.Result.ConfigVersionID == previous.ConfigVersionID && entry.confirmed() {
					entry.StreamIDs = previous.telemetryStreams()
					break
				}
			}
		}
		scope.Previous, scope.Current = scope.Current, release
	}
	if scope.Accepted == nil || release.SourceRevision > scope.Accepted.SourceRevision {
		scope.RolledBack = ""
	}
	scope.Accepted = &dynamicRoutingAccepted{SourceRevision: release.SourceRevision, RootSHA256: release.RootSHA256}
	// The control plane has confirmed the version it activated and the one
	// its command names as in effect before it (HeldVersions).
	held := removeVersions(slices.Clone(scope.heldVersions()), release.ConfigVersionID, release.PreviousConfigVersionID)
	scope.HeldVersions = &held
	// references a rollback owed were for the release replaced here (the
	// client commits an apply's own)
	scope.ReferencesOwed = false
}

// refusal is why an apply of release must not activate, or "".
func (scope dynamicRoutingScope) refusal(release gatewayclient.DynamicRoutingRelease) (code, summary string) {
	mark := scope.Accepted
	switch {
	case mark == nil:
		return "", ""
	case release.SourceRevision < mark.SourceRevision:
		return dynamicRoutingStaleRevision, fmt.Sprintf("source revision %d is older than the accepted %d; the running configuration is kept",
			release.SourceRevision, mark.SourceRevision)
	case release.SourceRevision == mark.SourceRevision && release.RootSHA256 != mark.RootSHA256:
		return dynamicRoutingRevisionConflict, fmt.Sprintf("source revision %d was accepted with another root", release.SourceRevision)
	case release.SourceRevision == mark.SourceRevision && scope.RolledBack == release.RootSHA256:
		return dynamicRoutingRolledBack, "this release was rolled back; a newer revision replaces it"
	}
	return "", ""
}

// refusedResult is the terminal result of an apply refused before
// activation: failed, running configuration unchanged.
func refusedResult(deploymentID string, attempt uint32, configVersionID string, at time.Time, code, summary string) deployment.Result {
	result := gatewayclient.DynamicRoutingResult(deploymentID, attempt, deployment.ActionApply, configVersionID, at, at, errors.New(summary))
	last := &result.Transitions[len(result.Transitions)-1]
	last.ErrorCode = code
	result.ErrorCode = code
	return result
}

func (m *dynamicRoutingManager) save(scopeID string, scope dynamicRoutingScope) error {
	content, err := json.Marshal(scope)
	if err != nil {
		return err
	}
	return writeFileAtomic(m.root, ".scope-", m.scopePath(scopeID), content)
}

func (m *dynamicRoutingManager) scopeIDs() ([]string, error) {
	entries, err := os.ReadDir(m.root)
	if err != nil {
		return nil, err
	}
	var scopes []string
	for _, entry := range entries {
		if name, ok := strings.CutSuffix(entry.Name(), ".json"); ok && scopeIDPattern.MatchString(name) {
			scopes = append(scopes, name)
		}
	}
	sort.Strings(scopes)
	return scopes, nil
}

// ApplyDynamicRouting makes release scope's current release and applies every
// scope's current release. On failure the scope keeps its release.
func (m *dynamicRoutingManager) ApplyDynamicRouting(ctx context.Context, deploymentID string, attempt uint32,
	release gatewayclient.DynamicRoutingRelease) (deployment.Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	started := m.now()
	scopeID := release.ConfigurationScopeID
	if !scopeIDPattern.MatchString(scopeID) {
		return deployment.Result{}, fmt.Errorf("dynamic routing scope %q", scopeID)
	}
	scope, err := m.loadForWrite(scopeID)
	if err != nil {
		return deployment.Result{}, err
	}
	if found, ok := scope.result(deploymentID, attempt); ok {
		return found, nil // redelivery of a finished deployment
	}
	// the control plane confirmed these held
	// versions (an operator reconciliation named them, possibly after a later
	// deployment of the scope), so the Gateway's authorization carries them;
	// they go whatever this apply's outcome. Saved with its result.
	scope.release(release.ReleasedConfigVersionIDs...)
	if code, summary := scope.refusal(release); code != "" {
		result := refusedResult(deploymentID, attempt, release.ConfigVersionID, started, code, summary)
		scope.record(deploymentID, result)
		if err := m.save(scopeID, scope); err != nil {
			return deployment.Result{}, err
		}
		return result, nil
	}
	next := &dynamicRoutingRelease{ConfigVersionID: release.ConfigVersionID, PreviousConfigVersionID: release.PreviousConfigVersionID,
		RootSHA256: release.RootSHA256,
		ScopeFiles: map[string]string{}, System: release.System, SourceRevision: release.SourceRevision, Streams: release.Streams,
		NodePages: release.NodePages, InstallationID: release.InstallationID, NodeRegion: release.NodeRegion, NodeStorage: release.NodeStorage,
		NodeFactsAt: release.NodeFactsAt, PeerRings: release.PeerRings}
	for digest := range release.Sites {
		next.Sites = append(next.Sites, digest)
	}
	for digest := range release.Referenced {
		next.Referenced = append(next.Referenced, digest)
	}
	for path, content := range release.ScopeFiles {
		next.ScopeFiles[path] = siteobject.Digest(content)
	}
	sort.Strings(next.Sites)
	sort.Strings(next.Referenced)
	// The intent is on disk before anything switches: a journal that cannot
	// be written stops here with the running configuration unchanged.
	pending := scope
	pending.Pending = &dynamicRoutingPending{DeploymentID: deploymentID, Release: next,
		Result: gatewayclient.DynamicRoutingResult(deploymentID, attempt, deployment.ActionApply, release.ConfigVersionID, started, started,
			&scopeJournalError{errors.New("scope journal not saved after activation; settled from the runtime state")})}
	if err := m.save(scopeID, pending); err != nil {
		return deployment.Result{}, err
	}
	applied, applyErr := m.applyAll(ctx, map[string]*dynamicRoutingRelease{scopeID: next}, release)
	next.OldWorkers = applied.OldWorkers
	// Activated but its bookkeeping failed (PJ-E02): the release runs, so it
	// is the scope's current one.
	activated := applyErr == nil || gatewayclient.DynamicRoutingActivated(applyErr)
	if activated {
		m.accept(&scope, next)
		m.keepNodeFacts(next)
	} else if m.servesAfterRollbackFailure(ctx, applyErr) {
		// the compensation failed before it
		// switched anything and the generation still routes every worker, so
		// this release is what runs. It becomes current (its result stays
		// rollback_failed) instead of leaving the scope without one.
		m.accept(&scope, next)
		m.keepNodeFacts(next)
		scope.ServingAfterRollbackFailure = &dynamicRoutingServing{DeploymentID: deploymentID, Attempt: attempt}
		log.Printf("dynamic routing: rollback failed and scope %s still serves release %s; recorded as its current release",
			scopeID, release.ConfigVersionID)
	}
	result := gatewayclient.DynamicRoutingResult(deploymentID, attempt, deployment.ActionApply, release.ConfigVersionID,
		started, m.now(), applyErr)
	if result.State == deployment.StateRollbackFailed {
		scope.hold(release.ConfigVersionID)
	}
	scope.record(deploymentID, result)
	if err := m.save(scopeID, scope); err != nil {
		if !activated {
			// Not activated: the pending intent is dropped on the next load
			// (the runtime does not serve it); the result stays unchanged.
			return result, nil
		}
		// Activated, journal not saved : the
		// node serves the release, so the result says so (healthy with a
		// failed maintenance check, never "unchanged"); the pending intent
		// on disk makes it current on the next load.
		return gatewayclient.DynamicRoutingResult(deploymentID, attempt, deployment.ActionApply, release.ConfigVersionID,
			started, m.now(), &scopeJournalError{err}), nil
	}
	return result, nil
}

// servesAfterRollbackFailure: applyErr is a failed compensation whose
// generation still serves (dynroute.Runtime.ServesGeneration).
func (m *dynamicRoutingManager) servesAfterRollbackFailure(ctx context.Context, applyErr error) bool {
	var failed *dynroute.RollbackFailedError
	return m.serves != nil && errors.As(applyErr, &failed) && m.serves(context.WithoutCancel(ctx), failed.Generation)
}

// ServingAfterRollbackFailure reports whether the apply's release is a
// scope's current one although its rollback failed (gatewayclient reports it
// as the scope's current identity). Like Lookup it reads the journals without
// m.mu: a heartbeat must not wait for an apply in progress.
func (m *dynamicRoutingManager) ServingAfterRollbackFailure(deploymentID string, attempt uint32) bool {
	ids, err := m.scopeIDs()
	if err != nil {
		return false
	}
	for _, scopeID := range ids {
		scope, err := m.load(scopeID)
		if err != nil {
			return false
		}
		if serving := scope.ServingAfterRollbackFailure; serving != nil && scope.Current != nil &&
			serving.DeploymentID == deploymentID && serving.Attempt == attempt {
			return true
		}
	}
	return false
}

// HeldVersion reports whether the scope holds the telemetry of the
// configuration version (dynamicRoutingScope.HeldVersions;
// telemetryclient.Config.HeldVersion). Like Lookup it reads the journal
// without m.mu; a journal that cannot be read holds.
func (m *dynamicRoutingManager) HeldVersion(scopeID, configVersionID string) bool {
	if !scopeIDPattern.MatchString(scopeID) {
		return true
	}
	scope, err := m.load(scopeID)
	return err != nil || slices.Contains(scope.heldVersions(), configVersionID)
}

// scopeJournalError: the release was activated, its scope journal not
// saved (reported as an activated maintenance failure).
type scopeJournalError struct{ err error }

func (e *scopeJournalError) Error() string                     { return "save scope journal: " + e.err.Error() }
func (e *scopeJournalError) Unwrap() error                     { return e.err }
func (e *scopeJournalError) ActivatedMaintenanceFailure() bool { return true }

// applyAll applies every scope's current release with override replacing
// its scope's; supplied carries the plaintexts of the release being applied
// (the rest come from the object store).
func (m *dynamicRoutingManager) applyAll(ctx context.Context, override map[string]*dynamicRoutingRelease,
	supplied gatewayclient.DynamicRoutingRelease) (dynroute.Result, error) {
	input, err := m.input(override, supplied)
	if err != nil {
		return dynroute.Result{}, err
	}
	// Only the release being applied names forwards to stop (a reapply
	// withdraws nothing).
	input.TrafficStop = supplied.TrafficStop
	if m.adaptive != nil {
		input.WAFTargets = m.adaptive.NodeTargets()
	}
	result, err := m.apply(ctx, input)
	if (err == nil || gatewayclient.DynamicRoutingActivated(err)) && m.adaptive != nil {
		m.adaptive.Applied(input, result.WAFProbe)
	}
	return result, err
}

// Reapply applies every scope's current release again: what the node adds
// beside the releases changed (a new CRS engine module, the node pages,
// the rule packs of the node artifact set: a site whose mounts were waiting
// on a pack now passes its precheck).
// Nothing applied yet: nothing to do.
func (m *dynamicRoutingManager) Reapply(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.Scopes()) == 0 {
		return nil
	}
	_, err := m.applyAll(ctx, nil, gatewayclient.DynamicRoutingRelease{})
	return err
}

// dynamicRoutingNodeFacts is the node's region and storage as the key
// document control read them for last carried them (At: its NodeFactsAt,
// NODE_STORAGE v2). The node keeps the latest an activated release brought
// (node-facts.json), so neither a rollback nor a scope whose newer
// publications were refused brings back an older value.
type dynamicRoutingNodeFacts struct {
	At          int64                   `json:"at"`
	NodeRegion  string                  `json:"node_region,omitempty"`
	NodeStorage *siteobject.NodeStorage `json:"node_storage,omitempty"`
}

func (release *dynamicRoutingRelease) nodeFacts() dynamicRoutingNodeFacts {
	return dynamicRoutingNodeFacts{At: release.NodeFactsAt, NodeRegion: release.NodeRegion,
		NodeStorage: release.NodeStorage}
}

func (m *dynamicRoutingManager) nodeFactsPath() string {
	return filepath.Join(m.root, "node-facts.json")
}

// readNodeFacts is the kept node facts (At 0: none kept).
func (m *dynamicRoutingManager) readNodeFacts() (dynamicRoutingNodeFacts, error) {
	var facts dynamicRoutingNodeFacts
	content, err := os.ReadFile(m.nodeFactsPath())
	if errors.Is(err, os.ErrNotExist) {
		return facts, nil
	}
	if err != nil {
		return facts, fmt.Errorf("read dynamic routing node facts: %w", err)
	}
	if err := json.Unmarshal(content, &facts); err != nil {
		return dynamicRoutingNodeFacts{}, fmt.Errorf("decode dynamic routing node facts: %w", err)
	}
	return facts, nil
}

// keepNodeFacts records an activated release's node facts when they are
// later than the kept ones. Best effort: without the file the scopes'
// releases still decide (nodeFactsOf).
func (m *dynamicRoutingManager) keepNodeFacts(release *dynamicRoutingRelease) {
	if release == nil || release.NodeFactsAt <= 0 {
		return
	}
	kept, err := m.readNodeFacts()
	if err == nil && kept.At >= release.NodeFactsAt {
		return
	}
	content, err := json.Marshal(release.nodeFacts())
	if err == nil {
		err = writeFileAtomic(m.root, ".node-facts-", m.nodeFactsPath(), content)
	}
	if err != nil {
		log.Printf("dynamic routing: keep node facts of release %s: %v", release.ConfigVersionID, err)
	}
}

// nodeFactsOf is the node's region and storage, the same way for an apply, a
// reapply and a rollback: the latest of the kept facts and the releases in
// effect (NodeFactsAt, NODE_STORAGE v2), an absent value (no region, no
// storage) being that release's value. Without any (key documents from
// before NODE_STORAGE v2): the release being applied, else the first scope's
// (in scope order) that names each.
func nodeFactsOf(kept dynamicRoutingNodeFacts, releases map[string]*dynamicRoutingRelease, ids []string,
	supplied gatewayclient.DynamicRoutingRelease) (string, *siteobject.NodeStorage) {
	latest := kept
	for _, scopeID := range ids {
		if release := releases[scopeID]; release.NodeFactsAt > latest.At {
			latest = release.nodeFacts()
		}
	}
	if latest.At > 0 {
		return latest.NodeRegion, latest.NodeStorage
	}
	if supplied.ConfigurationScopeID != "" {
		return supplied.NodeRegion, supplied.NodeStorage
	}
	var region string
	var storage *siteobject.NodeStorage
	for _, scopeID := range ids {
		release := releases[scopeID]
		if region == "" {
			region = release.NodeRegion
		}
		if storage == nil {
			storage = release.NodeStorage
		}
	}
	return region, storage
}

func (m *dynamicRoutingManager) input(override map[string]*dynamicRoutingRelease,
	supplied gatewayclient.DynamicRoutingRelease) (dynroute.Input, error) {
	scopes, err := m.scopeIDs()
	if err != nil {
		return dynroute.Input{}, err
	}
	releases := map[string]*dynamicRoutingRelease{}
	for _, scopeID := range scopes {
		scope, err := m.load(scopeID)
		if err != nil {
			return dynroute.Input{}, err
		}
		if scope.Current != nil {
			releases[scopeID] = scope.Current
		}
	}
	for scopeID, release := range override {
		if release == nil {
			delete(releases, scopeID)
		} else {
			releases[scopeID] = release
		}
	}
	get := func(digest string, local map[string][]byte) ([]byte, error) {
		if content, ok := local[digest]; ok {
			return content, nil
		}
		return m.objects.Get(digest)
	}
	input := dynroute.Input{ScopeVersions: map[string]string{}, Installations: map[string]string{},
		Profiles: map[string]edgeconfig.CRSProfile{}, Apps: map[string]edgeconfig.CRSApp{}}
	crsFiles := map[string][]byte{}
	ids := make([]string, 0, len(releases))
	for scopeID := range releases {
		ids = append(ids, scopeID)
	}
	sort.Strings(ids)
	// The node's region (fz-x12) and storage settings (NODE_STORAGE) are
	// control plane facts every key document carries (a change republishes
	// every scope): taken together from one release.
	kept, err := m.readNodeFacts()
	if err != nil {
		return dynroute.Input{}, err
	}
	input.NodeRegion, input.NodeStorage = nodeFactsOf(kept, releases, ids, supplied)
	for _, scopeID := range ids {
		release := releases[scopeID]
		input.ScopeVersions[scopeID] = release.ConfigVersionID
		if release.InstallationID != "" {
			input.Installations[scopeID] = release.InstallationID
		}
		if release.System != nil {
			input.Systems = append(input.Systems, release.System)
		}
		input.PeerRings = append(input.PeerRings, release.PeerRings...) // ADR 0035
		if release.Streams != nil {
			input.Streams = append(input.Streams, dynroute.ScopeStreams{ScopeID: scopeID, ConfigVersionID: release.ConfigVersionID,
				Revision: release.SourceRevision, Runtime: *release.Streams})
		}
		var local gatewayclient.DynamicRoutingRelease
		if supplied.ConfigurationScopeID == scopeID && supplied.ConfigVersionID == release.ConfigVersionID {
			local = supplied
		}
		referenced := map[string][]byte{}
		for _, digest := range release.Referenced {
			content, err := get(digest, local.Referenced)
			if err != nil {
				return dynroute.Input{}, fmt.Errorf("scope %s referenced object %s: %w", scopeID, digest, err)
			}
			referenced[digest] = content
		}
		for _, page := range release.NodePages {
			body, ok := referenced[page.SHA256]
			if !ok {
				return dynroute.Input{}, fmt.Errorf("scope %s node page %s: body %s not referenced", scopeID, page.Category, page.SHA256)
			}
			input.NodePages = append(input.NodePages, dynroute.NodePage{Category: page.Category, Status: page.Status,
				MIMEType: page.MIMEType, StyleHash: page.StyleHash, Body: body, Region: page.Region, NodeID: page.NodeID})
		}
		for _, digest := range release.Sites {
			raw, err := get(digest, local.Sites)
			if err != nil {
				return dynroute.Input{}, fmt.Errorf("scope %s site object %s: %w", scopeID, digest, err)
			}
			object, err := siteindex.DecodeObject(digest, raw)
			if err != nil {
				return dynroute.Input{}, fmt.Errorf("scope %s: %w", scopeID, err)
			}
			object.Referenced = map[string][]byte{}
			for _, ref := range object.Site.ReferencedDigests() {
				if content, ok := referenced[ref]; ok {
					object.Referenced[ref] = content
				}
			}
			input.Objects = append(input.Objects, object)
		}
		for path, digest := range release.ScopeFiles {
			content, ok := local.ScopeFiles[path]
			if !ok {
				if content, err = m.objects.Get(digest); err != nil {
					return dynroute.Input{}, fmt.Errorf("scope %s file %s: %w", scopeID, path, err)
				}
			}
			if profileDigest, isProfile := edgeconfig.ListenerCRSProfileDigest(path); isProfile {
				_, profile, err := rulepack.LoadCRSProfile(content, profileDigest)
				if err != nil {
					return dynroute.Input{}, fmt.Errorf("scope %s CRS profile %s: %w", scopeID, profileDigest, err)
				}
				input.Profiles[profileDigest] = profile
				continue
			}
			if appDigest, isApp := edgeconfig.ListenerCRSAppDigest(path); isApp {
				_, app, err := rulepack.LoadCRSApp(content, appDigest)
				if err != nil {
					return dynroute.Input{}, fmt.Errorf("scope %s CRS application pack %s: %w", scopeID, appDigest, err)
				}
				input.Apps[appDigest] = app
				continue
			}
			if name, isRule := strings.CutPrefix(path, edgeconfig.ListenerCRSReleasePath("")); isRule {
				crsFiles[name] = content
			}
		}
	}
	if len(crsFiles) > 0 {
		input.CRSText = &edgeconfig.CRSRuleText{Files: crsFiles}
	}
	// CRS profile packs come with the node artifact set (crs_profile/*
	// items, object store by digest); a pack not stored yet is left out and
	// the managed WAF check refuses the site until the set brings it.
	for _, object := range input.Objects {
		if object.Site.Security.ManagedWAF == nil {
			continue
		}
		digest := object.Site.Security.ManagedWAF.CRSProfile.SHA256
		if _, ok := input.Profiles[digest]; ok {
			continue
		}
		content, err := m.objects.Get(digest)
		if errors.Is(err, objectstore.ErrNotFound) {
			continue
		}
		if err != nil {
			return dynroute.Input{}, fmt.Errorf("CRS profile %s: %w", digest, err)
		}
		_, profile, err := rulepack.LoadCRSProfile(content, digest)
		if err != nil {
			return dynroute.Input{}, fmt.Errorf("CRS profile %s: %w", digest, err)
		}
		input.Profiles[digest] = profile
	}
	return input, nil
}

// Process handles the deployment commands the gateway client routes to the
// manager: only explicit rollbacks reach a dynamic routing node (applies go
// through ApplyDynamicRouting).
func (m *dynamicRoutingManager) Process(ctx context.Context, command deployment.Command) (deployment.Result, error) {
	if command.Action != deployment.ActionRollback {
		return deployment.Result{}, fmt.Errorf("%w: a dynamic routing node takes site object releases only", deployment.ErrInvalidCommand)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	started := m.now()
	if !scopeIDPattern.MatchString(command.ScopeID) {
		return deployment.Result{}, fmt.Errorf("%w: rollback requires a scope", deployment.ErrInvalidCommand)
	}
	scope, err := m.loadForWrite(command.ScopeID)
	if err != nil {
		return deployment.Result{}, err
	}
	if found, ok := scope.result(command.DeploymentID, command.Attempt); ok {
		return found, nil
	}
	refuse := func(rollbackErr error) (deployment.Result, error) {
		result := gatewayclient.DynamicRoutingResult(command.DeploymentID, command.Attempt, deployment.ActionRollback,
			command.ConfigVersionID, started, m.now(), rollbackErr)
		scope.record(command.DeploymentID, result)
		if err := m.save(command.ScopeID, scope); err != nil {
			return deployment.Result{}, err
		}
		return result, nil
	}
	switch {
	case scope.Current == nil || scope.Previous == nil:
		return refuse(errors.New("no previous release to roll back to"))
	case scope.Previous.ConfigVersionID != command.ConfigVersionID:
		return refuse(fmt.Errorf("previous release is %s, not %s", scope.Previous.ConfigVersionID, command.ConfigVersionID))
	}
	// The intent is on disk before anything switches: a journal that cannot be written stops here with the running
	// configuration unchanged; once written, a journal lost after activation
	// is settled from what the runtime serves, without switching again.
	pending := scope
	pending.Pending = &dynamicRoutingPending{DeploymentID: command.DeploymentID, Action: deployment.ActionRollback, Release: scope.Previous,
		Result: gatewayclient.DynamicRoutingResult(command.DeploymentID, command.Attempt, deployment.ActionRollback, command.ConfigVersionID,
			started, started, &scopeJournalError{errors.New("scope journal not saved after the rollback; settled from the runtime state")})}
	if err := m.save(command.ScopeID, pending); err != nil {
		return deployment.Result{}, err
	}
	_, rollbackErr := m.applyAll(ctx, map[string]*dynamicRoutingRelease{command.ScopeID: scope.Previous},
		gatewayclient.DynamicRoutingRelease{})
	activated := rollbackErr == nil || gatewayclient.DynamicRoutingActivated(rollbackErr)
	if activated {
		m.rolledBack(&scope)
		if err := m.commitReferences(command.ScopeID, &scope); err != nil && rollbackErr == nil {
			// the rollback runs; its references stay owed (ReferencesOwed)
			rollbackErr = &scopeJournalError{fmt.Errorf("commit object references: %w", err)}
		}
	}
	result := gatewayclient.DynamicRoutingResult(command.DeploymentID, command.Attempt, deployment.ActionRollback,
		command.ConfigVersionID, started, m.now(), rollbackErr)
	scope.record(command.DeploymentID, result)
	if err := m.save(command.ScopeID, scope); err != nil {
		if !activated {
			// Not activated: the intent is dropped on the next write (the
			// runtime does not serve it); the result stays unchanged.
			return result, nil
		}
		// Activated, journal not saved: the node runs the previous release,
		// so the result says so (reverted with a failed maintenance check,
		// never "unchanged"); the intent on disk settles it on the next load.
		return gatewayclient.DynamicRoutingResult(command.DeploymentID, command.Attempt, deployment.ActionRollback,
			command.ConfigVersionID, started, m.now(), &scopeJournalError{err}), nil
	}
	return result, nil
}

// Pointers is the node-wide pair when exactly one scope holds a release.
func (m *dynamicRoutingManager) Pointers() (deployment.Pointers, error) {
	scopes := m.Scopes()
	if len(scopes) != 1 {
		return deployment.Pointers{}, nil
	}
	return m.ScopePointers(scopes[0])
}

// NodePointers is the node's active and last known good configuration for
// the upgrade receipt: one scope's root digests, or for several scopes the
// of their sorted "scope root" lines (current roots; previous roots,
// a scope without one counting its current), since every scope's release is
// active at once. An empty serving set hashes zero lines for both pointers.
func (m *dynamicRoutingManager) NodePointers() (deployment.Pointers, error) {
	ids, err := m.scopeIDs()
	if err != nil {
		return deployment.Pointers{}, err
	}
	current, previous := sha256.New(), sha256.New()
	var single deployment.Pointers
	active := 0
	for _, scopeID := range ids {
		scope, err := m.load(scopeID)
		if err != nil {
			return deployment.Pointers{}, err
		}
		if scope.Current == nil {
			continue
		}
		active++
		single = deployment.Pointers{Current: scope.Current.ConfigVersionID, CurrentDigest: scope.Current.RootSHA256}
		if scope.Previous != nil {
			single.Previous, single.PreviousDigest = scope.Previous.ConfigVersionID, scope.Previous.RootSHA256
		}
		fmt.Fprintf(current, "%s %s\n", scopeID, scope.Current.RootSHA256)
		last := scope.Current
		if scope.Previous != nil {
			last = scope.Previous
		}
		fmt.Fprintf(previous, "%s %s\n", scopeID, last.RootSHA256)
	}
	if active == 1 {
		return single, nil
	}
	return deployment.Pointers{CurrentDigest: hex.EncodeToString(current.Sum(nil)), PreviousDigest: hex.EncodeToString(previous.Sum(nil))}, nil
}

func (m *dynamicRoutingManager) ScopePointers(scopeID string) (deployment.Pointers, error) {
	scope, err := m.load(scopeID)
	if err != nil {
		return deployment.Pointers{}, err
	}
	var pointers deployment.Pointers
	if scope.Current != nil {
		pointers.Current, pointers.CurrentDigest = scope.Current.ConfigVersionID, scope.Current.RootSHA256
	}
	if scope.Previous != nil {
		pointers.Previous, pointers.PreviousDigest = scope.Previous.ConfigVersionID, scope.Previous.RootSHA256
	}
	return pointers, nil
}

// Scopes lists the scopes holding a current release.
func (m *dynamicRoutingManager) Scopes() []string {
	ids, err := m.scopeIDs()
	if err != nil {
		return nil
	}
	var scopes []string
	for _, scopeID := range ids {
		if scope, err := m.load(scopeID); err == nil && scope.Current != nil {
			scopes = append(scopes, scopeID)
		}
	}
	return scopes
}

func (m *dynamicRoutingManager) Lookup(deploymentID string) (deployment.Result, bool, error) {
	ids, err := m.scopeIDs()
	if err != nil {
		return deployment.Result{}, false, err
	}
	for _, scopeID := range ids {
		scope, err := m.load(scopeID)
		if err != nil {
			return deployment.Result{}, false, err
		}
		for index := len(scope.Results) - 1; index >= 0; index-- {
			if scope.Results[index].DeploymentID == deploymentID {
				return scope.Results[index].Result, true, nil
			}
		}
	}
	return deployment.Result{}, false, nil
}

// Recover restarts the runtime from its own state (dynroute.Runtime.Recover
// is run by the daemon); nothing to do here.
func (m *dynamicRoutingManager) Recover(context.Context) error { return nil }

func (m *dynamicRoutingManager) RecoverCertificateVersionReferences(context.Context) error {
	return nil
}

// ConfigureCertificateVersionStore: dynroute holds the certificate store
// references itself (dynroute.Config.Certificates).
func (m *dynamicRoutingManager) ConfigureCertificateVersionStore(deployment.CertificateVersionStore, string) error {
	return nil
}

func (release *dynamicRoutingRelease) digests() []string {
	digests := append(append([]string(nil), release.Sites...), release.Referenced...)
	for _, digest := range release.ScopeFiles {
		digests = append(digests, digest)
	}
	return digests
}

func (scope dynamicRoutingScope) result(deploymentID string, attempt uint32) (deployment.Result, bool) {
	for _, entry := range scope.Results {
		if entry.DeploymentID == deploymentID && entry.Result.Attempt == attempt {
			return entry.Result, true
		}
	}
	return deployment.Result{}, false
}

func (scope *dynamicRoutingScope) record(deploymentID string, result deployment.Result) {
	scope.Results = append(scope.Results, dynamicRoutingResult{DeploymentID: deploymentID, Result: result})
	if len(scope.Results) > dynamicRoutingKeptResults {
		scope.Results = scope.Results[len(scope.Results)-dynamicRoutingKeptResults:]
	}
}

func (entry dynamicRoutingResult) confirmed() bool {
	r := entry.Result
	return r.Action == deployment.ActionApply && r.State == deployment.StateHealthy ||
		r.Action == deployment.ActionRollback && r.State == deployment.StateReverted
}

func (release *dynamicRoutingRelease) telemetryStreams() []string {
	var ids []string
	if streams := release.Streams; streams != nil {
		for i := range streams.StreamsV2 {
			stream := &streams.StreamsV2[i]
			if !scopeIDPattern.MatchString(stream.TenantID) || stream.TenantID != streams.TenantID {
				return nil
			}
			ids = append(ids, stream.StreamID)
		}
	}
	slices.Sort(ids)
	return ids
}

type streamScopeIndex struct {
	files    map[string]os.FileInfo
	owners   map[string]string
	versions map[string]streamVersionScope
}

type streamVersionScope struct {
	scope   string
	ids     []string
	current bool
}

// ScopeForStream keeps retiring workers and the durable queue bound to the
// release that produced each record. A later owner of the ID cannot claim it.
func (m *dynamicRoutingManager) ScopeForStream(streamID, versionID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !scopeIDPattern.MatchString(streamID) || !scopeIDPattern.MatchString(versionID) {
		return "", false
	}
	index := m.streamIndex
	if index != nil {
		// Journals are atomically replaced. Check the directory for new scopes
		// and file identity for replacements without decoding every journal.
		for path, old := range index.files {
			info, err := os.Lstat(path)
			if err != nil || !os.SameFile(info, old) || info.Size() != old.Size() || info.Mode() != old.Mode() || !info.ModTime().Equal(old.ModTime()) {
				index = nil
				break
			}
		}
	}
	if index == nil {
		index = m.indexStreamScopes()
		if index == nil {
			return "", false
		}
	}
	v := index.versions[versionID]
	i, found := slices.BinarySearch(v.ids, streamID)
	if v.scope == "" || v.current && index.owners[streamID] != v.scope || !found || i+1 < len(v.ids) && v.ids[i+1] == streamID {
		return "", false
	}
	return v.scope, true
}

// indexStreamScopes runs under m.mu. A pending activation can settle without
// a journal write, so its index is for this lookup only.
func (m *dynamicRoutingManager) indexStreamScopes() *streamScopeIndex {
	m.streamIndex = nil
	root, err := os.Lstat(m.root)
	if err != nil || !root.IsDir() {
		return nil
	}
	ids, err := m.scopeIDs()
	if err != nil {
		return nil
	}
	index := &streamScopeIndex{files: map[string]os.FileInfo{m.root: root}, owners: map[string]string{}, versions: map[string]streamVersionScope{}}
	cacheable := true
	for _, scopeID := range ids {
		path := m.scopePath(scopeID)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		index.files[path] = info
		scope, err := m.read(scopeID)
		if err != nil {
			return nil
		}
		if pending := scope.Pending; pending != nil {
			cacheable = false
			if pending.Release == nil || pending.Action == deployment.ActionRollback &&
				(scope.Current == nil || scope.Previous == nil || scope.Previous.ConfigVersionID != pending.Release.ConfigVersionID) {
				return nil
			}
			m.settle(scopeID, &scope, false)
		}
		current := scope.Current
		if current == nil {
			continue
		}
		for _, digest := range current.Sites {
			raw, err := m.objects.Get(digest)
			if err != nil {
				return nil
			}
			object, err := siteindex.DecodeObject(digest, raw)
			if err != nil {
				return nil
			}
			index.owners[object.Site.SiteID] = ""
		}
		register := func(version string, streams []string, active bool) {
			owner := scopeID
			if old, exists := index.versions[version]; exists && old.scope != scopeID ||
				scope.ServingAfterRollbackFailure != nil || slices.Contains(scope.heldVersions(), version) {
				owner = ""
			}
			index.versions[version] = streamVersionScope{owner, streams, active}
		}
		// A successful receipt alone proves the version, not its membership.
		// Current and Previous carry the authoritative rosters while retained.
		for _, entry := range scope.Results {
			if entry.confirmed() && len(entry.StreamIDs) != 0 {
				register(entry.Result.ConfigVersionID, entry.StreamIDs, false)
			}
		}
		if previous := scope.Previous; previous != nil {
			register(previous.ConfigVersionID, previous.telemetryStreams(), false)
		}
		active := current.telemetryStreams()
		register(current.ConfigVersionID, active, true)
		for _, id := range active {
			if _, exists := index.owners[id]; exists {
				index.owners[id] = "" // current website or duplicate active stream
			} else {
				index.owners[id] = scopeID
			}
		}
	}
	if cacheable {
		m.streamIndex = index
	}
	return index
}

// ScopeForSite resolves a telemetry partition from confirmed current releases.
// Since tcp/udp v12 a forward uses its stream ID in the site ID field. The
// selected streams and version can change without changing the website root.
func (m *dynamicRoutingManager) ScopeForSite(siteID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids, err := m.scopeIDs()
	if err != nil {
		return "", false
	}
	journals := make(map[string][sha256.Size]byte, len(ids))
	for _, scopeID := range ids {
		content, err := os.ReadFile(m.scopePath(scopeID))
		if err != nil {
			return "", false
		}
		journals[scopeID] = sha256.Sum256(content)
	}
	if m.indexJournals == nil || !maps.Equal(journals, m.indexJournals) {
		sites := map[string]string{}
		register := func(id, scopeID string) {
			if _, duplicate := sites[id]; duplicate {
				scopeID = "" // ambiguous, even on a third occurrence
			}
			sites[id] = scopeID
		}
		for _, scopeID := range ids {
			scope, err := m.read(scopeID)
			if err != nil {
				return "", false
			}
			if scope.Pending != nil {
				// Runtime activation can settle a pending journal without a write.
				m.settle(scopeID, &scope, false)
				journals = nil // recheck the runtime until the pending intent is written away
			}
			release := scope.Current
			if release == nil || scope.ServingAfterRollbackFailure != nil {
				continue
			}
			for _, digest := range release.Sites {
				raw, err := m.objects.Get(digest)
				if err != nil {
					return "", false
				}
				object, err := siteindex.DecodeObject(digest, raw)
				if err != nil {
					return "", false
				}
				register(object.Site.SiteID, scopeID)
			}
			if streams := release.Streams; streams != nil {
				for i := range streams.StreamsV2 {
					stream := &streams.StreamsV2[i]
					if stream.TenantID == "" || stream.TenantID != streams.TenantID {
						register(stream.StreamID, "")
						continue
					}
					register(stream.StreamID, scopeID)
				}
			}
		}
		m.indexJournals, m.siteScopes = journals, sites
	}
	scopeID := m.siteScopes[siteID]
	return scopeID, scopeID != ""
}

// writeFileAtomic replaces path with content through a synced temporary file in dir.
func writeFileAtomic(dir, pattern, path string, content []byte) error {
	temp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
