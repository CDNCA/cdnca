package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/deployment"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/eventspool"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
)

// A retired worker writes its session end after the new release removed the
// stream. The daemon must still send it, then the current HTTP record.
func TestDynamicRoutingRetiredStreamAtQueueHead(t *testing.T) {
	manager, _ := revisionTestManager(t)
	digest, raw := dynamicTestSite(t, revisionTestScope, heldTestSite, "a.example.test")
	if err := manager.objects.Put(digest, raw); err != nil {
		t.Fatal(err)
	}
	scope := telemetryStreamScope()
	manager.accept(&scope, &dynamicRoutingRelease{ConfigVersionID: versionR2, PreviousConfigVersionID: versionR1, SourceRevision: 10, RootSHA256: rootR2, Sites: []string{digest}})
	if err := manager.save(revisionTestScope, scope); err != nil {
		t.Fatal(err)
	}
	gateway := &heldTestGateway{authorized: func(v string) bool { return v == versionR1 || v == versionR2 }}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	agentv1.RegisterAgentGatewayServiceServer(server, gateway)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config := defaultFileConfig()
	config.DeploymentRoot = filepath.Join(root, "deploy")
	config.Telemetry.Enabled, config.Telemetry.SpoolRoot = true, filepath.Join(root, "spool")
	if err := os.MkdirAll(config.DeploymentRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	parsed := parsedTimeouts{
		TelemetrySoftAgeLimit: 24 * time.Hour, TelemetryHardAgeLimit: 168 * time.Hour,
		TelemetryEmptyInterval: time.Millisecond, TelemetryHandshake: time.Second, TelemetryAck: time.Second,
		TelemetryInitialBackoff: time.Millisecond, TelemetryMaximumBackoff: 100 * time.Millisecond,
	}
	pipeline, err := assembleTelemetryPipeline(config, parsed, heldTestNode, uuid.NewString(), &heldTestDialer{listener: listener}, manager, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	events := []eventspool.Envelope{
		{
			SchemaVersion: eventspool.SchemaVersion, Type: eventspool.EventL4Session, EventID: "l4evt_1", OccurredAt: at,
			TenantID: heldTestTenant, SiteID: telemetryStream, StreamID: telemetryStream, ListenerID: telemetryStream,
			PackageSubscriptionID: telemetryPlan, NodeID: heldTestNode, ConfigVersionID: versionR1, ConfigRevision: 9,
			SessionID: "17", Protocol: "tcp", ListenPort: 18080, StartedAt: at.Add(-time.Minute), FinalizedAt: at,
			StatusCode: 200, EvidenceSHA256: rootR1, RequestBytes: 113, ResponseBytes: 160,
		},
		{
			SchemaVersion: eventspool.SchemaVersion, Type: eventspool.EventAccess, EventID: "evt-after-l4", OccurredAt: at,
			TenantID: heldTestTenant, SiteID: heldTestSite, NodeID: heldTestNode, ConfigVersionID: versionR2,
			RequestID: "access1", Host: "a.example.test", Path: "/", ClientIP: "198.51.100.7", Method: "GET",
			Protocol: "HTTP/1.1", CacheStatus: "MISS", StatusCode: 200, ResponseBytes: 512,
		},
	}
	if _, err := pipeline.spool.AppendBatch(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- pipeline.worker.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		state := pipeline.worker.Snapshot()
		if state.AcceptedSequence == 2 {
			break
		}
		if state.Degraded || time.Now().After(deadline) {
			t.Fatalf("retired stream blocked mixed queue: %+v", state)
		}
		time.Sleep(5 * time.Millisecond)
	}
	batches, rejected := gateway.sent()
	if rejected != 0 || len(batches) != 1 || len(batches[0].Records) != 2 {
		t.Fatalf("batches=%d rejected=%d", len(batches), rejected)
	}
	for i, want := range []string{versionR1, versionR2} {
		r := batches[0].Records[i]
		if heldTestRecordVersion(r) != want || r.GetConfigurationScopeId() != revisionTestScope {
			t.Fatalf("wrong scope or version on record %d", i)
		}
	}
}

func TestStreamScopeRetainsConfirmedMembershipAcrossReleases(t *testing.T) {
	manager, _ := revisionTestManager(t)
	const replacement = "55555555-5555-4555-8555-555555555555"
	check := func(streamID, versionID string, want bool) {
		t.Helper()
		owner, ok := manager.ScopeForStream(streamID, versionID)
		if ok != want || (ok && owner != revisionTestScope) || (!ok && owner != "") {
			t.Fatalf("(%s,%s) => %q, %t, want confirmed=%t", streamID, versionID, owner, ok, want)
		}
	}
	first := revisionRelease(versionR1, 1, rootR1)
	first.Streams = telemetryStreamScope().Current.Streams
	second := revisionRelease(versionR2, 2, rootR2)
	second.PreviousConfigVersionID = versionR1
	third := revisionRelease(versionR3, 3, rootR3)
	third.PreviousConfigVersionID = versionR2
	third.Streams = telemetryStreamScope().Current.Streams
	third.Streams.StreamsV2[0].StreamID = replacement
	if r := applyRevision(t, manager, uuid.NewString(), first); r.State != deployment.StateHealthy {
		t.Fatal(r)
	}
	check(telemetryStream, versionR1, true)
	check(telemetryStream, versionR2, false)
	if r := applyRevision(t, manager, uuid.NewString(), second); r.State != deployment.StateHealthy {
		t.Fatal(r)
	}
	check(telemetryStream, versionR1, true)
	check(telemetryStream, versionR2, false)
	if r := applyRevision(t, manager, uuid.NewString(), third); r.State != deployment.StateHealthy {
		t.Fatal(r)
	}
	manager = &dynamicRoutingManager{root: manager.root, objects: manager.objects, now: manager.now, apply: manager.apply, activeVersion: manager.activeVersion}
	check(telemetryStream, versionR1, true)
	check(replacement, versionR1, false)
	check(replacement, versionR2, false)
	check(replacement, versionR3, true)
	check(telemetryStream, versionR3, false)
	check(replacement, uuid.NewString(), false)
	if _, ok := manager.ScopeForSite(telemetryStream); ok {
		t.Fatal("site resolver picked up a retired stream")
	}
	rollback, err := manager.Process(t.Context(), deployment.Command{DeploymentID: uuid.NewString(), Attempt: 1, Action: deployment.ActionRollback, ScopeID: revisionTestScope, ConfigVersionID: versionR2})
	if err != nil || rollback.State != deployment.StateReverted {
		t.Fatalf("rollback=%+v, err=%v", rollback, err)
	}
	check(telemetryStream, versionR1, true)
	check(replacement, versionR3, true)
	check(replacement, versionR2, false)
}

func TestStreamScopeRejectsConflictsAndUnconfirmedVersions(t *testing.T) {
	m, rt := revisionTestManager(t)
	save := func(id string, s dynamicRoutingScope) {
		t.Helper()
		if err := m.save(id, s); err != nil {
			t.Fatal(err)
		}
	}
	check := func(version string, want bool) {
		t.Helper()
		got, ok := m.ScopeForStream(telemetryStream, version)
		if ok != want || (ok && got != revisionTestScope) || (!ok && got != "") {
			t.Fatalf("version %s returned %q,%t, want confirmed=%t", version, got, ok, want)
		}
	}
	s := telemetryStreamScope()
	s.Current.ConfigVersionID = versionR3
	s.Current.PreviousConfigVersionID = versionR1
	s.record("old", deployment.Result{ConfigVersionID: versionR1, Action: deployment.ActionApply, State: deployment.StateHealthy})
	s.record("failed", deployment.Result{ConfigVersionID: versionR2, Action: deployment.ActionApply, State: deployment.StateFailed})
	save(revisionTestScope, s)
	check(versionR1, false) // neither a previous pointer nor a result proves membership
	check(versionR2, false)
	check(versionR3, true)
	s.Previous = telemetryStreamScope().Current
	s.hold(versionR1)
	save(revisionTestScope, s)
	check(versionR1, false)
	check(versionR3, true)
	s.release(versionR1)
	s.ServingAfterRollbackFailure = &dynamicRoutingServing{DeploymentID: versionR3, Attempt: 1}
	save(revisionTestScope, s)
	check(versionR1, false)
	check(versionR3, false)
	s.ServingAfterRollbackFailure = nil
	s.Previous = telemetryStreamScope().Current
	s.Previous.Streams.StreamsV2 = nil
	save(revisionTestScope, s)
	check(versionR1, false)
	check(versionR3, true)
	s.Previous = nil
	s.Current.Streams.StreamsV2[0].TenantID = uuid.NewString()
	save(revisionTestScope, s)
	check(versionR3, false)
	s.Current.Streams.StreamsV2[0].TenantID = heldTestTenant
	save(revisionTestScope, s)
	other := uuid.NewString()
	save(other, telemetryStreamScope())
	check(versionR3, false)
	check(versionR1, false)
	save(other, dynamicRoutingScope{})
	check(versionR3, true)
	digest, raw := dynamicTestSite(t, other, telemetryStream, "a.example.test")
	if err := m.objects.Put(digest, raw); err != nil {
		t.Fatal(err)
	}
	save(other, dynamicRoutingScope{Current: &dynamicRoutingRelease{ConfigVersionID: versionR2, Sites: []string{digest}}})
	check(versionR3, false)
	save(other, dynamicRoutingScope{})
	check(versionR3, true)
	pending := &dynamicRoutingRelease{ConfigVersionID: versionR2, RootSHA256: rootR2, SourceRevision: 12}
	pending.Streams = telemetryStreamScope().Current.Streams
	nextStream := uuid.NewString()
	pending.Streams.StreamsV2[0].StreamID = nextStream
	s.Pending = &dynamicRoutingPending{DeploymentID: versionR2, Release: pending}
	save(revisionTestScope, s)
	rt.active = map[string]string{revisionTestScope: versionR3}
	check(versionR3, true)
	check(versionR2, false)
	if _, ok := m.ScopeForStream(nextStream, versionR2); ok {
		t.Fatal("pending stream was attributed before activation")
	}
	rt.active[revisionTestScope] = versionR2
	check(versionR3, true)
	check(versionR2, false)
	if owner, ok := m.ScopeForStream(nextStream, versionR2); !ok || owner != revisionTestScope {
		t.Fatal("pending stream was not rechecked after activation")
	}
	s.Pending.Action = deployment.ActionRollback
	save(revisionTestScope, s)
	check(versionR3, false) // no previous release to roll back to
	broken := s
	broken.Previous, broken.Current = pending, nil
	save(revisionTestScope, broken)
	check(versionR3, false)
	s.Pending = nil
	save(revisionTestScope, s)
	check(versionR3, true)
	if err := os.WriteFile(m.scopePath(revisionTestScope), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(versionR3, false)
}

func BenchmarkDynamicRoutingStreamScope(b *testing.B) {
	for _, n := range []int{1, 16} {
		b.Run(fmt.Sprintf("%d-scopes", n), func(b *testing.B) {
			m := &dynamicRoutingManager{root: b.TempDir()}
			for i := 0; i < n; i++ {
				scope := telemetryStreamScope()
				if i > 0 {
					scope.Current.ConfigVersionID = uuid.NewString()
					scope.Current.Streams.StreamsV2[0].StreamID = uuid.NewString()
				}
				if err := m.save(uuid.NewString(), scope); err != nil {
					b.Fatal(err)
				}
			}
			if _, ok := m.ScopeForStream(telemetryStream, versionR1); !ok {
				b.Fatal("missing stream")
			}
			b.ReportAllocs()
			for b.Loop() {
				m.ScopeForStream(telemetryStream, versionR1)
			}
		})
	}
}

func TestStreamScopeKeepsSeparateRetiredAndReassignedVersions(t *testing.T) {
	m, _ := revisionTestManager(t)
	retired := telemetryStreamScope()
	m.accept(&retired, &dynamicRoutingRelease{ConfigVersionID: versionR2, PreviousConfigVersionID: versionR1, RootSHA256: rootR2, SourceRevision: 10})
	if err := m.save(revisionTestScope, retired); err != nil {
		t.Fatal(err)
	}
	now := telemetryStreamScope()
	now.Current.ConfigVersionID = versionR3
	newOwner := uuid.NewString()
	if err := m.save(newOwner, now); err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]string{versionR1: revisionTestScope, versionR2: "", versionR3: newOwner} {
		got, ok := m.ScopeForStream(telemetryStream, version)
		if got != want || ok != (want != "") {
			t.Fatalf("version %s mapped to %q, want %q", version, got, want)
		}
	}
	now.Current.ConfigVersionID = versionR1
	if err := m.save(newOwner, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ScopeForStream(telemetryStream, versionR1); ok {
		t.Fatal("same version was claimed by two scopes")
	}
}
