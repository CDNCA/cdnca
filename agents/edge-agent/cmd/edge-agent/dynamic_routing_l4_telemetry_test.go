package main

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/eventspool"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/telemetryclient"
	"github.com/cdnca/cdnca/libs/edgeconfig"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
)

const (
	telemetryStream = "66666666-6666-4666-8666-666666666666"
	telemetryPlan   = "77777777-7777-4777-8777-777777777777"
)

func telemetryStreamScope() dynamicRoutingScope {
	return dynamicRoutingScope{Current: &dynamicRoutingRelease{ConfigVersionID: versionR1, RootSHA256: rootR1, SourceRevision: 9,
		Streams: &edgeconfig.StreamRuntime{TenantID: heldTestTenant, StreamsV2: []edgeconfig.L4StreamRuntimeV2{
			{TenantID: heldTestTenant, StreamID: telemetryStream, PackageSubscriptionID: telemetryPlan},
		}}}}
}

func TestDynamicRoutingL4ScopedBacklog(t *testing.T) {
	manager, _ := revisionTestManager(t)
	scope := telemetryStreamScope()
	digest, raw := dynamicTestSite(t, revisionTestScope, heldTestSite, "a.example.test")
	if err := manager.objects.Put(digest, raw); err != nil {
		t.Fatal(err)
	}
	scope.Current.Sites = []string{digest}
	at := time.Now().UTC().Truncate(time.Second).Add(-8 * time.Hour)
	checkpoint := eventspool.Envelope{SchemaVersion: eventspool.SchemaVersion, Type: eventspool.EventL4Checkpoint, EventID: "l4ckpt_1",
		OccurredAt: at, TenantID: heldTestTenant, SiteID: telemetryStream, StreamID: telemetryStream, ListenerID: telemetryStream,
		PackageSubscriptionID: telemetryPlan, NodeID: heldTestNode, ConfigVersionID: versionR1, ConfigRevision: 9, SessionID: "17",
		Protocol: "tcp", ListenPort: 18080, StartedAt: at.Add(-time.Minute), CheckpointSequence: 1, RequestBytes: 20, ResponseBytes: 50}
	access := eventspool.Envelope{SchemaVersion: eventspool.SchemaVersion, Type: eventspool.EventAccess, EventID: "evt-after-l4",
		OccurredAt: at, TenantID: heldTestTenant, SiteID: heldTestSite, NodeID: heldTestNode, ConfigVersionID: versionR1,
		RequestID: "access1", Host: "a.example.test", Path: "/", ClientIP: "198.51.100.7", Method: "GET", Protocol: "HTTP/1.1",
		CacheStatus: "MISS", StatusCode: 200, ResponseBytes: 512}
	session := checkpoint
	session.Type, session.EventID, session.CheckpointSequence = eventspool.EventL4Session, "l4evt_1", 0
	session.FinalizedAt, session.StatusCode, session.EvidenceSHA256 = at, 200, rootR1
	session.CheckpointedRequestBytes, session.CheckpointedResponseBytes = checkpoint.RequestBytes, checkpoint.ResponseBytes
	gateway := &heldTestGateway{authorized: func(version string) bool { return version == versionR1 }}
	spool, publisher := heldPipelineWithEvents(t, manager, gateway, []eventspool.Envelope{checkpoint, access, session})
	for _, state := range []string{"unconfirmed", "held", "confirmed"} {
		switch state {
		case "unconfirmed":
			scope.ServingAfterRollbackFailure = &dynamicRoutingServing{DeploymentID: versionR1, Attempt: 1}
		case "held":
			scope.ServingAfterRollbackFailure = nil
			scope.hold(versionR1)
		case "confirmed":
			scope.release(versionR1)
		}
		if err := manager.save(revisionTestScope, scope); err != nil {
			t.Fatal(err)
		}
		result, err := spool.Flush(t.Context(), publisher, 1000)
		if state == "confirmed" {
			if err != nil || result.Published != 3 || result.LastSequence != 3 {
				t.Fatalf("confirmed L4 head still blocked: %+v, %v", result, err)
			}
			break
		}
		stats, statErr := spool.Stats()
		batches, _ := gateway.sent()
		if !errors.Is(err, telemetryclient.ErrAttributionUnconfirmed) || result.Published != 0 || len(batches) != 0 || statErr != nil || stats.AckedSequence != 0 || stats.PendingEvents != 3 {
			t.Fatalf("%s: flush (%+v, %v), %d batches, stats (%+v, %v)", state, result, err, len(batches), stats, statErr)
		}
	}
	if result, err := spool.Flush(t.Context(), publisher, 1000); err != nil || result.Published != 0 {
		t.Fatalf("repeat flush = (%+v, %v)", result, err)
	}
	stats, err := spool.Stats()
	if err != nil || stats.ExpiredEvents != 0 || stats.AckedSequence != 3 || stats.PendingEvents != 0 {
		t.Fatalf("spool acknowledgement/expiry stats = (%+v, %v)", stats, err)
	}
	batches, rejected := gateway.sent()
	if len(batches) != 1 || rejected != 0 || len(batches[0].Records) != 3 {
		t.Fatalf("gateway saw %d batches, %d rejected, want one mixed batch", len(batches), rejected)
	}
	for i, record := range batches[0].Records {
		if record.FirstSequence != uint64(i+1) || record.LastSequence != record.FirstSequence || record.GetConfigurationScopeId() != revisionTestScope || heldTestRecordVersion(record) != versionR1 {
			t.Fatalf("record %d changed order, scope or version", i)
		}
		if i == 1 {
			if record.GetKind() != agentv1.TelemetryKind_TELEMETRY_KIND_ACCESS_V1 && record.GetKind() != agentv1.TelemetryKind_TELEMETRY_KIND_ACCESS_V2 {
				t.Fatalf("missing intervening access event, kind=%s", record.GetKind())
			}
			continue
		}
		var envelope agentv1.L4SessionEnvelopeV1
		if err := proto.Unmarshal(record.Payload, &envelope); err != nil || envelope.GetSiteId() != telemetryStream || envelope.GetTenantId() != heldTestTenant {
			t.Fatalf("record %d L4 attribution: %v", i, err)
		}
		if i == 0 && (len(envelope.Checkpoints) != 1 || envelope.Checkpoints[0].GetPackageSubscriptionId() != telemetryPlan || envelope.Checkpoints[0].GetBytesUp() != 20) ||
			i == 2 && (len(envelope.Events) != 1 || envelope.Events[0].GetPackageSubscriptionId() != telemetryPlan || envelope.Events[0].GetCheckpointedBytesDown() != 50) {
			t.Fatalf("record %d lost its plan or checkpointed bytes", i)
		}
	}
}

func TestDynamicRoutingL4ScopeChangesAndConflicts(t *testing.T) {
	manager, _ := revisionTestManager(t)
	const otherScope = "5c000000-0000-4000-8000-000000000002"
	const otherStream = "66666666-6666-4666-8666-666666666667"
	save := func(id string, scope dynamicRoutingScope) {
		t.Helper()
		if err := manager.save(id, scope); err != nil {
			t.Fatal(err)
		}
	}
	check := func(id, want string) {
		t.Helper()
		if got, ok := manager.ScopeForSite(id); got != want || ok != (want != "") {
			t.Errorf("partition %s => (%q, %v), want %q", id, got, ok, want)
		}
	}
	scope := telemetryStreamScope()
	save(revisionTestScope, scope)
	check(telemetryStream, revisionTestScope)
	check(otherStream, "")
	// The root can stay the same when the node's L4 selection changes.
	scope.Current.Streams.StreamsV2[0].StreamID = otherStream
	save(revisionTestScope, scope)
	check(telemetryStream, "")
	check(otherStream, revisionTestScope)
	scope.Current.ConfigVersionID = versionR2
	scope.Current.Streams.StreamsV2 = append(scope.Current.Streams.StreamsV2, telemetryStreamScope().Current.Streams.StreamsV2[0])
	save(revisionTestScope, scope)
	check(telemetryStream, revisionTestScope)
	save(otherScope, telemetryStreamScope())
	check(telemetryStream, "")
	check(otherStream, revisionTestScope)
	save(otherScope, dynamicRoutingScope{})
	check(telemetryStream, revisionTestScope)
	digest, raw := dynamicTestSite(t, revisionTestScope, telemetryStream, "a.example.test")
	if err := manager.objects.Put(digest, raw); err != nil {
		t.Fatal(err)
	}
	scope.Current.Sites = []string{digest}
	save(revisionTestScope, scope)
	check(telemetryStream, "")
	check(otherStream, revisionTestScope)
	scope.Current.Streams.StreamsV2[0].TenantID = otherScope
	save(revisionTestScope, scope)
	check(otherStream, "")
	scope.Current.Sites = nil
	scope.Current.Streams = nil
	save(revisionTestScope, scope)
	check(telemetryStream, "")
	check(otherStream, "")
}

func TestDynamicRoutingL4PendingActivation(t *testing.T) {
	manager, runtime := revisionTestManager(t)
	scope := telemetryStreamScope()
	pending := telemetryStreamScope().Current
	pending.ConfigVersionID = versionR2
	pending.SourceRevision++
	pending.Streams.StreamsV2[0].StreamID = "66666666-6666-4666-8666-666666666667"
	scope.Pending = &dynamicRoutingPending{DeploymentID: versionR2, Release: pending}
	if err := manager.save(revisionTestScope, scope); err != nil {
		t.Fatal(err)
	}
	// The runtime can activate after the index was populated, without a journal write.
	for _, version := range []string{versionR1, versionR2} {
		runtime.active = map[string]string{revisionTestScope: version}
		for i, id := range []string{telemetryStream, pending.Streams.StreamsV2[0].StreamID} {
			want := (i == 0) == (version == versionR1)
			if got, ok := manager.ScopeForSite(id); ok != want || (ok && got != revisionTestScope) {
				t.Fatalf("active version %s, stream %s maps to (%q, %v), want present=%v", version, id, got, ok, want)
			}
		}
	}
}

func BenchmarkDynamicRoutingL4Scope(b *testing.B) {
	manager := &dynamicRoutingManager{root: b.TempDir()}
	if err := manager.save(revisionTestScope, telemetryStreamScope()); err != nil {
		b.Fatal(err)
	}
	manager.ScopeForSite(telemetryStream)
	b.ReportAllocs()
	for b.Loop() {
		manager.ScopeForSite(telemetryStream)
	}
}
