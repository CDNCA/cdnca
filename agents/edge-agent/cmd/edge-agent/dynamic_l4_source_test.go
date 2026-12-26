package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/dynroute"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/dyntelemetry"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/eventspool"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/l4runtime"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/telemetryclient"
)

type activeL4Fixture struct {
	dynroute.L4Runtime
	active *l4runtime.ConfigV2
	reads  int
}

func (f *activeL4Fixture) ActiveConfigV2(context.Context) (*l4runtime.ConfigV2, error) {
	f.reads++
	return f.active, nil
}

// Use the dynamic runtime and the actual listener files, without a legacy current link.
func TestDynamicL4TailToScopedPublication(t *testing.T) {
	root, state, spoolRoot := telemetrySecureRoot(t), telemetrySecureRoot(t), telemetrySecureRoot(t)
	if err := os.Mkdir(filepath.Join(spoolRoot, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	doc := multiListenerTelemetryDocument()
	stream := &doc.Streams[0]
	stream.ConfigVersionID, stream.ConfigRevision = versionR1, 9
	stream.PackageSubscriptionID = telemetryPlan
	cfg, err := l4runtime.AggregateStreamRuntimeSpecsV2("dynroute-l4-0123456789abcdef0123456789abcdef", 13, doc.Streams)
	if err != nil {
		t.Fatal(err)
	}
	active := &activeL4Fixture{active: &cfg}
	if err := (dynamicRoutingL4{deploymentRoot: root}).prepareTelemetry(cfg); err != nil {
		t.Fatal(err)
	}
	sink := &countingSink{}
	confirmed, draining := true, false
	open := func(version string) *telemetrySourceRunner {
		t.Helper()
		if err := os.WriteFile(filepath.Join(state, "state.json"), []byte(fmt.Sprintf(`{"generation":1,"l4":%q}`, version)), 0600); err != nil {
			t.Fatal(err)
		}
		runtime, err := dynroute.New(dynroute.Config{StateRoot: state, SharedRoot: filepath.Join(state, "shared"), LuaRoot: state,
			OpenResty: "/usr/local/openresty/bin/openresty", WorkerGID: -1, Telemetry: true,
			Registry: dyntelemetry.NewRegistry(), L4: active})
		if err != nil {
			t.Fatal(err)
		}
		shared := dynamicRoutingTelemetrySource(runtime, heldTestNode)
		shared.SubscriptionMinutes, shared.RUMMinutes = nil, nil
		shared.ScopeForStream = func(id, version string) (string, bool) {
			return revisionTestScope, confirmed && id == stream.StreamID && version == versionR1
		}
		shared.L4Draining = func() bool { return draining }
		runner, err := newTelemetrySourceRunner(telemetrySourceConfig{DeploymentRoot: root, SpoolRoot: spoolRoot, EnrollmentNodeID: heldTestNode,
			PollInterval: time.Second, MaxLineBytes: 4096, MaxBatchEvents: 10,
			MaxQuarantineBytes: 64 << 10, DynamicRouting: shared}, sink)
		if err != nil {
			t.Fatal(err)
		}
		return runner
	}
	write := func(id string, protocol l4runtime.Protocol, port int, connection int) {
		t.Helper()
		path, err := l4runtime.L4TelemetryLogPathForIdentity(root, versionR1, stream.StreamID, stream.StreamID, id, protocol, "0.0.0.0", port)
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = fmt.Fprintf(file, `{"time":%q,"connection":"%d","pid":"12","protocol":%q,"server_port":"%d","status":"200","bytes_sent":160,"bytes_received":113,"session_time":0.002,"client":"192.0.2.1","remote_addr":"192.0.2.1","remote_port":"12345","proxy_protocol_port":"","upstream_addr":"192.0.2.2:9000","upstream_connect_time":"0.001","end_reason":""}`+"\n", time.Now().UTC().Format(time.RFC3339), connection, protocol, port)
		if closeErr := file.Close(); err != nil || closeErr != nil {
			t.Fatalf("write=%v close=%v", err, closeErr)
		}
	}
	write(stream.StreamID, l4runtime.ProtocolTCP, 18080, 1)
	udp := stream.AdditionalListeners[1]
	write(udp.ID, udp.Protocol, udp.Port, 2)
	runner := open(cfg.VersionID)
	poll := func() {
		t.Helper()
		if err := runner.syncOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	realRegistry := runner.registryPath
	runner.registryPath = filepath.Join(spoolRoot, "missing", "registry")
	if err := runner.syncOnce(t.Context()); err == nil || len(runner.sources) != 0 || len(sink.events) != 0 {
		t.Fatalf("failed registry update leaked into memory: sources=%d events=%d err=%v", len(runner.sources), len(sink.events), err)
	}
	runner.registryPath = realRegistry
	active.reads = 0
	confirmed = false
	if err := runner.syncOnce(t.Context()); !errors.Is(err, telemetryclient.ErrAttributionUnconfirmed) || len(sink.events) != 0 {
		t.Fatalf("unconfirmed version reached the queue: events=%d err=%v", len(sink.events), err)
	}
	if identities := runner.firewallHitIdentities(); len(identities) != 0 {
		t.Fatalf("stream was treated as an HTTP firewall site: %v", identities)
	}
	confirmed = true
	poll()
	poll()
	if len(runner.sources) != 3 || len(sink.events) != 2 || active.reads != 1 {
		t.Fatalf("sources=%d events=%d runtime reads=%d, want 3/2/1", len(runner.sources), len(sink.events), active.reads)
	}
	runner = open(cfg.VersionID)
	poll()
	if len(sink.events) != 2 || active.reads != 2 {
		t.Fatalf("restart replayed events or skipped validation: events=%d reads=%d", len(sink.events), active.reads)
	}
	for _, ev := range sink.events {
		if ev.Type != eventspool.EventL4Session || ev.TenantID != stream.TenantID ||
			ev.SiteID != stream.StreamID || ev.StreamID != stream.StreamID ||
			ev.ConfigVersionID != versionR1 || ev.ConfigRevision != 9 ||
			ev.PackageSubscriptionID != telemetryPlan || ev.RequestBytes != 113 || ev.ResponseBytes != 160 ||
			ev.L4Log == nil || ev.L4Log.EndReason != "closed" ||
			ev.ListenerID != map[string]string{"tcp": stream.StreamID, "udp": udp.ID}[ev.Protocol] {
			t.Fatalf("wrong session identity or accounting: %+v", ev)
		}
	}
	manager, _ := revisionTestManager(t)
	scope := telemetryStreamScope()
	scope.Current.Streams.TenantID = stream.TenantID
	scope.Current.Streams.StreamsV2[0].TenantID = stream.TenantID
	scope.Current.Streams.StreamsV2[0].StreamID = stream.StreamID
	if err := manager.save(revisionTestScope, scope); err != nil {
		t.Fatal(err)
	}
	gateway := &heldTestGateway{authorized: func(version string) bool { return version == versionR1 }}
	spool, publisher := heldPipelineWithEvents(t, manager, gateway, sink.events)
	if result, err := spool.Flush(t.Context(), publisher, 100); err != nil || result.Published != 2 {
		t.Fatalf("publish=%+v err=%v", result, err)
	}
	runner = open("dynroute-l4-other")
	if err := runner.syncOnce(t.Context()); err == nil {
		t.Fatal("mismatched installed configuration accepted")
	}
	// One failed source must not prevent another listener from making progress.
	primary, err := l4runtime.L4TelemetryLogPathForConfigListener(root, versionR1, cfg.Listeners[0])
	if err != nil {
		t.Fatal(err)
	}
	runner = open(cfg.VersionID)
	if err := os.Chmod(primary, 0644); err != nil {
		t.Fatal(err)
	}
	write(udp.ID, udp.Protocol, udp.Port, 3)
	if err := runner.syncOnce(t.Context()); err == nil || len(sink.events) != 3 || sink.events[2].ListenerID != udp.ID {
		t.Fatalf("failed listener blocked another log: events=%d err=%v", len(sink.events), err)
	}
	if err := os.Chmod(primary, 0600); err != nil {
		t.Fatal(err)
	}
	// A draining worker writes its last session after a withdrawal. Even
	// after a restart the previous scope must be confirmed before advancing.
	active.active = nil
	draining = true
	runner = open("dynroute-l4-none")
	poll()
	write(stream.StreamID, l4runtime.ProtocolTCP, 18080, 4)
	draining, confirmed = false, false
	if err := runner.syncOnce(t.Context()); !errors.Is(err, telemetryclient.ErrAttributionUnconfirmed) || len(sink.events) != 3 {
		t.Fatalf("lost or misattributed retirement: events=%d err=%v", len(sink.events), err)
	}
	runner = open("dynroute-l4-none")
	confirmed = true
	poll()
	poll()
	if len(runner.sources) != 0 || len(sink.events) != 4 {
		t.Fatalf("withdrawn sources=%d events=%d", len(runner.sources), len(sink.events))
	}
}

func TestDynamicL4RegistryWhileFourGenerationsDrain(t *testing.T) {
	root, spool := telemetrySecureRoot(t), telemetrySecureRoot(t)
	dir := filepath.Join(spool, "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	config := telemetrySourceConfig{DeploymentRoot: root, SpoolRoot: spool, EnrollmentNodeID: heldTestNode,
		PollInterval: time.Second, MaxLineBytes: 4096, MaxBatchEvents: 10, MaxQuarantineBytes: 64 << 10,
		DynamicRouting: &dynamicRoutingTelemetry{AccessLogPath: filepath.Join(root, "access.jsonl"), SecurityLogPath: filepath.Join(root, "security.jsonl"),
			Resolve: func([]byte) (eventspool.ResolvedLine, error) {
				return eventspool.ResolvedLine{}, eventspool.ErrLineSkipped
			},
			L4: func(context.Context, string) (string, []l4runtime.ListenerV2, error) { return "", nil, nil },
		},
	}
	runner, err := newTelemetrySourceRunner(config, &countingSink{})
	if err != nil {
		t.Fatal(err)
	}
	desired := make(map[string]telemetrySourceRegistration)
	for generation := 1; generation <= 5; generation++ {
		for port := 10000; port < 10256; port++ {
			version := fmt.Sprintf("00000000-0000-4000-8000-%012d", generation)
			stream := fmt.Sprintf("10000000-0000-4000-8000-%012d", port)
			path, err := l4runtime.L4TelemetryLogPathForIdentity(root, version, stream, stream, stream, l4runtime.ProtocolTCP, "0.0.0.0", port)
			if err != nil {
				t.Fatal(err)
			}
			desired[path] = telemetrySourceRegistration{SourcePath: path, EventType: eventspool.EventL4Session, Identity: eventspool.TrustedIdentity{
				TenantID: telemetryTestTenantID, SiteID: stream, StreamID: stream, ListenerID: stream, EnrollmentNodeID: heldTestNode,
				ConfigVersionID: version, ConfigRevision: uint64(generation), PackageSubscriptionID: telemetryPlan}}
		}
	}
	if err := runner.reconcileSources(desired); err != nil {
		t.Fatal(err)
	}
	recovered, err := newTelemetrySourceRunner(config, &countingSink{})
	if err != nil || len(recovered.sources) != 1280 {
		t.Fatalf("restore failed: %v", err)
	}
	config.DynamicRouting = nil
	legacy, err := newTelemetrySourceRunner(config, &countingSink{})
	if err != nil || len(legacy.sources) != 0 {
		t.Fatalf("dynamic registry leaked into legacy reader: %v", err)
	}
}
