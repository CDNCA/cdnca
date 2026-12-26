package telemetryclient

import (
	"errors"
	"testing"

	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

func TestStreamVersionScopeAtHeadAndOnWire(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		stream, version, oldScope, currentScope := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
		dialer, sent, cleanup := ackingGateway(t)
		defer cleanup()
		cfg := DefaultConfig()
		cfg.NodeID, cfg.BootID, cfg.Cursor = testNodeID, uuid.NewString(), &fixedCursor{}
		cfg.ScopedRecords = true
		cfg.ScopeForSite = siteScopes{stream: currentScope}.lookup
		confirmed, held := false, false
		cfg.ScopeForStream = func(id, v string) (string, bool) { return oldScope, confirmed && id == stream && v == version }
		cfg.HeldVersion = func(scope, v string) bool { return held && scope == oldScope && v == version }
		client, err := New(cfg, dialer)
		if err != nil {
			t.Fatal(err)
		}
		first := scopedTestRecord(t, 1, "l4_session.v1", testTenantID, stream)
		first.Payload, err = proto.Marshal(&agentv1.L4SessionEnvelopeV1{SiteId: stream, ConfigVersionId: version, TenantId: testTenantID})
		if err != nil {
			t.Fatal(err)
		}
		if trusted {
			first.trusted, first.siteID, first.configVersionID = true, stream, version
		}
		batch := Batch{Records: []Record{first, scopedTestRecord(t, 2, "access.v1", testTenantID, stream)}}
		for _, held = range []bool{false, true} {
			if _, err := client.Send(t.Context(), batch); !errors.Is(err, ErrAttributionUnconfirmed) || client.session != nil || len(sent()) != 0 {
				t.Fatalf("trusted=%t held=%t: unconfirmed head opened session or sent records: %v", trusted, held, err)
			}
			confirmed = true
		}
		held = false
		ack, err := client.Send(t.Context(), batch)
		if err != nil || ack.Accepted != 2 {
			t.Fatalf("trusted=%t: ack=%+v err=%v", trusted, ack, err)
		}
		got := sent()
		if len(got) != 1 || len(got[0].Records) != 2 || got[0].Records[0].GetConfigurationScopeId() != oldScope || got[0].Records[1].GetConfigurationScopeId() != currentScope {
			t.Fatalf("trusted=%t: incorrect L4/HTTP binding", trusted)
		}
	}
}
