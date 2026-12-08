//go:build integration

package nodescheduler

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/google/uuid"
)

// A healthy address of a multi-IP node must not keep its failed sibling in DNS.
// The node itself remains active and unheld throughout this regression.
func TestEndpointHealthDNSPublished(t *testing.T) {
	fixture := newIntegrationFixture(t)
	fixture.clock.Set(time.Now().UTC().Truncate(time.Microsecond))
	ctx := t.Context()
	nodeID := uuid.New()
	if _, err := fixture.pool.Exec(ctx, `INSERT INTO nodes(id,scope_id,name,admin_state,created_by_user_id,display_id,
		ipv4) VALUES($1,$2,'multi-ip','active',$3,1,'192.0.2.10')`,
		nodeID, fixture.actor.ScopeID, fixture.actor.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.pool.Exec(ctx, `UPDATE nodes SET management_settings=jsonb_set(management_settings,
		'{secondary_ips}','["192.0.2.11"]') WHERE id=$1`, nodeID); err != nil {
		t.Fatal(err)
	}
	left, right := testEndpoint("192.0.2.10", 443, 0, 100), testEndpoint("192.0.2.11", 443, 0, 100)
	left.NodeID, right.NodeID = nodeID, nodeID
	group, err := fixture.service.PutGroup(ctx, fixture.actor, PutGroupRequest{
		GroupID: uuid.New(), Name: "multi-ip", Endpoints: []Endpoint{left, right},
		IdempotencyKey: "multi-ip", RequestID: "multi-ip",
	})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := int64(1); sequence <= 3; sequence++ {
		fixture.clock.Set(fixture.clock.Now().Add(time.Millisecond))
		for index, endpoint := range []Endpoint{left, right} {
			_, err := fixture.service.RecordProbe(ctx, ProbeRequest{TenantScopeID: fixture.actor.ScopeID,
				GroupID: group.Group.GroupID, Revision: 1, EndpointID: endpoint.ID, Sequence: sequence,
				ObservedAt: fixture.clock.Now(), Healthy: index == 0})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var published []string
	if err := fixture.pool.QueryRow(ctx, `SELECT COALESCE(array_agg(host(address) ORDER BY address), '{}')
		FROM node_line_endpoint_published WHERE line_group_id=$1 AND config_revision=1 AND published`,
		group.Group.GroupID).Scan(&published); err != nil {
		t.Fatal(err)
	}
	if len(published) != 1 || published[0] != left.Address {
		t.Fatalf("fresh unhealthy IP remains in DNS: got %v, want [%s]", published, left.Address)
	}
}

// Keep carrier/family fail-open and administrator controls independent of a
// fresh per-address verdict. The probe service supplies the real thresholds.
func TestEndpointHealthDNSCompatibility(t *testing.T) {
	fixture := newIntegrationFixture(t)
	ctx := t.Context()
	serial := 0
	caseT := t
	type endpointSpec struct {
		address, carrier string
		priority         int
		enabled          bool
	}
	makeGroup := func(name string, specs []endpointSpec, when time.Time) (LineGroupRevision, uuid.UUID) {
		caseT.Helper()
		fixture.clock.Set(when)
		serial++
		nodeID := uuid.New()
		var v4, v6 any
		secondary := []string{}
		for _, spec := range specs {
			if strings.Contains(spec.address, ":") {
				if v6 == nil {
					v6 = spec.address
				} else {
					secondary = append(secondary, spec.address)
				}
			} else if v4 == nil {
				v4 = spec.address
			} else {
				secondary = append(secondary, spec.address)
			}
		}
		if _, err := fixture.pool.Exec(ctx, `INSERT INTO nodes(id,scope_id,name,admin_state,created_by_user_id,display_id,ipv4,ipv6) VALUES($1,$2,$3,'active',$4,$5,$6::inet,$7::inet)`, nodeID, fixture.actor.ScopeID, name, fixture.actor.UserID, serial, v4, v6); err != nil {
			caseT.Fatal(err)
		}
		raw, _ := json.Marshal(secondary)
		if _, err := fixture.pool.Exec(ctx, `UPDATE nodes SET management_settings=jsonb_set(management_settings,'{secondary_ips}',$2::jsonb) WHERE id=$1`, nodeID, string(raw)); err != nil {
			caseT.Fatal(err)
		}
		endpoints := make([]Endpoint, len(specs))
		for i, spec := range specs {
			endpoints[i] = testEndpoint(spec.address, 443, spec.priority, 100)
			endpoints[i].NodeID = nodeID
			endpoints[i].Carrier = spec.carrier
			endpoints[i].Enabled = spec.enabled
		}
		result, err := fixture.service.PutGroup(ctx, fixture.actor, PutGroupRequest{GroupID: uuid.New(), Name: name, Endpoints: endpoints, IdempotencyKey: name, RequestID: name})
		if err != nil {
			caseT.Fatal(err)
		}
		return result.Group, nodeID
	}
	probe := func(group LineGroupRevision, index int, healthy bool, times int) {
		caseT.Helper()
		var sequence int64
		if err := fixture.pool.QueryRow(ctx, `SELECT last_sequence FROM node_line_endpoint_health WHERE line_group_id=$1 AND config_revision=$2 AND endpoint_id=$3`, group.GroupID, group.Revision, group.Endpoints[index].ID).Scan(&sequence); err != nil {
			caseT.Fatal(err)
		}
		for n := 0; n < times; n++ {
			fixture.clock.Set(fixture.clock.Now().Add(time.Millisecond))
			sequence++
			if _, err := fixture.service.RecordProbe(ctx, ProbeRequest{TenantScopeID: fixture.actor.ScopeID, GroupID: group.GroupID, Revision: group.Revision, EndpointID: group.Endpoints[index].ID, Sequence: sequence, ObservedAt: fixture.clock.Now(), Healthy: healthy}); err != nil {
				caseT.Fatal(err)
			}
		}
	}
	expect := func(group LineGroupRevision, want ...string) {
		caseT.Helper()
		var got []string
		if err := fixture.pool.QueryRow(ctx, `SELECT COALESCE(array_agg(host(address) ORDER BY address), '{}') FROM node_line_endpoint_published WHERE line_group_id=$1 AND config_revision=$2 AND published`, group.GroupID, group.Revision).Scan(&got); err != nil {
			caseT.Fatal(err)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			caseT.Fatalf("%s DNS=%v want=%v", group.Name, got, want)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	t.Run("failure and recovery thresholds", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("threshold", []endpointSpec{{"192.0.2.31", "", 0, true}, {"192.0.2.32", "", 0, true}}, now)
		probe(g, 0, true, 3)
		probe(g, 1, false, 2)
		expect(g, "192.0.2.31", "192.0.2.32")
		probe(g, 1, false, 1)
		expect(g, "192.0.2.31")
		probe(g, 1, true, 2)
		expect(g, "192.0.2.31")
		probe(g, 1, true, 1)
		expect(g, "192.0.2.31", "192.0.2.32")
		probe(g, 0, false, 3)
		probe(g, 1, false, 3)
		expect(g, "192.0.2.31", "192.0.2.32")
	})
	t.Run("primary standby and restoration", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("standby", []endpointSpec{{"192.0.2.41", "", 0, true}, {"192.0.2.42", "", 1, true}}, now)
		probe(g, 0, true, 3)
		probe(g, 1, true, 3)
		expect(g, "192.0.2.41")
		probe(g, 0, false, 3)
		expect(g, "192.0.2.42")
		probe(g, 0, true, 3)
		expect(g, "192.0.2.41")
	})
	t.Run("backup count mode uses fresh per IP availability", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("backup-count", []endpointSpec{{"192.0.2.44", "", 0, true}, {"192.0.2.45", "", 1, true}, {"192.0.2.46", "", 1, true}}, now)
		updated, err := fixture.service.PutGroup(ctx, fixture.actor, PutGroupRequest{GroupID: g.GroupID, ExpectedRevision: 1, Name: g.Name, Endpoints: g.Endpoints, FailoverMode: FailoverOnlineLessThanBackupCount, IdempotencyKey: "backup-count-mode", RequestID: "backup-count-mode"})
		if err != nil {
			t.Fatal(err)
		}
		g = updated.Group
		for i := range g.Endpoints {
			probe(g, i, true, 3)
		}
		expect(g, "192.0.2.44", "192.0.2.45", "192.0.2.46")
		probe(g, 1, false, 3)
		expect(g, "192.0.2.44", "192.0.2.46")
		probe(g, 1, true, 3)
		expect(g, "192.0.2.44", "192.0.2.45", "192.0.2.46")
	})
	t.Run("IPv6 bad address is removed independently of IPv4 fallback", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("ipv6-filter", []endpointSpec{{"192.0.2.47", "", 0, true}, {"2001:db8::47", "", 0, true}, {"2001:db8::48", "", 0, true}}, now)
		for i, e := range g.Endpoints {
			probe(g, i, e.Address == "2001:db8::47", 3)
		}
		expect(g, "192.0.2.47", "2001:db8::47")
	})
	t.Run("family and carrier have independent fallback", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("carrier-family", []endpointSpec{{"192.0.2.51", "电信", 0, true}, {"192.0.2.52", "电信", 0, true}, {"192.0.2.53", "联通", 0, true}, {"2001:db8::51", "电信", 0, true}, {"2001:db8::52", "电信", 0, true}}, now)
		for i := range g.Endpoints {
			probe(g, i, i == 0, 3)
		}
		expect(g, "192.0.2.51", "192.0.2.53", "2001:db8::51", "2001:db8::52")
	})
	t.Run("disabled addresses never enter fallback", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("disabled", []endpointSpec{{"192.0.2.61", "", 0, false}, {"192.0.2.62", "", 0, true}}, now)
		probe(g, 0, true, 3)
		probe(g, 1, false, 3)
		expect(g, "192.0.2.62")
	})
	t.Run("unknown and stale keep legacy publication", func(t *testing.T) {
		caseT = t
		g, _ := makeGroup("unknown", []endpointSpec{{"192.0.2.71", "", 0, true}, {"192.0.2.72", "", 0, true}}, now)
		expect(g, "192.0.2.71", "192.0.2.72")
		stale, _ := makeGroup("stale", []endpointSpec{{"192.0.2.73", "", 0, true}, {"192.0.2.74", "", 0, true}}, now.Add(-time.Hour))
		probe(stale, 0, true, 3)
		probe(stale, 1, false, 3)
		expect(stale, "192.0.2.73", "192.0.2.74")
	})
	t.Run("node hold remains separate from one failed address", func(t *testing.T) {
		caseT = t
		g, nodeID := makeGroup("node-hold", []endpointSpec{{"192.0.2.81", "", 0, true}, {"192.0.2.82", "", 0, true}}, now)
		// In a family with no other node, existing held-all fail-open stays intact.
		if _, err := fixture.pool.Exec(ctx, `INSERT INTO node_serving_holds(node_id,source,held,reason_code,revision,held_since,changed_at,updated_at) VALUES($1,'availability_monitor',true,'probe_unhealthy',1,clock_timestamp(),clock_timestamp(),clock_timestamp())`, nodeID); err != nil {
			caseT.Fatal(err)
		}
		expect(g, "192.0.2.81", "192.0.2.82")
		if _, err := fixture.pool.Exec(ctx, `UPDATE nodes SET admin_state='disabled',revision=revision+1,updated_at=clock_timestamp() WHERE id=$1`, nodeID); err != nil {
			caseT.Fatal(err)
		}
		expect(g)
	})
}

func TestEndpointHealthDNSMigration715RoundTrip(t *testing.T) {
	fixture := newIntegrationFixture(t)
	ctx := t.Context()
	nodeID := uuid.New()
	if _, err := fixture.pool.Exec(ctx, `INSERT INTO nodes(id,scope_id,name,admin_state,created_by_user_id,display_id,ipv4) VALUES($1,$2,'rollback','active',$3,1,'192.0.2.91')`, nodeID, fixture.actor.ScopeID, fixture.actor.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.pool.Exec(ctx, `UPDATE nodes SET management_settings=jsonb_set(management_settings,'{secondary_ips}','["192.0.2.92"]') WHERE id=$1`, nodeID); err != nil {
		t.Fatal(err)
	}
	a, b := testEndpoint("192.0.2.91", 443, 0, 100), testEndpoint("192.0.2.92", 443, 0, 100)
	a.NodeID, b.NodeID = nodeID, nodeID
	fixture.clock.Set(time.Now().UTC().Truncate(time.Microsecond))
	result, err := fixture.service.PutGroup(ctx, fixture.actor, PutGroupRequest{GroupID: uuid.New(), Name: "rollback", Endpoints: []Endpoint{a, b}, IdempotencyKey: "rollback", RequestID: "rollback"})
	if err != nil {
		t.Fatal(err)
	}
	for seq := int64(1); seq <= 3; seq++ {
		fixture.clock.Set(fixture.clock.Now().Add(time.Millisecond))
		for i, e := range []Endpoint{a, b} {
			if _, err := fixture.service.RecordProbe(ctx, ProbeRequest{TenantScopeID: fixture.actor.ScopeID, GroupID: result.Group.GroupID, Revision: 1, EndpointID: e.ID, Sequence: seq, ObservedAt: fixture.clock.Now(), Healthy: i == 0}); err != nil {
				t.Fatal(err)
			}
		}
	}
	assert := func(want int) {
		t.Helper()
		var got int
		var granted bool
		if err := fixture.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE published),has_table_privilege('cdnca_control_app','node_line_endpoint_published','SELECT') AND has_table_privilege('cdnca_control_runtime','node_line_endpoint_published','SELECT') FROM node_line_endpoint_published WHERE line_group_id=$1`, result.Group.GroupID).Scan(&got, &granted); err != nil || got != want || !granted {
			t.Fatalf("published=%d grants=%v err=%v want=%d", got, granted, err, want)
		}
	}
	assert(1)
	if err := databasetest.MigrateThrough(ctx, fixture.pool, "down", 715); err != nil {
		t.Fatal(err)
	}
	assert(2)
	if err := databasetest.MigrateThrough(ctx, fixture.pool, "up", 715); err != nil {
		t.Fatal(err)
	}
	assert(1)
	var endpoints, health int
	if err := fixture.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM node_line_endpoints WHERE line_group_id=$1),(SELECT count(*) FROM node_line_endpoint_health WHERE line_group_id=$1)`, result.Group.GroupID).Scan(&endpoints, &health); err != nil || endpoints != 2 || health != 2 {
		t.Fatalf("roundtrip changed endpoint/probe facts %d/%d %v", endpoints, health, err)
	}
}
