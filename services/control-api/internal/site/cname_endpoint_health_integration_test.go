//go:build integration

package site

import (
	"slices"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/cnameallocation"
	"github.com/cdnca/cdnca/services/control-api/internal/nodescheduler"
	"github.com/google/uuid"
)

// Initial frozen targets and subsequent retargets use the same per-IP
// publication policy without changing the hostname or the original snapshot.
func TestCNAMEEndpointHealthFrozenAndRetarget(t *testing.T) {
	f := newRetargetFixture(t, nodescheduler.FailoverPrimaryOffline, []nodescheduler.Endpoint{
		{Address: "192.0.2.91"}, {Address: "192.0.2.92"},
	})
	f.now = time.Now().UTC().Truncate(time.Microsecond)
	f.exec(`UPDATE nodes SET management_settings=jsonb_set(management_settings,
		'{secondary_ips}','["192.0.2.92"]') WHERE id=$1`, f.endpoints[0].NodeID)
	f.endpoints[1].NodeID = f.endpoints[0].NodeID
	f.putGroup(nodescheduler.FailoverPrimaryOffline, "same-node-health")

	sequences := map[uuid.UUID]int64{}
	probe := func(id uuid.UUID, healthy bool, count int) {
		t.Helper()
		for range count {
			f.now = f.now.Add(time.Millisecond)
			sequences[id]++
			if _, err := f.scheduler.RecordProbe(f.ctx, nodescheduler.ProbeRequest{TenantScopeID: f.tenant.scopeID,
				GroupID: f.group.GroupID, Revision: f.group.Revision, EndpointID: id, Sequence: sequences[id],
				ObservedAt: f.now, Healthy: healthy}); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, b := f.endpoints[0].ID, f.endpoints[1].ID
	probe(a, false, 3)
	probe(b, true, 3)
	if frozen := f.createSite(); !slices.Equal(frozen, []string{"192.0.2.92"}) {
		t.Fatalf("initial frozen A=%v, want only the healthy address", frozen)
	}
	hostname := f.allocation.Hostname
	if hostname == "" {
		t.Fatal("allocation has no hostname")
	}
	plan := func(want int, addresses ...string) cnameallocation.Retarget {
		t.Helper()
		target, open := f.plan(want)
		if addresses == nil {
			if open {
				t.Fatalf("unexpected retarget: %+v", target)
			}
			return cnameallocation.Retarget{}
		}
		if !open || !slices.Equal(target.Values.A, addresses) || target.OwnerName != hostname {
			t.Fatalf("retarget=%+v, want %s A=%v", target, hostname, addresses)
		}
		return target
	}
	plan(0)
	probe(a, true, 2)
	plan(0)
	probe(a, true, 1)
	f.commit(plan(1, "192.0.2.91", "192.0.2.92"))
	probe(b, false, 3)
	f.commit(plan(1, "192.0.2.91"))
	probe(a, false, 3)
	f.commit(plan(1, "192.0.2.91", "192.0.2.92"))
	plan(0)

	var groupID uuid.UUID
	var frozen []string
	if err := f.pool.QueryRow(f.ctx, `SELECT node_group_id,target_a FROM cname_allocation_targets WHERE job_id=$1`,
		f.allocation.JobID).Scan(&groupID, &frozen); err != nil {
		t.Fatal(err)
	}
	if groupID != f.group.GroupID || !slices.Equal(frozen, []string{"192.0.2.92"}) {
		t.Fatalf("retarget changed frozen group=%s A=%v", groupID, frozen)
	}
	allocation, err := f.cname.Get(f.ctx, f.tenant.scopeID, f.siteID)
	if err != nil || allocation.Hostname != hostname {
		t.Fatalf("retarget changed hostname %q: %+v %v", hostname, allocation, err)
	}
}
