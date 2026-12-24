//go:build integration

package marketsupply

import (
	"errors"
	"testing"
	"time"

	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
	"github.com/cdnca/cdnca/services/control-api/internal/nodescheduler"
	"github.com/google/uuid"
)

func TestRemoveOneOfTwoDisabledSupplyNodes(t *testing.T) {
	pool := marketSupplyPool(t)
	ctx := t.Context()
	platform := platformScope(t, pool)
	seller := seedSeller(t, pool, platform)
	groups := NewSupplyGroups(pool, nodescheduler.NewService(pool, time.Now), staticFeatures{})
	caps := capabilitySnapshot(t, map[agentv1.CapabilityName]uint32{agentv1.CapabilityName_CAPABILITY_NAME_MARKET_PROBE: 1})
	var ids []uuid.UUID
	for _, ip := range []string{"8.8.4.141", "8.8.4.142", "8.8.4.143"} {
		ids = append(ids, seedSupplyNode(t, pool, platform, seller.UserID, ip, "HK", "BGP", caps, false))
	}
	put := func(group SupplyGroup, nodes []uuid.UUID) (SupplyGroup, error) {
		return groups.Put(ctx, seller, SupplyGroupWrite{GroupID: group.ID, ExpectedRevision: group.Revision, Name: "remove-disabled", NodeIDs: nodes, IdempotencyKey: uuid.NewString(), RequestID: uuid.NewString()})
	}
	group, err := put(SupplyGroup{}, ids)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, pool, `UPDATE nodes SET admin_state='disabled',revision=revision+1 WHERE id=ANY($1::uuid[])`, ids[:2])
	if _, err := put(SupplyGroup{}, ids); !errors.Is(err, ErrSupplyNodeUnusable) {
		t.Fatalf("disabled create: %v", err)
	}
	updated, err := put(group, ids[1:])
	if err != nil {
		t.Fatalf("remove one disabled node: %v", err)
	}
	got, err := groups.Get(ctx, seller, group.ID)
	if err != nil || len(got.Nodes) != 2 || got.Revision != group.Revision+1 {
		t.Fatalf("read back: %+v %v", got, err)
	}
	for _, n := range got.Nodes {
		if n.NodeID == ids[0] {
			t.Fatal("removed node still present")
		}
	}
	if _, err := put(updated, ids); !errors.Is(err, ErrSupplyNodeUnusable) {
		t.Fatalf("disabled re-add: %v", err)
	}
}
