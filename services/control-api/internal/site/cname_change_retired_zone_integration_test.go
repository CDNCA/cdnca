package site

import (
	"strings"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/cnameallocation"
	"github.com/google/uuid"
)

func TestSiteCNAMEChangeFromRetiredZoneKeepsSelectedDomain(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		otherDefault bool
	}{{"different_default", true}, {"only_non_default_zone", false}} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newCNAMELabelFixture(t)
			ctx := t.Context()
			item := f.createSite(t, "retired-choice.example.com")
			if state, code := f.runIntent(t, *item.CNAMETaskID); state != "succeeded" {
				t.Fatalf("initial intent: %s/%s", state, code)
			}
			f.completeAllocation(t, item.ID)
			before, err := f.service.Get(ctx, f.owner, item.ID)
			if err != nil || before.CNAME == "" {
				t.Fatalf("initial CNAME=%q err=%v", before.CNAME, err)
			}
			if _, err := f.pool.Exec(ctx, `UPDATE dns_zones SET allocation_disabled=true,is_default=false WHERE scope_id=$1`, f.owner.ScopeID); err != nil {
				t.Fatal(err)
			}
			for _, zone := range []struct {
				name      string
				isDefault bool
			}{{"selected.example.com", false}, {"default.example.com", true}} {
				if zone.isDefault && !scenario.otherDefault {
					continue
				}
				if _, err := f.pool.Exec(ctx, `INSERT INTO dns_zones(id,scope_id,provider_id,name,is_default,created_by_user_id,updated_by_user_id)
					SELECT $1,$2,provider_id,$3,$4,$5,$5 FROM dns_zones WHERE scope_id=$2 AND name='cdn.cdnca.com'`,
					uuid.New(), f.owner.ScopeID, zone.name, zone.isDefault, f.owner.UserID); err != nil {
					t.Fatal(err)
				}
			}
			request := cnameallocation.AllocateRequest{TargetScopeID: f.owner.ScopeID, SiteID: item.ID,
				ActorScopeID: f.owner.ScopeID, ActorUserID: f.owner.UserID, Mode: cnameallocation.ModeSite,
				Domain: "selected.example.com", Regenerate: true, ExpectedSiteRevision: before.Revision,
				IdempotencyKey: "retired-selected", RequestID: cnameallocation.RelabelRequestPrefix + "retired-selected"}
			changed, err := f.intents.Allocate(ctx, request)
			if err != nil || changed.Domain != request.Domain || !strings.HasSuffix(changed.Hostname, "."+request.Domain) {
				t.Fatalf("selected domain=%s, allocation=%+v err=%v", request.Domain, changed, err)
			}
			pending, err := f.service.Get(ctx, f.owner, item.ID)
			if err != nil || pending.CNAME != before.CNAME || stringValue(pending.CNAMEState) != "pending" {
				t.Fatalf("pending must preserve working CNAME: %+v err=%v", pending, err)
			}
			replayed, err := f.intents.Allocate(ctx, request)
			if err != nil || !replayed.Replayed || replayed.JobID != changed.JobID || replayed.Hostname != changed.Hostname {
				t.Fatalf("replay=%+v err=%v", replayed, err)
			}
			f.completeAllocation(t, item.ID)
			settled, err := f.service.Get(ctx, f.owner, item.ID)
			if err != nil || settled.CNAME != changed.Hostname || stringValue(settled.CNAMEState) != "done" {
				t.Fatalf("settled=%+v err=%v", settled, err)
			}
			var oldClaims int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM cname_hostname_claims WHERE hostname=$1`, before.CNAME).Scan(&oldClaims); err != nil || oldClaims != 1 {
				t.Fatalf("old claim count=%d err=%v", oldClaims, err)
			}
		})
	}
}
