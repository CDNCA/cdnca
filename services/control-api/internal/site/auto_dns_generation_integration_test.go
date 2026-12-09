//go:build integration

package site

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func TestSiteAutoDNSGenerationFollowsSyncAndReadback(t *testing.T) {
	f := newTrustFixture(t)
	ctx := context.Background()
	actor := f.a.siteActor()
	provider := f.insertVerifiedProvider(f.a, "generation-cloudflare")
	key := f.key("generation-site")
	created, err := f.sites.Create(ctx, actor, CreateRequest{IdempotencyKey: key, RequestID: key, DNSProviderID: &provider,
		Fields: SiteFields{Domains: []string{"generation.example.test"}, HTTPPorts: []string{"80"},
			Origins: []string{"192.0.2.1"}, CNAME: "edge.cdn.example.test", Enabled: true, Status: StatusActive}})
	if err != nil {
		t.Fatal(err)
	}
	worker := NewAutoDNSWorker(f.sites.store, func(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, string, string) (string, string, bool) {
		return "", "", false
	}, nil)
	readGeneration := func(status *AutoDNSStatus) int64 {
		t.Helper()
		raw, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		var projected struct{ Generation int64 }
		if err := json.Unmarshal(raw, &projected); err != nil || projected.Generation < 1 {
			t.Fatalf("task lacks a positive generation: %s err=%v", raw, err)
		}
		var stored int64
		if err := f.pool.QueryRow(ctx, `SELECT generation FROM site_auto_dns_tasks WHERE site_id=$1`, created.Site.ID).Scan(&stored); err != nil || stored != projected.Generation {
			t.Fatalf("projected generation=%d stored=%d err=%v", projected.Generation, stored, err)
		}
		return projected.Generation
	}
	previous := int64(0)
	for round := range 3 {
		pending := f.autoDNSStatus(actor, created.Site.ID)
		if round > 0 {
			requestID := f.key("resync")
			status, err := f.sites.SyncAutoDNS(ctx, actor, SyncAutoDNSRequest{SiteID: created.Site.ID, RequestID: requestID})
			if err != nil {
				t.Fatal(err)
			}
			pending = &status
		}
		if pending == nil || pending.State != AutoDNSPending {
			t.Fatalf("round %d pending=%+v", round, pending)
		}
		generation := readGeneration(pending)
		if generation <= previous {
			t.Fatalf("generation did not advance: previous=%d current=%d", previous, generation)
		}
		if handled, err := worker.RunOnce(ctx); err != nil || handled != 1 {
			t.Fatalf("round %d handled=%d err=%v", round, handled, err)
		}
		list, err := f.sites.List(ctx, actor, ListFilter{Page: 1, Limit: 20})
		if err != nil || len(list.Items) != 1 || list.Items[0].AutoDNS == nil || list.Items[0].AutoDNS.State != AutoDNSDone || readGeneration(list.Items[0].AutoDNS) != generation {
			t.Fatalf("round %d list readback err=%v", round, err)
		}
		previous = generation
	}
}
