//go:build integration

package site

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func TestSiteAccessReadinessDomainResultsIgnoreAutoDNSFailure(t *testing.T) {
	f := newTrustFixture(t)
	ctx := context.Background()
	actor := f.a.siteActor()
	provider := f.insertVerifiedProvider(f.a, "public-results-cloudflare")
	key := f.key("public-domain-results")
	domains := []string{"first.public.example.test", "second.public.example.test"}
	cname := "edge.cdn.example.test"
	created, err := f.sites.Create(ctx, actor, CreateRequest{IdempotencyKey: key, RequestID: key, DNSProviderID: &provider,
		Fields: SiteFields{Domains: domains, HTTPPorts: []string{"80"}, Origins: []string{"192.0.2.1"},
			CNAME: cname, Enabled: true, Status: StatusActive}})
	if err != nil {
		t.Fatal(err)
	}
	conflict := func(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, string, string) (string, string, bool) {
		return "", "dns_record_conflict", false
	}
	if handled, err := NewAutoDNSWorker(f.sites.store, conflict, nil).RunOnce(ctx); err != nil || handled != 1 {
		t.Fatalf("auto DNS round handled=%d err=%v", handled, err)
	}
	if status := f.autoDNSStatus(actor, created.Site.ID); status == nil || status.State != AutoDNSFailed {
		t.Fatalf("auto DNS task=%+v, want historical failure", status)
	}

	resolver := fakeResolver{cname: map[string]string{
		domains[0]: cname + ".", domains[1]: "old.cdn.example.test.",
	}, ips: map[string][]string{domains[1]: {"198.51.100.7"}}}
	checked, err := f.sites.store.CheckAccessNow(ctx, actor, created.Site.ID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	want := []DNSDomainResult{
		{Domain: domains[0]},
		{Domain: domains[1], Code: DNSPointsElsewhere, Observed: []string{"old.cdn.example.test"}},
	}
	var persisted []byte
	if err := f.pool.QueryRow(ctx, `SELECT results FROM site_dns_resolution_checks WHERE site_id=$1`, created.Site.ID).
		Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	var stored []DNSDomainResult
	if err := json.Unmarshal(persisted, &stored); err != nil || !reflect.DeepEqual(stored, want) {
		t.Fatalf("stored results=%s err=%v, want %+v", persisted, err, want)
	}
	detail, err := f.sites.Get(ctx, actor, created.Site.ID)
	if err != nil || detail.AccessReadiness == nil {
		t.Fatalf("detail readiness=%+v err=%v", detail.AccessReadiness, err)
	}
	list, err := f.sites.List(ctx, actor, ListFilter{Page: 1, Limit: 20})
	if err != nil || len(list.Items) != 1 || list.Items[0].AccessReadiness == nil {
		t.Fatalf("list=%+v err=%v", list.Items, err)
	}
	for name, readiness := range map[string]AccessReadiness{
		"immediate check": checked, "detail": *detail.AccessReadiness, "list": *list.Items[0].AccessReadiness,
	} {
		t.Run(name, func(t *testing.T) {
			var got []DNSDomainResult
			if err := json.Unmarshal(readinessDNSCheckJSON(t, readiness)["domain_results"], &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, stored) {
				t.Fatalf("returned results=%+v, want persisted %+v", got, stored)
			}
		})
	}
	if status := f.autoDNSStatus(actor, created.Site.ID); status == nil || status.State != AutoDNSFailed ||
		status.FailureCode == nil || *status.FailureCode != "dns_record_conflict" {
		t.Fatalf("public check changed auto DNS history: %+v", status)
	}
}
