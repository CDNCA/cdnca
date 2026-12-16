package analytics

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestDashboardHomeClickHouse(t *testing.T) {
	db := newRankTestDatabase(t)
	db.reset(t)
	applyAllClickHouseMigrations(t, db)
	client := mustClient(t, Config{Endpoint: db.endpoint, Database: db.name, Username: db.username, Password: db.password}, db.http)
	service, err := NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	service.SetSiteHTTPSPortReader(&fakeHTTPSPorts{ports: map[string][]uint16{rankSiteA1: {443}}})
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Add(-8 * time.Hour)
	end := midnight.Add(17 * time.Minute)
	start := end.Add(-30 * time.Minute)
	snapshot := end.Add(3*time.Second + 123*time.Millisecond)
	var access []rankAccessRow
	for i, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end, midnight, midnight, midnight} {
		event := rankAccessEvent(fmt.Sprintf("access-%d", i), at, rankTenantA, rankSiteA1, rankNodeA1, fmt.Sprintf("item-%d.example", i), "/test", "2001:db8::1", "CN", "A", 200, 5, 450)
		event.ListenPort = 443
		row := rankAccessRow{AccessEvent: event, IngestedAt: snapshot}
		switch i {
		case 4:
			row.IngestedAt = snapshot.Add(time.Millisecond)
		case 5:
			row.SiteID = rankSiteA2
		case 6:
			row.NodeID = rankNodeA2
		}
		access = append(access, row)
	}
	insertRankRows(t, db, insertRankAccessSQL, access)
	var security []rankSecurityRow
	for i, ip := range []string{"1", "1", "2", "3", "4", "5", "6"} {
		event := rankSecurityEvent(fmt.Sprintf("block-%d", i), midnight.Add(time.Duration(i)*time.Hour), rankTenantA, rankSiteA1, rankNodeA1, "block")
		event.ClientIP = "2001:db8::" + ip
		event.EventType = "global_firewall"
		row := rankSecurityRow{SecurityEvent: event, IngestedAt: snapshot}
		switch i {
		case 2:
			row.EventType, row.Action = "cc", "temporary_ban"
		case 3:
			row.Action = "log"
		case 4:
			row.NodeID = rankNodeA2
		case 5:
			row.IngestedAt = snapshot.Add(time.Millisecond)
		case 6:
			row.SiteID = rankSiteA2
		}
		security = append(security, row)
	}
	insertRankRows(t, db, insertRankSecuritySQL, security)
	actor := Actor{ScopeKind: "platform", Permissions: []string{"platform.admin"}}
	for _, site := range []string{rankSiteA1, rankSiteB} {
		request := QueryRequest{Audience: AudiencePlatform, From: midnight, To: midnight.Add(24 * time.Hour), SnapshotAt: snapshot, Timezone: "Asia/Shanghai", SiteID: site, NodeID: rankNodeA1}
		batch, err := service.DashboardQueries(actor, request)
		if err != nil {
			t.Fatal(err)
		}
		pages, err := batch.HomeHistoryRanks(t.Context())
		if err != nil || len(pages) != 3 {
			t.Fatalf("home ranks: %d, %v", len(pages), err)
		}
		pages[RankByURL], err = batch.HomeURLRank(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ranks := request
		ranks.From, ranks.To = start, end
		for _, dim := range []RankDimension{RankByDomain, RankByURL, RankByIP, RankByRegion} {
			want, err := service.Rank(t.Context(), actor, ranks, dim, 10, "")
			got := pages[dim]
			if err != nil || !got.SnapshotAt.Equal(snapshot) || !slices.Equal(got.Items, want.Items) {
				t.Fatalf("%s: got %+v want %+v err=%v", dim, got, want, err)
			}
		}
		peak, err := batch.HomePeakBandwidth(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		wantPeak, err := service.PeakBandwidth(t.Context(), actor, request)
		if err != nil || peak != wantPeak {
			t.Fatalf("peak=%v want=%v err=%v", peak, wantPeak, err)
		}
		count, points, err := batch.DashboardBlockedIPs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		wantCount, err := service.BlockedIPCount(t.Context(), actor, request)
		if err != nil || count != wantCount {
			t.Fatalf("count=%d want=%d err=%v", count, wantCount, err)
		}
		wantPoints, err := service.BlockedIPTrend(t.Context(), actor, request)
		if err != nil || points == nil || !slices.Equal(points, wantPoints) {
			t.Fatalf("points=%v want=%v err=%v", points, wantPoints, err)
		}
		if site == rankSiteA1 && (count != 2 || len(points) != 3 || len(pages[RankByDomain].Items) != 2) ||
			site == rankSiteB && (count != 0 || len(points) != 0 || len(pages[RankByDomain].Items) != 0) {
			t.Fatalf("unexpected filtered facts for %s: count=%d points=%v ranks=%v", site, count, points, pages)
		}
	}
}
