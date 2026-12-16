package analytics

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDashboardCandidateWindows(t *testing.T) {
	var sql string
	var tenant, snapshot string
	client := mustClient(t, Config{Endpoint: "http://127.0.0.1:8123", Database: "analytics_test"}, batchGHTTPClientFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		sql = string(body)
		params := r.URL.Query()
		tenant, snapshot = params.Get("param_tenant_id"), params.Get("param_snapshot_ms")
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, err
	}))
	service, err := NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, tc := range []struct {
		hours  int
		tenant bool
		short  bool
	}{
		{23, true, true}, {24, true, true}, {25, true, true}, {26, true, false},
		{168, true, false}, {720, true, false}, {24, false, false}, {168, false, false},
	} {
		actor := Actor{ScopeKind: "platform", Permissions: []string{"platform.admin"}}
		request := QueryRequest{From: now.Truncate(time.Hour), SnapshotAt: now, Timezone: "America/New_York", Audience: AudiencePlatform}
		request.To = request.From.Add(time.Duration(tc.hours) * time.Hour)
		if tc.tenant {
			actor = Actor{ScopeKind: "tenant", TenantID: rankTenantA, Permissions: []string{ReadPermission}}
			request.Audience = AudienceTenant
		}
		batch, err := service.DashboardQueries(actor, request)
		if err != nil {
			t.Fatal(err)
		}
		checkPlan := func(name string, sources int, fallback, shortAdmin string) {
			t.Helper()
			if tc.hours > 25 {
				if sql != fallback {
					t.Errorf("%s changed for tenant=%t, hours=%d", name, tc.tenant, tc.hours)
				}
				return
			}
			if !tc.tenant {
				if sql != shortAdmin || !strings.Contains(sql, "SETTINGS max_threads=4,") {
					t.Errorf("%s changed for administrator, hours=%d", name, tc.hours)
				}
				return
			}
			if tenant != rankTenantA || snapshot != strconv.FormatInt(now.UnixMilli(), 10) ||
				!strings.Contains(sql, "SETTINGS max_threads=2,") ||
				strings.Count(sql, "PREWHERE tenant_id = toUUID({tenant_id:String})") != 2*sources ||
				strings.Count(sql, "tenant_id = toUUID({tenant_id:String}) AND event_id GLOBAL IN") != sources ||
				strings.Count(sql, "SELECT event_id FROM ") != sources ||
				strings.Count(sql, "GROUP BY tenant_id, event_id") != sources ||
				strings.Count(sql, "tupleElement(max(tuple(ingested_at,") != sources {
				t.Errorf("%s missing tenant prefilters, short query budget or frozen scope for %dh", name, tc.hours)
			}
		}
		_, _, _ = batch.DashboardMetrics(t.Context())
		checkPlan("metrics", 2, dashboardMetricsSQL, dashboardMetricsSQL)
		_, _ = batch.DashboardHistoryRanks(t.Context())
		checkPlan("history", 1, dashboardHistoryRanksSQL, dashboardHistoryRanksSQL)
		metrics, peak := dashboardMetricsSQL, peakBandwidthSourceSQL+dashboardSettingsSQL
		if tc.hours <= 25 {
			metrics = homeMetricsSQL
			peak = homePeakBandwidthSQL
			if tc.tenant {
				metrics, peak = tenantHomeMetricsSQL, tenantHomePeakBandwidthSQL
			}
		}
		_, _, _ = batch.HomeMetrics(t.Context())
		checkPlan("home metrics", 2, dashboardMetricsSQL, metrics)
		_, _ = batch.HomePeakBandwidth(t.Context())
		checkPlan("peak", 1, peakBandwidthSourceSQL+dashboardSettingsSQL, peak)
		sql = ""
		_, err = batch.TenantHomeURLRank(t.Context())
		switch {
		case !tc.tenant && (!errors.Is(err, ErrScopeForbidden) || sql != ""):
			t.Fatal("platform caller reached the tenant URL query")
		case tc.tenant && !tc.short && (!errors.Is(err, ErrInvalidInput) || sql != ""):
			t.Fatal("long window reached the tenant URL query")
		case tc.short && tc.tenant:
			checkPlan("URL", 1, "", "")
		}
	}
}

func TestPlatformHomeCandidatesKeepTenantInKey(t *testing.T) {
	for _, sql := range []string{homeMetricsSQL, homeHistoryRanksSQL, homeURLRankSQL, homePeakBandwidthSQL} {
		sources := strings.Count(sql, "GROUP BY tenant_id, event_id")
		if sources == 0 || strings.Count(sql, "(tenant_id, event_id) GLOBAL IN") != sources ||
			strings.Count(sql, "SELECT tenant_id, event_id FROM ") != sources {
			t.Fatal("platform candidates must distinguish tenants with identical event IDs")
		}
	}
}

func TestDashboardCandidateVersionsClickHouse(t *testing.T) {
	db := newRankTestDatabase(t)
	db.reset(t)
	applyAllClickHouseMigrations(t, db)
	ctx := t.Context()
	for _, table := range []string{"access_events", "access_hourly_facts_v1", "security_hourly_facts_v1"} {
		// Keep all versions visible even when a merge would otherwise win a tie.
		if err := db.execute(ctx, "SYSTEM STOP MERGES "+table, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	client := mustClient(t, Config{Endpoint: db.endpoint, Database: db.name, Username: db.username, Password: db.password}, db.http)
	service, err := NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	service.SetSiteHTTPSPortReader(&fakeHTTPSPorts{ports: map[string][]uint16{rankSiteA1: {443}}})
	from := time.Now().UTC().Truncate(24 * time.Hour).Add(-32 * time.Hour)
	to := from.Add(24 * time.Hour)
	snapshot := to.Add(time.Minute)
	before := from.Add(-time.Millisecond)
	last := to.Add(-time.Millisecond)
	older := snapshot.Add(-time.Millisecond)
	for _, version := range []struct {
		id, tenant   string
		at, ingested time.Time
		bytes        uint64
	}{
		{"shared", rankTenantA, from, older, 100},
		{"shared", rankTenantB, from, snapshot, 200},
		{"out", rankTenantA, from, older, 300},
		{"out", rankTenantA, to, snapshot, 301},
		{"in", rankTenantA, before, older, 400},
		{"in", rankTenantA, last, snapshot, 401},
		{"tie", rankTenantA, last, snapshot, 501},
		{"tie", rankTenantA, last, snapshot, 500},
		{"late", rankTenantA, last, older, 600},
		{"late", rankTenantA, to, snapshot.Add(time.Millisecond), 601},
		{"future", rankTenantA, last, snapshot.Add(time.Millisecond), 700},
		{"after", rankTenantA, to, snapshot, 800},
	} {
		event := rankAccessEvent(version.id, version.at, version.tenant, rankSiteA1, rankNodeA1,
			"candidate.example", "/"+version.id, "2001:db8::1", "CN", "A", 200, 10, version.bytes)
		event.ListenPort = 443
		security := rankSecurityEvent(version.id, version.at, version.tenant, rankSiteA1, rankNodeA1, "block")
		insertRankRows(t, db, insertRankAccessSQL, []rankAccessRow{{AccessEvent: event, IngestedAt: version.ingested}})
		insertRankRows(t, db, insertRankSecuritySQL, []rankSecurityRow{{SecurityEvent: security, IngestedAt: version.ingested}})
	}
	for _, table := range []string{"access_hourly_facts_v1", "security_hourly_facts_v1"} {
		if err := db.execute(ctx, "INSERT INTO "+table+" SELECT * REPLACE (toUInt16(2) AS metric_version, 'v2' AS event_id) FROM "+table+" WHERE event_id='shared'", true, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		audience     Audience
		tenant       string
		count, bytes uint64
	}{
		{AudienceTenant, rankTenantA, 4, 1602}, {AudienceTenant, rankTenantB, 1, 200},
		{AudienceTenant, rankTenantC, 0, 0}, {AudiencePlatform, "", 5, 1802}, {AudiencePlatform, rankTenantA, 4, 1602},
	} {
		actor := Actor{ScopeKind: "platform", Permissions: []string{"platform.admin"}}
		request := QueryRequest{Audience: tc.audience, TenantID: tc.tenant, From: from, To: to, Timezone: "Asia/Shanghai", SnapshotAt: snapshot}
		if tc.audience == AudienceTenant {
			actor = Actor{ScopeKind: "tenant", TenantID: tc.tenant, Permissions: []string{ReadPermission}}
			request.TenantID = ""
		}
		batch, err := service.DashboardQueries(actor, request)
		if err != nil {
			t.Fatal(err)
		}
		got, points, err := batch.HomeMetrics(ctx)
		if err != nil || got.RequestCount != tc.count || got.SecurityEventRows != tc.count || got.ResponseBytes != tc.bytes {
			t.Fatalf("%+v: metrics=%+v err=%v", tc, got, err)
		}
		want, oldPoints, err := batch.metrics(ctx, dashboardMetricsSQL)
		if err != nil || !slices.Equal(points, oldPoints) {
			t.Fatalf("%+v: trend mismatch: %v", tc, err)
		}
		assertRankSummary(t, got, want)
		peak, err := batch.HomePeakBandwidth(ctx)
		if err != nil {
			t.Fatal(err)
		}
		oldPeak, err := service.PeakBandwidth(ctx, actor, request)
		if err != nil || peak != oldPeak {
			t.Fatalf("%+v: peak=%v want=%v err=%v", tc, peak, oldPeak, err)
		}
		if tc.audience == AudiencePlatform {
			if _, err := batch.TenantHomeURLRank(ctx); !errors.Is(err, ErrScopeForbidden) {
				t.Fatal("platform tenant filter is not a tenant session")
			}
			continue
		}
		pages, err := batch.DashboardHistoryRanks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pages[RankByURL], err = batch.TenantHomeURLRank(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, dim := range []RankDimension{RankByDomain, RankByIP, RankByRegion, RankByCarrier, RankByURL} {
			page, err := service.Rank(ctx, actor, request, dim, 10, "")
			if err != nil || !slices.Equal(pages[dim].Items, page.Items) || !pages[dim].SnapshotAt.Equal(snapshot) {
				t.Fatalf("%+v: %s mismatch, got %+v want %+v err=%v", tc, dim, pages[dim], page, err)
			}
		}
		if tc.tenant == rankTenantA {
			batch.params.Set("max_rows_in_set", "1")
			batch.params.Set("set_overflow_mode", "break")
			if _, _, err := batch.DashboardMetrics(ctx); err == nil {
				t.Fatal("truncated candidate set accepted")
			}
		}
	}
}
