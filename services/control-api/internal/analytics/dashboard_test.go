package analytics

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDashboardHistoryRanksClickHouse(t *testing.T) {
	db := newRankTestDatabase(t)
	db.reset(t)
	applyAllClickHouseMigrations(t, db)
	from := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	seedRankTestData(t, db, from)
	snapshot := time.Now().UTC().Truncate(time.Millisecond)
	var rows []rankAccessRow
	for i := 0; i < 13; i++ {
		event := rankAccessEvent(fmt.Sprintf("batch-%02d", i), from.Add(2*time.Hour), rankTenantA, rankSiteA1, rankNodeA1,
			fmt.Sprintf("batch-%02d.example", i), "/", "2001:db8::1", "", "", 200, 10, 100)
		event.ListenPort = 443
		rows = append(rows, rankAccessRow{AccessEvent: event, IngestedAt: snapshot.Add(-time.Second)})
	}
	// A later version changes both time and site. Filtering the old version
	// first would incorrectly retain it in the original site/window.
	moved := rows[0]
	moved.OccurredAt, moved.SiteID, moved.IngestedAt = from.Add(-time.Hour), rankSiteA2, snapshot
	rows = append(rows, moved)
	insertRankRows(t, db, insertRankAccessSQL, rows)
	client := mustClient(t, Config{Endpoint: db.endpoint, Database: db.name, Username: db.username, Password: db.password}, db.http)
	service, err := NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	platform := Actor{ScopeKind: "platform", Permissions: []string{"platform.admin"}}
	tenant := Actor{ScopeKind: "tenant", TenantID: rankTenantA, Permissions: []string{ReadPermission}}
	for _, tc := range []struct {
		name       string
		actor      Actor
		audience   Audience
		site, node string
	}{
		{"all", platform, AudiencePlatform, "", ""},
		{"tenant", tenant, AudienceTenant, "", ""},
		{"filtered", tenant, AudienceTenant, rankSiteA1, rankNodeA1},
		{"empty", tenant, AudienceTenant, rankSiteB, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := QueryRequest{Audience: tc.audience, From: from, To: from.Add(3 * time.Hour), Timezone: "Asia/Shanghai", SnapshotAt: snapshot, SiteID: tc.site, NodeID: tc.node}
			batch, err := service.DashboardQueries(tc.actor, r)
			if err != nil || batch == nil {
				t.Fatalf("batch: %v", err)
			}
			summary, trend, err := batch.DashboardMetrics(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			wantSummary, err := service.Summary(t.Context(), tc.actor, r)
			if err != nil {
				t.Fatal(err)
			}
			assertRankSummary(t, summary, wantSummary)
			wantTrend, err := service.Trend(t.Context(), tc.actor, r)
			if err != nil || !slices.Equal(trend, wantTrend) {
				t.Fatalf("trend mismatch: %v, got %+v, want %+v", err, trend, wantTrend)
			}
			pages, err := batch.DashboardHistoryRanks(t.Context())
			if err != nil || len(pages) != 4 {
				t.Fatalf("rank batch: %v, %d dimensions", err, len(pages))
			}
			for _, dim := range []RankDimension{RankByDomain, RankByIP, RankByRegion, RankByCarrier} {
				want, err := service.Rank(t.Context(), tc.actor, r, dim, 10, "")
				got := pages[dim]
				if err != nil || !got.SnapshotAt.Equal(want.SnapshotAt) || !slices.Equal(got.Items, want.Items) {
					t.Fatalf("%s mismatch: %v, got %+v, want %+v", dim, err, got, want)
				}
			}
		})
	}
}

func TestDashboardBatchRejectsInvalidAuthorityAndRows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	from := now.Truncate(time.Hour).Add(-time.Hour)
	request := QueryRequest{Audience: AudienceTenant, From: from, To: from.Add(time.Hour), SnapshotAt: now, Timezone: "UTC"}
	actor := Actor{ScopeKind: "tenant", TenantID: rankTenantA, Permissions: []string{ReadPermission}}
	var calls atomic.Int32
	service, err := NewService(newQueryRowCapacityClient(t, nil, &calls, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.DashboardQueries(Actor{}, request); !errors.Is(err, ErrPermissionDenied) {
		t.Fatal(err)
	}
	forbidden := request
	forbidden.Audience = AudiencePlatform
	if _, err := service.DashboardQueries(actor, forbidden); !errors.Is(err, ErrScopeForbidden) {
		t.Fatal(err)
	}
	for _, mutate := range []func(*QueryRequest){
		func(r *QueryRequest) { r.Domain = "example.test" },
		func(r *QueryRequest) { r.SnapshotAt = time.Time{}; r.Timezone = "" },
		func(r *QueryRequest) { r.From = r.From.Add(time.Minute) },
	} {
		invalid := request
		mutate(&invalid)
		if _, err := service.DashboardQueries(actor, invalid); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(err)
		}
	}
	batch, err := service.DashboardQueries(actor, request)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := batch.DashboardMetrics(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("metrics: %v", err)
	}
	if _, err := batch.DashboardHistoryRanks(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ranks: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid or canceled request reached ClickHouse")
	}
	const rank = `{"dim":"ip","key":"a","request_count":1,"response_bytes":1}`
	for _, body := range []string{rank, strings.Replace(rank, `"ip"`, `"url"`, 1), strings.Repeat(rank+"\n", 12), rank + "\n" + rank} {
		batch.client = newQueryRowCapacityClient(t, []byte(body), nil, nil)
		if pages, err := batch.DashboardHistoryRanks(t.Context()); !errors.Is(err, ErrInvalidResponse) || pages != nil {
			t.Fatalf("invalid ranks: %+v, %v", pages, err)
		}
	}
	for _, body := range []string{"", `{"bucket_unix":1}`, `{"bucket_unix":-1,"metric_version":1}`} {
		batch.client = newQueryRowCapacityClient(t, []byte(body), nil, nil)
		if _, points, err := batch.DashboardMetrics(t.Context()); !errors.Is(err, ErrInvalidResponse) || points != nil {
			t.Fatalf("invalid totals: %+v, %v", points, err)
		}
	}
}
