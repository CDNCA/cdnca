package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/analytics"
	"github.com/google/uuid"
)

func TestPostgresAdminHomeKeepsOperationsAndScopesToday(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	q, err := NewFilteredQuery(AudienceAdmin, "previous_month", "Asia/Shanghai", uuid.NewString(), uuid.NewString(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	full, err := f.store.Admin(t.Context(), f.platformActor, q)
	if err != nil || full.AnalyticsRange != "" || len(f.analytics.requests) != 7 {
		t.Fatalf("legacy response changed: %v, %q, calls=%d", err, full.AnalyticsRange, len(f.analytics.requests))
	}
	q.Home = true
	f.analytics.requests = nil
	f.analytics.finalization = analyticsFinalizationSnapshot{}
	home, err := f.store.Admin(t.Context(), f.platformActor, q)
	if err != nil || home.AnalyticsRange != "today" || !home.Analytics.Available || len(f.analytics.requests) != 2 {
		t.Fatalf("home response: %v, %q, calls=%d", err, home.AnalyticsRange, len(f.analytics.requests))
	}
	local := f.now.Add(8 * time.Hour)
	from := time.Date(local.Year(), local.Month(), local.Day(), -8, 0, 0, 0, time.UTC)
	want := analytics.QueryRequest{Audience: analytics.AudiencePlatform, SnapshotAt: home.Meta.SnapshotAt,
		From: from, To: from.Add(24 * time.Hour), Timezone: q.Timezone, SiteID: q.SiteID, NodeID: q.NodeID}
	for _, got := range f.analytics.requests {
		if got != want {
			t.Fatalf("today request = %+v, want %+v", got, want)
		}
	}
	raw, err := json.Marshal(home)
	if err != nil || !strings.Contains(string(raw), `"analytics_range":"today"`) || !strings.Contains(string(raw), `"top":[]`) ||
		strings.Contains(string(raw), `"top_extended"`) || !strings.Contains(string(raw), `"settling_minutes":2`) {
		t.Fatalf("home analytics shape or current-day settling hint changed: %v", err)
	}
	home.Analytics, home.AnalyticsRange = full.Analytics, ""
	if !reflect.DeepEqual(home, full) {
		t.Fatal("home view changed operating facts or metadata")
	}
	f.analytics.err = context.DeadlineExceeded
	degraded, err := f.store.Admin(t.Context(), f.platformActor, q)
	if err != nil || degraded.AnalyticsRange != "today" || degraded.Analytics.Reason != ReasonDependencyTimeout {
		t.Fatalf("home timeout = %+v, %v", degraded.Analytics, err)
	}
	before := len(f.analytics.requests)
	if _, err := f.store.Admin(t.Context(), f.tenantActor, q); !errors.Is(err, ErrScopeForbidden) || len(f.analytics.requests) != before {
		t.Fatalf("tenant reached home analytics: %v", err)
	}
	tenantQuery, err := NewQuery(AudienceTenant, "today", "UTC", f.now)
	if err != nil {
		t.Fatal(err)
	}
	tenantQuery.Home = true
	if _, err := f.store.Tenant(t.Context(), f.tenantActor, tenantQuery); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("tenant accepted home view: %v", err)
	}
}

func TestAdminHomeAnalyticsEnforcesSnapshotAndFailureBoundaries(t *testing.T) {
	now := time.Date(2026, 11, 1, 8, 0, 0, 987654321, time.UTC)
	today, err := calendarQuery("today", "America/New_York", "", "", now)
	if err != nil || today.To.Sub(today.From) != 25*time.Hour {
		t.Fatalf("fall-back local day = %+v, %v", today, err)
	}
	actor := Actor{ScopeKind: "platform"}
	reader := validDashboardAnalyticsStub(today.From)
	store := &Store{analytics: reader}
	reader.summary.TotalBytes++
	section, err := store.readHomeAnalytics(t.Context(), actor, today)
	if err != nil || section.Reason != ReasonAuthoritativeFactMissing || section.Value != nil {
		t.Fatalf("inconsistent totals accepted: %+v, %v", section, err)
	}
	if len(reader.requests) != 2 || reader.requests[0] != reader.requests[1] ||
		!reader.requests[0].SnapshotAt.Equal(now.Truncate(time.Millisecond)) {
		t.Fatalf("snapshot drift: %+v", reader.requests)
	}
	for _, failure := range []error{analytics.ErrPermissionDenied, analytics.ErrScopeForbidden, analytics.ErrInvalidResponse} {
		reader.err = failure
		section, err = store.readHomeAnalytics(t.Context(), actor, today)
		assertAnalyticsFailureClosed(t, section, err)
	}
	reader.err = context.Canceled
	if _, err := store.readHomeAnalytics(t.Context(), actor, today); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was masked: %v", err)
	}
}
