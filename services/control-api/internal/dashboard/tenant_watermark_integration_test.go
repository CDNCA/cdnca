package dashboard

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPostgresTenantDashboardSkipsAnalyticsOnFinalizationFailure(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	q, err := NewQuery(AudienceTenant, "today", "Asia/Shanghai", f.now)
	if err != nil {
		t.Fatal(err)
	}
	reader := &parallelAnalyticsReader{snapshot: q.AsOf.Truncate(time.Millisecond), errors: map[string]error{"summary": errors.New("transport")}}
	watermark := &analyticsFinalizationStub{err: context.DeadlineExceeded}
	f.store.analytics, f.store.parallelAnalytics, f.store.finalization = reader, true, watermark
	result, err := f.store.Tenant(t.Context(), f.tenantActor, q)
	if err != nil || !result.Resources.Available || result.Analytics.Reason != ReasonDependencyTimeout ||
		len(watermark.calls) != 1 || len(reader.requests) != 0 {
		t.Fatalf("unexpected failure precedence: err=%v reason=%v watermark=%d queries=%d",
			err, result.Analytics.Reason, len(watermark.calls), len(reader.requests))
	}
	watermark.err, reader.errors = nil, nil
	result, err = f.store.Tenant(t.Context(), f.tenantActor, q)
	if err != nil || !result.Analytics.Available || len(watermark.calls) != 2 || len(reader.requests) != 7 {
		t.Fatalf("tenant analytics did not recover: %v", err)
	}
}
