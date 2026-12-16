package dashboard

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/analytics"
	"github.com/google/uuid"
)

func TestProductionDashboardReadsBatchedHistoryRanks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	query, err := NewQuery(AudienceAdmin, "seven_days", "Asia/Shanghai", now)
	if err != nil {
		t.Fatal(err)
	}
	today, err := calendarQuery("today", query.Timezone, "018f0000-0000-7000-8000-000000000002", "018f0000-0000-7000-8000-000000000003", now)
	if err != nil {
		t.Fatal(err)
	}
	var requests, access, security atomic.Int32
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		if requests.Add(1) == 5 {
			close(started)
		}
		access.Add(int32(strings.Count(sql, "FROM access_hourly_facts_v1")))
		security.Add(int32(strings.Count(sql, "FROM security_hourly_facts_v1")))
		params := r.URL.Query()
		if params.Get("param_snapshot_ms") != strconv.FormatInt(now.UnixMilli(), 10) || params.Get("param_tenant_scoped") != "0" {
			t.Error("query did not use the frozen platform snapshot")
		}
		const totals = `"metric_version":1,"request_count":1,"request_bytes":10,"response_bytes":0,"total_bytes":10,"average_bandwidth_bps":0,"status_2xx":1,"status_3xx":0,"status_4xx":0,"status_5xx":0,"security_events":0,"security_event_rows":0,"cache_hit_requests":0,"cache_hit_bytes":0,"unique_client_ips":1`
		switch {
		case strings.Contains(sql, "GROUPING SETS"):
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Error("home metrics waited for the main query to finish")
			}
			from := query.From
			if params.Get("param_site_id") == today.SiteID {
				from = today.From
				if params.Get("param_node_id") != today.NodeID || params.Get("param_from_ms") != strconv.FormatInt(from.UnixMilli(), 10) ||
					params.Get("param_to_ms") != strconv.FormatInt(today.To.UnixMilli(), 10) {
					t.Error("home query lost a filter or did not use the whole business day")
				}
			}
			fmt.Fprintf(w, "{\"bucket_unix\":-1,%s}\n{\"bucket_unix\":%d,%s}\n", totals, from.Unix(), totals)
		case strings.Contains(sql, "BY dim"):
			for _, dim := range []string{"carrier", "domain", "ip", "region"} {
				fmt.Fprintf(w, `{"dim":%q,"key":"example.test","request_count":1,"response_bytes":0,"host":"","port":0}`+"\n", dim)
			}
		case strings.Contains(sql, "peak_bucket_bytes"):
			io.WriteString(w, `{"peak_bucket_bytes":0}`)
		case strings.Contains(sql, "blocked_ip_count"):
			io.WriteString(w, `{"blocked_ip_count":0}`)
		case strings.Contains(sql, "GROUP BY hour"):
			fmt.Fprintf(w, "{\"bucket_unix\":%d,%s}\n", query.From.Unix(), totals)
		case strings.Contains(sql, "AS metric_version"):
			fmt.Fprintf(w, "{%s}\n", totals)
		default:
			io.WriteString(w, `{"key":"example.test","request_count":1,"response_bytes":0}`)
		}
	}))
	defer server.Close()
	client, err := analytics.NewClient(analytics.Config{Endpoint: server.URL, Database: "analytics_test"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	service, err := analytics.NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{analytics: service, parallelAnalytics: true, finalization: &analyticsFinalizationStub{}}
	section, err := store.readAnalytics(t.Context(), nil, Actor{ScopeKind: "platform"}, AudienceAdmin, query)
	if err != nil || !section.Available || section.Value == nil || len(section.Value.TopExtended) != 5 || len(section.Value.Trend) != 1 ||
		section.Value.PeakBandwidthBPS == nil || section.Value.BlockedIPCount == nil {
		t.Fatalf("incomplete dashboard: %+v, %v", section, err)
	}
	if requests.Load() != 5 || access.Load() != 3 || security.Load() != 1 {
		t.Fatalf("ClickHouse requests=%d access scans=%d security scans=%d, want 5/3/1 including home metrics", requests.Load(), access.Load(), security.Load())
	}
	requests.Store(0)
	access.Store(0)
	security.Store(0)
	section, err = store.readHomeAnalytics(t.Context(), Actor{ScopeKind: "platform"}, today)
	if err != nil || !section.Available || section.Value == nil || len(section.Value.Trend) != 1 ||
		!section.Value.Trend[0].Hour.Equal(today.From) || section.Value.Top == nil || len(section.Value.Top) != 0 ||
		section.Value.TopExtended != nil || section.Value.PeakBandwidthBPS != nil || section.Value.BlockedIPCount != nil {
		t.Fatalf("unexpected home analytics: %+v, %v", section.Value, err)
	}
	if requests.Load() != 1 || access.Load() != 2 || security.Load() != 2 {
		t.Fatalf("home ClickHouse requests=%d access scans=%d security scans=%d, want 1/2/2 for candidate selection and latest versions", requests.Load(), access.Load(), security.Load())
	}
}

func TestTenantHomeReadsScopedShortWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	day, err := NewQuery(AudienceTenant, "today", "Asia/Shanghai", now)
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{ScopeKind: "tenant", TenantID: uuid.New()}
	var requests, optimized atomic.Int32
	store := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		requests.Add(1)
		p := r.URL.Query()
		if p.Get("param_tenant_scoped") != "1" || p.Get("param_tenant_id") != actor.TenantID.String() ||
			p.Get("param_from_ms") != strconv.FormatInt(day.From.UnixMilli(), 10) || p.Get("param_to_ms") != strconv.FormatInt(day.To.UnixMilli(), 10) {
			t.Error("tenant or calendar day was not preserved")
		}
		if strings.Contains(sql, "GLOBAL IN") {
			optimized.Add(1)
		}
		switch {
		case strings.Contains(sql, "peak_bucket_bytes"):
			io.WriteString(w, `{"peak_bucket_bytes":0}`)
		case strings.Contains(sql, "blocked_ip_count"):
			io.WriteString(w, `{"blocked_ip_count":0}`)
		case strings.Contains(sql, "GROUPING SETS"):
			io.WriteString(w, `{"bucket_unix":-1,"metric_version":1,"request_count":0,"request_bytes":0,"response_bytes":0,"total_bytes":0,"average_bandwidth_bps":0,"status_2xx":0,"status_3xx":0,"status_4xx":0,"status_5xx":0,"security_events":0,"security_event_rows":0,"cache_hit_requests":0,"cache_hit_bytes":0,"unique_client_ips":0}`)
		case strings.Contains(sql, "BY dim"), strings.Contains(sql, "FROM access_events"):
		default:
			t.Error("unexpected tenant query")
		}
	})
	store.finalization = &analyticsFinalizationStub{}
	section, err := store.readAnalytics(t.Context(), nil, actor, AudienceTenant, day)
	if err != nil || section.Value == nil || len(section.Value.TopExtended) != 5 || section.Value.PeakBandwidthBPS == nil || section.Value.BlockedIPCount == nil || requests.Load() != 5 || optimized.Load() != 4 {
		t.Fatalf("tenant analytics: err=%v section=%+v calls=%d optimized=%d", err, section, requests.Load(), optimized.Load())
	}
}
