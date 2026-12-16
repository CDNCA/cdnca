package dashboard

import (
	"context"
	"encoding/json"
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

func homeDetailsStore(t *testing.T, handler http.HandlerFunc) *Store {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := analytics.NewClient(analytics.Config{Endpoint: server.URL, Database: "analytics_test"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	service, err := analytics.NewService(client)
	if err != nil {
		t.Fatal(err)
	}
	return &Store{analytics: service, parallelAnalytics: true}
}

func TestHomeDetailsScopesSnapshotAndMidnight(t *testing.T) {
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(-8*time.Hour + 17*time.Minute + 23*time.Second + 123456789*time.Nanosecond)
	today, err := calendarQuery("today", "Asia/Shanghai", uuid.NewString(), uuid.NewString(), now)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	started := make(chan struct{})
	store := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		if !strings.Contains(sql, "SETTINGS max_threads=4,") {
			t.Error("unbounded per-query parallelism on home")
		}
		if calls.Add(1) == 4 {
			close(started)
		}
		select {
		case <-started:
		case <-r.Context().Done():
			t.Error("details were not issued in parallel")
			return
		}
		p := r.URL.Query()
		from, to := today.From, today.To
		if strings.Contains(sql, "BY dim") || strings.Contains(sql, "FROM access_events") {
			to = now.Truncate(time.Minute)
			from = to.Add(-30 * time.Minute)
		}
		if p.Get("param_from_ms") != strconv.FormatInt(from.UnixMilli(), 10) || p.Get("param_to_ms") != strconv.FormatInt(to.UnixMilli(), 10) ||
			p.Get("param_snapshot_ms") != strconv.FormatInt(now.UnixMilli(), 10) || p.Get("param_tenant_scoped") != "0" ||
			p.Get("param_site_id") != today.SiteID || p.Get("param_node_id") != today.NodeID {
			t.Error("lost scope, window or snapshot")
		}
		switch {
		case strings.Contains(sql, "BY dim"):
			if strings.Contains(sql, "('carrier',") {
				t.Error("home queried an unused dimension")
			}
			for _, dim := range []string{"ip", "domain", "region"} {
				for i := 0; i < 11; i++ {
					fmt.Fprintf(w, `{"dim":%q,"key":"item-%02d","request_count":1,"response_bytes":1}`+"\n", dim, i)
				}
			}
		case strings.Contains(sql, "FROM access_events"):
			fmt.Fprintf(w, `{"key":"site.example/","host":"site.example","path":"/","site_id":%q,"request_count":1,"response_bytes":42}`, today.SiteID)
		case strings.Contains(sql, "FROM security_events FINAL"):
			io.WriteString(w, `{"bucket_unix":-1,"blocked_ip_count":0}`)
		case strings.Contains(sql, "peak_bucket_bytes"):
			io.WriteString(w, `{"peak_bucket_bytes":7500}`)
		default:
			t.Error("unexpected extra query")
		}
	})
	actor := Actor{ScopeKind: "platform"}
	for _, invalid := range []Actor{{}, {ScopeKind: "tenant", TenantID: uuid.New()}, {ScopeKind: "platform", TenantID: uuid.New()}} {
		if store.readHomeDetails(t.Context(), invalid, today) != nil {
			t.Fatal("non-platform actor read home details")
		}
	}
	invalid := today
	invalid.NodeID = "invalid"
	if store.readHomeDetails(t.Context(), actor, invalid) != nil {
		t.Fatal("invalid node filter accepted")
	}
	store.parallelAnalytics = false
	if store.readHomeDetails(t.Context(), actor, today) != nil || calls.Load() != 0 {
		t.Fatal("unauthorized or nonproduction read reached ClickHouse")
	}
	store.parallelAnalytics = true
	details := store.readHomeDetails(t.Context(), actor, today)
	if details == nil || calls.Load() != 4 || len(details.Ranks) != 4 || details.PeakBandwidthBPS != "200" || details.BlockedIPCount != "0" {
		t.Fatalf("calls=%d details=%+v", calls.Load(), details)
	}
	for index, dim := range []string{"domain", "url", "ip", "region"} {
		rank := details.Ranks[index]
		if rank.Dimension != dim || !rank.SnapshotAt.Equal(MetaFor(today).SnapshotAt) || len(rank.Items) != []int{10, 1, 10, 10}[index] {
			t.Fatalf("rank %s mismatch: %+v", dim, rank)
		}
	}
	raw, err := json.Marshal(AdminResponse{HomeDetails: details})
	if err != nil || !strings.Contains(string(raw), `"blocked_ip_trend":[]`) || strings.Contains(string(raw), today.SiteID) {
		t.Fatalf("unexpected detail serialization: %s, %v", raw, err)
	}
}

func TestHomeDetailsDeadlineAndPartialResults(t *testing.T) {
	today, err := calendarQuery("today", "UTC", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	store := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls.Add(1)
		switch sql := string(body); {
		case strings.Contains(sql, "BY dim"):
			<-r.Context().Done()
		case strings.Contains(sql, "peak_bucket_bytes"):
			io.WriteString(w, `{"peak_bucket_bytes":0}`)
		case strings.Contains(sql, "blocked_ip_count"):
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	})
	actor := Actor{ScopeKind: "platform"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if store.readHomeDetails(ctx, actor, today) != nil || calls.Load() != 0 {
		t.Fatal("canceled read reached ClickHouse")
	}
	start := time.Now()
	details := store.readHomeDetails(t.Context(), actor, today)
	elapsed := time.Since(start)
	if elapsed >= 800*time.Millisecond || calls.Load() != 4 || details == nil || len(details.Ranks) != 1 || details.Ranks[0].Dimension != "url" {
		t.Fatalf("elapsed=%s calls=%d details=%+v", elapsed, calls.Load(), details)
	}
	raw, err := json.Marshal(details)
	if err != nil || strings.Contains(string(raw), `"blocked_ip_`) || !strings.Contains(string(raw), `"items":[]`) || !strings.Contains(string(raw), `"peak_bandwidth_bps":"0"`) {
		t.Fatalf("wrong partial result: %s, %v", raw, err)
	}
	t.Logf("stalled history batch returned partial results in %s", elapsed)
}

func TestHomeDetailsRejectInconsistentResults(t *testing.T) {
	today, err := calendarQuery("today", "UTC", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch sql := string(body); {
		case strings.Contains(sql, "BY dim"):
			io.WriteString(w, `{"dim":"carrier","key":"unexpected","request_count":1,"response_bytes":1}`)
		case strings.Contains(sql, "FROM access_events"):
			io.WriteString(w, `{"key":"unexpected","request_count":0,"response_bytes":1}`)
		case strings.Contains(sql, "blocked_ip_count"):
			fmt.Fprintf(w, "{\"bucket_unix\":-1,\"blocked_ip_count\":1}\n{\"bucket_unix\":%d,\"blocked_ip_count\":2}\n", today.From.Unix())
		case strings.Contains(sql, "peak_bucket_bytes"):
			io.WriteString(w, `{"peak_bucket_bytes":18446744073709551615}`)
		}
	})
	raw, err := json.Marshal(store.readHomeDetails(t.Context(), Actor{ScopeKind: "platform"}, today))
	if err != nil || string(raw) != `{"ranks":[]}` {
		t.Fatalf("invalid values surfaced as successful: %s, %v", raw, err)
	}
}
