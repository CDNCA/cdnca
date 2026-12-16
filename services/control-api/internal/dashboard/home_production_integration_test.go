package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPostgresAdminHomeBatchesProductionReads(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	ctx := t.Context()
	q, err := NewQuery(AudienceAdmin, "seven_days", "Asia/Shanghai", f.now)
	if err != nil {
		t.Fatal(err)
	}
	q.Home = true
	var calls atomic.Int32
	peakSent := make(chan struct{})
	batch := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		if r.URL.Query().Get("param_tenant_scoped") != "0" {
			t.Error("unexpected audience")
		}
		switch {
		case strings.Contains(sql, "FROM security_events FINAL"):
			io.WriteString(w, `{"bucket_unix":-1,"blocked_ip_count":0}`)
		case strings.Contains(sql, "BY dim"):
			for _, dim := range []string{"domain", "ip", "region"} {
				fmt.Fprintf(w, `{"dim":%q,"key":"site.example","request_count":1,"response_bytes":0,"host":"","port":0}`+"\n", dim)
			}
		case strings.Contains(sql, "FROM access_events"):
			// No URL in the log retention window is a valid, empty result.
		case strings.Contains(sql, "peak_bucket_bytes"):
			// A dense day can take longer than the optional grace period.
			time.Sleep(410 * time.Millisecond)
			io.WriteString(w, `{"peak_bucket_bytes":0}`)
			close(peakSent)
		case strings.Contains(sql, "GROUPING SETS"):
			if !strings.Contains(sql, "GLOBAL IN") {
				t.Error("today's metrics missed the short-window query")
			}
			select {
			case <-peakSent:
				time.Sleep(40 * time.Millisecond)
			case <-time.After(2 * time.Second):
				t.Error("peak and summary were not concurrent")
			}
			const totals = `"metric_version":1,"request_count":1,"request_bytes":10,"response_bytes":0,"total_bytes":10,"average_bandwidth_bps":0,"status_2xx":1,"status_3xx":0,"status_4xx":0,"status_5xx":0,"security_events":0,"security_event_rows":0,"cache_hit_requests":0,"cache_hit_bytes":0,"unique_client_ips":1`
			fmt.Fprintf(w, "{\"bucket_unix\":-1,%s}\n{\"bucket_unix\":%d,%s}\n", totals, q.To.AddDate(0, 0, -1).Unix(), totals)
		default:
			t.Error("unexpected analytics query")
		}
	})
	f.store.analytics, f.store.parallelAnalytics = batch.analytics, true
	invalid := f.platformActor
	invalid.SessionID = uuid.New()
	if _, err = f.store.Admin(ctx, invalid, q); !errors.Is(err, ErrPermissionDenied) || calls.Load() != 0 {
		t.Fatalf("unverified session reached analytics: %v, %d calls", err, calls.Load())
	}
	response, err := f.store.Admin(ctx, f.platformActor, q)
	if err != nil || !response.Analytics.Available || response.HomeDetails == nil || len(response.HomeDetails.Ranks) != 4 || calls.Load() != 5 {
		t.Fatalf("dashboard failed to include the authorized batch: err=%v, available=%t, details=%+v, calls=%d", err, response.Analytics.Available, response.HomeDetails, calls.Load())
	}
	for _, rank := range response.HomeDetails.Ranks {
		if !rank.SnapshotAt.Equal(response.Meta.SnapshotAt) {
			t.Error("rank snapshot drift")
		}
	}
	raw, err := json.Marshal(response)
	if err != nil || !strings.Contains(string(raw), `"home_details":{"ranks":[`) || !strings.Contains(string(raw), `"blocked_ip_trend":[]`) || !strings.Contains(string(raw), `"blocked_ip_count":"0"`) || !strings.Contains(string(raw), `"peak_bandwidth_bps":"0"`) {
		t.Fatalf("empty or zero values were lost on the wire: %v", err)
	}
	q.Home = false
	f.store.analytics, f.store.parallelAnalytics = f.analytics, false
	legacy, err := f.store.Admin(ctx, f.platformActor, q)
	raw, marshalErr := json.Marshal(legacy)
	if err != nil || marshalErr != nil || strings.Contains(string(raw), `"home_details"`) || legacy.AnalyticsRange != "" {
		t.Fatal("home details leaked into legacy dashboard")
	}
}
