package dashboard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/analytics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const testDashboardURLRow = `{"key":"a.example.test:443/","host":"a.example.test","port":443,"path":"/","site_id":%q,"request_count":1,"response_bytes":0}`

func TestPostgresDashboardURLRankUsesSnapshotConnection(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	var siteID string
	if err := f.pool.QueryRow(t.Context(), `UPDATE sites SET https_ports=ARRAY['443'] WHERE scope_id=$1 RETURNING id::text`, f.tenantScopeID).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, window       string
		connections        int32
		admin, home, empty bool
	}{
		{"control", "today", 2, false, false, false},
		{"tenant_day", "today", 1, false, false, false},
		{"tenant_other_scope", "today", 1, false, false, false},
		{"tenant_week_empty", "seven_days", 1, false, false, true},
		{"tenant_week", "seven_days", 1, false, false, false},
		{"admin_week", "seven_days", 1, true, false, false},
		{"admin_home", "seven_days", 1, true, true, false},
		{"tenant_snapshot", "today", 1, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.pool.Config()
			cfg.MaxConns = tc.connections
			pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			tenant := f.tenantActor
			wantScheme := "https"
			if tc.name == "tenant_other_scope" {
				tenant, wantScheme = f.otherActor, ""
			}
			audience := AudienceTenant
			if tc.admin {
				audience = AudienceAdmin
			}
			q, err := NewQuery(audience, tc.window, "Asia/Shanghai", f.now)
			if err != nil {
				t.Fatal(err)
			}
			q.Home = tc.home
			var calls atomic.Int32
			stub := homeDetailsStore(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, _ := io.ReadAll(r.Body)
				sql := string(body)
				p := r.URL.Query()
				if p.Get("param_snapshot_ms") != strconv.FormatInt(f.now.UnixMilli(), 10) || !tc.admin && p.Get("param_tenant_id") != tenant.TenantID.String() {
					t.Error("unexpected analytics scope or snapshot")
				}
				switch {
				case strings.Contains(sql, "FROM security_events FINAL"):
					if tc.home {
						io.WriteString(w, `{"bucket_unix":-1,"blocked_ip_count":0}`)
					} else {
						io.WriteString(w, `{"blocked_ip_count":0}`)
					}
				case strings.Contains(sql, "peak_bucket_bytes"):
					io.WriteString(w, `{"peak_bucket_bytes":0}`)
				case strings.Contains(sql, "GROUPING SETS"):
					const totals = `"metric_version":1,"request_count":1,"request_bytes":10,"response_bytes":0,"total_bytes":10,"average_bandwidth_bps":0,"status_2xx":1,"status_3xx":0,"status_4xx":0,"status_5xx":0,"security_events":0,"security_event_rows":0,"cache_hit_requests":0,"cache_hit_bytes":0,"unique_client_ips":1`
					hour, _ := strconv.ParseInt(p.Get("param_from_ms"), 10, 64)
					fmt.Fprintf(w, "{\"bucket_unix\":-1,%s}\n{\"bucket_unix\":%d,%s}\n", totals, hour/1000, totals)
				case strings.Contains(sql, "BY dim"):
				case strings.Contains(sql, "FROM access_events"):
					if tc.name == "tenant_snapshot" && p.Get("param_from_ms") == strconv.FormatInt(q.From.UnixMilli(), 10) {
						if _, err := f.pool.Exec(r.Context(), `UPDATE sites SET https_ports=ARRAY['8443'] WHERE id=$1`, siteID); err != nil {
							t.Error(err)
						}
					}
					if !tc.empty {
						fmt.Fprintf(w, testDashboardURLRow, siteID)
					}
				default:
					t.Error("unexpected analytics query")
				}
			})
			svc := stub.analytics.(*analytics.Service)
			svc.SetRetentionReader(analytics.NewPostgresRetentionReader(pool))
			svc.SetSiteHTTPSPortReader(analytics.NewPostgresSiteHTTPSPortReader(pool))
			reader, err := NewProductionStore(ProductionConfig{QueryTimeout: time.Second}, ProductionDependencies{Pool: pool, Authorizer: f.store.authorizer, Analytics: svc})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "control" {
				if _, err := reader.Tenant(t.Context(), f.platformActor, q); !errors.Is(err, ErrScopeForbidden) || calls.Load() != 0 {
					t.Fatalf("unauthorized request reached analytics: %v", err)
				}
			}
			start := time.Now()
			var ranks []AnalyticsRankSnapshot
			if tc.admin {
				var response AdminResponse
				response, err = reader.Admin(t.Context(), f.platformActor, q)
				if tc.home && response.HomeDetails != nil {
					ranks = response.HomeDetails.Ranks
				} else if response.Analytics.Value != nil {
					ranks = response.Analytics.Value.TopExtended
				}
			} else {
				var response TenantResponse
				response, err = reader.Tenant(t.Context(), tenant, q)
				if response.Analytics.Value != nil {
					ranks = response.Analytics.Value.TopExtended
				}
			}
			stat := pool.Stat()
			t.Logf("elapsed=%v acquire=%d cancelled=%d reads=%d", time.Since(start), stat.AcquireCount(), stat.CanceledAcquireCount(), calls.Load())
			if err != nil || calls.Load() != 5 || stat.AcquireCount() != 1 || stat.CanceledAcquireCount() != 0 {
				t.Fatalf("dashboard did not complete without a second PostgreSQL connection: %v", err)
			}
			if tc.name == "tenant_snapshot" {
				actor, req := analyticsInput(tenant, audience, q)
				req.From = req.From.Add(-8 * 24 * time.Hour)
				page, err := svc.Rank(t.Context(), actor, req, analytics.RankByURL, 10, "")
				if err != nil || page.RetainedFrom.IsZero() || len(page.Items) != 1 || page.Items[0].Scheme != "http" {
					t.Fatalf("ordinary rank did not retain the independent metadata readers: %+v, %v", page, err)
				}
				if _, err := f.pool.Exec(t.Context(), `UPDATE sites SET https_ports=ARRAY['443'] WHERE id=$1`, siteID); err != nil {
					t.Fatal(err)
				}
			}
			for _, rank := range ranks {
				if rank.Dimension == "url" {
					if !rank.SnapshotAt.Equal(q.AsOf) || (tc.empty && len(rank.Items) != 0) || (!tc.empty && (len(rank.Items) != 1 || rank.Items[0].Scheme != wantScheme)) {
						t.Fatalf("URL snapshot or scheme mismatch: %+v", rank)
					}
					return
				}
			}
			t.Fatal("missing URL ranking")
		})
	}
	t.Run("locked_ports", func(t *testing.T) { testDashboardURLPortTimeout(t, f, siteID) })
}

func testDashboardURLPortTimeout(t *testing.T, f *dashboardFixture, siteID string) {
	locker, err := f.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback(t.Context())
	if _, err := locker.Exec(t.Context(), `LOCK TABLE sites IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	tracer := &dashboardURLPortTracer{}
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	svc := homeDetailsStore(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, testDashboardURLRow, siteID)
	}).analytics.(*analytics.Service)
	svc.SetSiteHTTPSPortReader(analytics.NewPostgresSiteHTTPSPortReader(pool))
	q, err := calendarQuery("today", "Asia/Shanghai", "", "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	actor, req := analyticsInput(f.platformActor, AudienceAdmin, q)
	for _, tc := range []struct {
		setting        string
		grace, maxWait time.Duration
		cancel         bool
	}{
		{"0", 250 * time.Millisecond, time.Second, false},
		{"40ms", time.Second, 300 * time.Millisecond, false},
		{"0", 150 * time.Millisecond, time.Second, true},
	} {
		if _, err := tx.Exec(t.Context(), `SELECT set_config('statement_timeout',$1,true)`, tc.setting); err != nil {
			t.Fatal(err)
		}
		batch, err := svc.ForDashboardSnapshot(t.Context(), tx, nil, nil, time.Now().Add(tc.grace)).DashboardQueries(actor, req)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		tracer.timedOut.Store(false)
		var wantErr error
		if tc.cancel {
			tracer.cancel, wantErr = cancel, context.Canceled
		}
		start := time.Now()
		page, err := batch.HomeURLRank(ctx)
		elapsed := time.Since(start)
		cancel()
		tracer.cancel = nil
		var timeout string
		resumeErr := tx.QueryRow(t.Context(), `SHOW statement_timeout`).Scan(&timeout)
		t.Logf("lock_wait=%s server_timeout=%v restored=%q read=%v resume=%v", elapsed, tracer.timedOut.Load(), timeout, err, resumeErr)
		if elapsed >= tc.maxWait || !errors.Is(err, wantErr) || len(page.Items) != 1 || page.Items[0].Scheme != "" || !tracer.timedOut.Load() || timeout != tc.setting || resumeErr != nil {
			t.Fatal("optional lookup blocked the request or damaged the snapshot")
		}
	}
	if err := locker.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.ForDashboardSnapshot(t.Context(), tx, nil, nil, time.Time{}).DashboardQueries(actor, req)
	if err != nil {
		t.Fatal(err)
	}
	page, err := batch.HomeURLRank(t.Context())
	if err != nil || len(page.Items) != 1 || page.Items[0].Scheme != "https" {
		t.Fatalf("expected HTTPS after lock release: %+v, %v", page, err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type dashboardURLPortTracer struct {
	timedOut atomic.Bool
	cancel   context.CancelFunc
}

func (tracer *dashboardURLPortTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if tracer.cancel != nil && strings.Contains(data.SQL, "SELECT id::text, https_ports") {
		time.AfterFunc(10*time.Millisecond, tracer.cancel)
	}
	return ctx
}

func (tracer *dashboardURLPortTracer) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "57014" {
		tracer.timedOut.Store(true)
	}
}
