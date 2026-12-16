package dashboard

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/analytics"
)

type independentHomeMetricsReader struct {
	homeMetricsReader
	started  chan string
	release  chan struct{}
	peakErr  error
	countErr error
}

func (reader *independentHomeMetricsReader) PeakBandwidth(ctx context.Context, _ analytics.Actor, _ analytics.QueryRequest) (analytics.PeakBandwidth, error) {
	reader.started <- "peak"
	select {
	case <-reader.release:
		return reader.peak, reader.peakErr
	case <-ctx.Done():
		return analytics.PeakBandwidth{}, ctx.Err()
	}
}

func (reader *independentHomeMetricsReader) BlockedIPCount(ctx context.Context, _ analytics.Actor, _ analytics.QueryRequest) (uint64, error) {
	reader.started <- "blocked"
	select {
	case <-reader.release:
		return reader.blocked, reader.countErr
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func TestHomeMetricsDoNotWaitForEachOther(t *testing.T) {
	for _, test := range []struct {
		name     string
		peakErr  error
		countErr error
		cancel   bool
	}{
		{name: "available"},
		{name: "peak unavailable", peakErr: analytics.ErrTransport},
		{name: "count unavailable", countErr: analytics.ErrTransport},
		{name: "cancelled", cancel: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := &independentHomeMetricsReader{
				homeMetricsReader: homeMetricsReader{peak: analytics.PeakBandwidth{PeakBandwidthBPS: 8000}, blocked: 4},
				started:           make(chan string, 2), release: make(chan struct{}), peakErr: test.peakErr, countErr: test.countErr,
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan AnalyticsOverview, 1)
			store := &Store{analytics: reader}
			go func() {
				done <- store.withHomeMetrics(ctx, analytics.Actor{}, analytics.QueryRequest{}, nil, AnalyticsOverview{Summary: AnalyticsStats{RequestCount: 7}})
			}()
			for index := 0; index < 2; index++ {
				select {
				case <-reader.started:
				case <-time.After(time.Second):
					cancel()
					<-done
					t.Fatal("independent home metric was blocked by the other query")
				}
			}
			if test.cancel {
				cancel()
			} else {
				close(reader.release)
			}
			var got AnalyticsOverview
			select {
			case got = <-done:
			case <-time.After(time.Second):
				t.Fatal("home metrics did not return after release or cancellation")
			}
			if got.Summary.RequestCount != 7 {
				t.Fatal("base overview changed")
			}
			wantPeak := !test.cancel && test.peakErr == nil
			wantCount := !test.cancel && test.countErr == nil
			if (got.PeakBandwidthBPS != nil) != wantPeak || wantPeak && *got.PeakBandwidthBPS != "8000" {
				t.Errorf("peak = %v", got.PeakBandwidthBPS)
			}
			if (got.BlockedIPCount != nil) != wantCount || wantCount && *got.BlockedIPCount != "4" {
				t.Errorf("blocked = %v", got.BlockedIPCount)
			}
			if test.cancel && !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatal("context was not cancelled")
			}
		})
	}
}
