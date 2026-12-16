package dashboard

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/analytics"
	"github.com/google/uuid"
)

type HomeDetails struct {
	Ranks            []AnalyticsRankSnapshot `json:"ranks"`
	BlockedIPCount   string                  `json:"blocked_ip_count,omitempty"`
	PeakBandwidthBPS string                  `json:"peak_bandwidth_bps,omitempty"`
	BlockedIPTrend   []HomeBlockedIPPoint    `json:"blocked_ip_trend,omitzero"`
}

type HomeBlockedIPPoint struct {
	Hour           time.Time `json:"hour"`
	BlockedIPCount string    `json:"blocked_ip_count"`
}

// The authorized admin home can return partial results. A slow optional read
// must not consume the request's full deadline or discard successful groups.
func (store *Store) readHomeDetails(ctx context.Context, actor Actor, today Query) *HomeDetails {
	service, ok := store.analytics.(*analytics.Service)
	if !ok || !store.parallelAnalytics || actor.ScopeKind != "platform" || actor.TenantID != uuid.Nil || ctx.Err() != nil {
		return nil
	}
	reader, request := analyticsInput(actor, AudienceAdmin, today)
	batch, err := service.DashboardQueries(reader, request)
	if err != nil || batch == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	defer cancel()
	details := &HomeDetails{Ranks: make([]AnalyticsRankSnapshot, 0, 4)}
	var history map[analytics.RankDimension]analytics.RankPage
	var urlRank analytics.RankPage
	var group sync.WaitGroup
	group.Go(func() { history, _ = batch.HomeHistoryRanks(ctx) })
	group.Go(func() {
		if page, err := batch.HomeURLRank(ctx); err == nil {
			urlRank = page
		}
	})
	group.Go(func() {
		if peak, err := batch.HomePeakBandwidth(ctx); err == nil {
			details.PeakBandwidthBPS = strconv.FormatUint(peak.PeakBandwidthBPS, 10)
		}
	})
	group.Go(func() {
		if count, points, err := batch.DashboardBlockedIPs(ctx); err == nil {
			details.BlockedIPCount = strconv.FormatUint(count, 10)
			details.BlockedIPTrend = make([]HomeBlockedIPPoint, len(points))
			for i, point := range points {
				details.BlockedIPTrend[i] = HomeBlockedIPPoint{Hour: point.Hour, BlockedIPCount: strconv.FormatUint(point.BlockedIPCount, 10)}
			}
		}
	})
	group.Wait()
	for _, dim := range []analytics.RankDimension{analytics.RankByDomain, analytics.RankByURL, analytics.RankByIP, analytics.RankByRegion} {
		page := history[dim]
		if dim == analytics.RankByURL {
			page = urlRank
		}
		if !page.SnapshotAt.Equal(request.SnapshotAt) || len(page.Items) > 10 {
			continue
		}
		rank := AnalyticsRankSnapshot{Dimension: string(dim), SnapshotAt: page.SnapshotAt, Items: make([]AnalyticsRankItem, len(page.Items))}
		for i, item := range page.Items {
			rank.Items[i] = analyticsRankItem(item)
		}
		details.Ranks = append(details.Ranks, rank)
	}
	return details
}
