package analytics

import (
	"context"
	"net/url"
	"strings"
	"time"
)

// Both history tables are sorted by (tenant_id, event_id). Bound the ordered
// aggregation blocks and per-query parallelism on this concurrent read path.
const dashboardSettingsSQL = `
SETTINGS max_threads=4, optimize_aggregation_in_order=1, max_block_size=8192, aggregation_in_order_max_block_bytes=1048576
FORMAT JSONEachRow`

// -1 identifies the total, including the empty-window row. Compute exact
// distinct IPs separately for each hour and the whole window. The dashboard
// has no domain/port filter, so the trend projection covers all summary fields.
const dashboardMetricsSQL = `SELECT
    if(GROUPING(hour) = 1, toInt64(-1), toInt64(toUnixTimestamp(hour))) AS bucket_unix,
    sum(response_bytes_value) * 8.0 / if(GROUPING(hour) = 1, {duration_seconds:UInt64}, 3600) AS average_bandwidth_bps,
` + trendMetricsSQL + `
GROUP BY GROUPING SETS ((hour), ())
ORDER BY bucket_unix` + dashboardSettingsSQL

const dashboardBlockedIPsSQL = `WITH toStartOfHour(occurred_at, 'UTC') AS hour
SELECT if(GROUPING(hour) = 1, toInt64(-1), toInt64(toUnixTimestamp(hour))) AS bucket_unix,
    toUInt64(uniqExact(client_ip)) AS blocked_ip_count` + blockedIPSourceSQL + `
GROUP BY GROUPING SETS ((hour), ())
ORDER BY bucket_unix` + dashboardSettingsSQL

// Expand dimensions only after picking the latest event version. URL ranks
// remain on access_events, whose retention differs from the history tables.
var dashboardRankPrefix = `SELECT dim, key, count() AS request_count, toUInt64(sum(tupleElement(latest, 9))) AS response_bytes,
    if(dim='domain', any(tupleElement(latest, 6)), '') AS host,
    if(dim='domain', any(tupleElement(latest, 10)), 0) AS port
FROM (
    SELECT latest, arrayJoin([
        ('domain', ` + historyRankDimensions[RankByDomain] + `),
        ('ip', ` + historyRankDimensions[RankByIP] + `),
        ('region', ` + historyRankDimensions[RankByRegion] + `)`

const dashboardRankSuffix = `
    ]) AS entry, tupleElement(entry, 1) AS dim, tupleElement(entry, 2) AS key
` + historyRankSourceSQL + `)
GROUP BY dim, key
ORDER BY dim, response_bytes DESC, request_count DESC, key ASC
LIMIT {row_limit:UInt16} BY dim` + dashboardSettingsSQL

var dashboardHistoryRanksSQL = dashboardRankPrefix + `,
        ('carrier', ` + historyRankDimensions[RankByCarrier] + `)` + dashboardRankSuffix

// Only a key with a version in the window can contribute. Fetch ALL versions
// of each such key before deduplication: a newer version may have left the window,
// site or node. GLOBAL IN also covers versions on different shards. A partial
// set would silently undercount, so never allow truncation on build or transfer.
func homeCandidatesSQL(audience Audience, sql string, tables ...string) string {
	outer, columns, inner := "(tenant_id, event_id)", "tenant_id, event_id", ""
	if audience == AudienceTenant {
		// Both reads are pinned to the same tenant, so the set only needs
		// event IDs. Keep the full grouping key when choosing the latest row.
		const tenant = "tenant_id = toUUID({tenant_id:String})"
		outer, columns, inner = tenant+" AND event_id", "event_id", "PREWHERE "+tenant+"\n            "
		sql = strings.Replace(sql, "max_threads=4,", "max_threads=2,", 1)
	}
	for _, table := range tables {
		source := "FROM " + table + "\n"
		sql = strings.ReplaceAll(sql, source, source+`        PREWHERE `+outer+` GLOBAL IN (
            SELECT `+columns+` FROM `+table+`
            `+inner+`WHERE metric_version = 1
                AND ingested_at <= fromUnixTimestamp64Milli({snapshot_ms:UInt64}, 'UTC')
                AND occurred_at >= fromUnixTimestamp64Milli({from_ms:UInt64}, 'UTC')
                AND occurred_at < fromUnixTimestamp64Milli({to_ms:UInt64}, 'UTC')
                AND ({tenant_scoped:UInt8} = 0 OR tenant_id = toUUID({tenant_id:String}))
        )
`)
	}
	return strings.Replace(sql, "\nFORMAT JSONEachRow", ", set_overflow_mode='throw', transfer_overflow_mode='throw'\nFORMAT JSONEachRow", 1)
}

var (
	homeMetricsSQL             = homeCandidatesSQL(AudiencePlatform, dashboardMetricsSQL, "access_hourly_facts_v1", "security_hourly_facts_v1")
	tenantHomeMetricsSQL       = homeCandidatesSQL(AudienceTenant, dashboardMetricsSQL, "access_hourly_facts_v1", "security_hourly_facts_v1")
	homeHistoryRanksSQL        = homeCandidatesSQL(AudiencePlatform, dashboardRankPrefix+dashboardRankSuffix, "access_hourly_facts_v1")
	tenantHomeHistoryRanksSQL  = homeCandidatesSQL(AudienceTenant, dashboardHistoryRanksSQL, "access_hourly_facts_v1")
	homeURLRankSQL             = homeCandidatesSQL(AudiencePlatform, rankByURLSourceSQL+rankByURLOrderSQL+dashboardSettingsSQL, "access_events")
	tenantHomeURLRankSQL       = homeCandidatesSQL(AudienceTenant, rankByURLSourceSQL+rankByURLOrderSQL+dashboardSettingsSQL, "access_events")
	homePeakBandwidthSQL       = homeCandidatesSQL(AudiencePlatform, peakBandwidthSourceSQL+dashboardSettingsSQL, "access_hourly_facts_v1")
	tenantHomePeakBandwidthSQL = homeCandidatesSQL(AudienceTenant, peakBandwidthSourceSQL+dashboardSettingsSQL, "access_hourly_facts_v1")
)

// DashboardQueries binds the reads to one authorized, frozen request. Other
// QueryStore implementations keep using their existing single-query methods.
type DashboardQueries struct {
	client   *Client
	service  *Service
	audience Audience
	scope    Scope
	filter   Filter
	params   url.Values
}

func (service *Service) DashboardQueries(actor Actor, request QueryRequest) (*DashboardQueries, error) {
	client, ok := service.store.(*Client)
	if !ok {
		return nil, nil
	}
	scope, filter, err := authorizeQuery(actor, request)
	if err != nil {
		return nil, err
	}
	if filter.SnapshotAt.IsZero() || filter.Domain != "" {
		return nil, ErrInvalidInput
	}
	params, err := rankQueryParameters(scope, filter)
	if err != nil {
		return nil, err
	}
	params.Set("param_row_limit", "11") // Validate the lookahead row just like Rank(limit=10).
	return &DashboardQueries{client: client, service: service, audience: request.Audience, scope: scope, filter: filter, params: params}, nil
}

func (queries *DashboardQueries) shortWindow() bool {
	// Include days with a one-hour DST overlap.
	return queries.filter.To.Sub(queries.filter.From) <= 25*time.Hour
}

func (queries *DashboardQueries) homeSQL(platform, tenant string) string {
	if queries.audience == AudienceTenant {
		return tenant
	}
	return platform
}

func (queries *DashboardQueries) DashboardMetrics(ctx context.Context) (Summary, []TrendPoint, error) {
	if queries.audience == AudienceTenant {
		return queries.HomeMetrics(ctx)
	}
	return queries.metrics(ctx, dashboardMetricsSQL)
}

func (queries *DashboardQueries) HomeMetrics(ctx context.Context) (Summary, []TrendPoint, error) {
	if queries.shortWindow() {
		return queries.metrics(ctx, queries.homeSQL(homeMetricsSQL, tenantHomeMetricsSQL))
	}
	return queries.metrics(ctx, dashboardMetricsSQL)
}

func (queries *DashboardQueries) metrics(ctx context.Context, sql string) (Summary, []TrendPoint, error) {
	maxHours := int(queries.filter.To.Sub(queries.filter.From) / time.Hour)
	rows, err := queryRows[trendResponseRow](queries.client, ctx, sql, queries.params, maxHours+1)
	if err != nil {
		return Summary{}, nil, err
	}
	if len(rows) == 0 || rows[0].BucketUnix == nil || *rows[0].BucketUnix != -1 {
		return Summary{}, nil, ErrInvalidResponse
	}
	summary, err := validatedSummary(rows[0].summaryResponseRow, queries.filter)
	if err != nil {
		return Summary{}, nil, err
	}
	points, err := trendPoints(rows[1:], queries.filter)
	if err != nil {
		return Summary{}, nil, err
	}
	return summary, points, nil
}

func (queries *DashboardQueries) DashboardHistoryRanks(ctx context.Context) (map[RankDimension]RankPage, error) {
	if queries.audience == AudienceTenant && queries.shortWindow() {
		return queries.historyRanks(ctx, tenantHomeHistoryRanksSQL, queries.params, true)
	}
	return queries.historyRanks(ctx, dashboardHistoryRanksSQL, queries.params, true)
}

func (queries *DashboardQueries) homeRankParams() (url.Values, error) {
	filter := queries.filter
	filter.To = filter.SnapshotAt.Truncate(time.Minute)
	filter.From = filter.To.Add(-30 * time.Minute)
	params, err := rankQueryParameters(queries.scope, filter)
	if err != nil {
		return nil, err
	}
	params.Set("param_row_limit", "11")
	return params, nil
}

func (queries *DashboardQueries) HomeHistoryRanks(ctx context.Context) (map[RankDimension]RankPage, error) {
	params, err := queries.homeRankParams()
	if err != nil {
		return nil, err
	}
	return queries.historyRanks(ctx, homeHistoryRanksSQL, params, false)
}

func (queries *DashboardQueries) HomeURLRank(ctx context.Context) (RankPage, error) {
	params, err := queries.homeRankParams()
	if err != nil {
		return RankPage{}, err
	}
	return queries.homeURLRank(ctx, params)
}

// TenantHomeURLRank keeps the authorized tenant's whole day, not the
// administrator's rolling 30-minute leaderboard.
func (queries *DashboardQueries) TenantHomeURLRank(ctx context.Context) (RankPage, error) {
	if queries.audience != AudienceTenant {
		return RankPage{}, ErrScopeForbidden
	}
	if !queries.shortWindow() {
		return RankPage{}, ErrInvalidInput
	}
	return queries.homeURLRank(ctx, queries.params)
}

func (queries *DashboardQueries) homeURLRank(ctx context.Context, params url.Values) (RankPage, error) {
	sql := queries.homeSQL(homeURLRankSQL, tenantHomeURLRankSQL)
	rows, err := queryRankRows(queries.client, ctx, sql, params, 11)
	if err != nil {
		return RankPage{}, err
	}
	if !validRankRows(rows, rankCursor{}, false) {
		return RankPage{}, ErrInvalidResponse
	}
	rows = rows[:min(10, len(rows))]
	queries.service.fillRankSchemes(ctx, rows)
	return RankPage{Items: rows, SnapshotAt: queries.filter.SnapshotAt}, ctx.Err()
}

func (queries *DashboardQueries) HomePeakBandwidth(ctx context.Context) (PeakBandwidth, error) {
	if queries.shortWindow() {
		return queries.client.readPeakBandwidth(ctx, queries.homeSQL(homePeakBandwidthSQL, tenantHomePeakBandwidthSQL), queries.params)
	}
	return queries.client.readPeakBandwidth(ctx, peakBandwidthSourceSQL+dashboardSettingsSQL, queries.params)
}

func (queries *DashboardQueries) historyRanks(ctx context.Context, sql string, params url.Values, includeCarrier bool) (map[RankDimension]RankPage, error) {
	type historyRow struct {
		Dimension     RankDimension `json:"dim"`
		Key           string        `json:"key"`
		RequestCount  uint64        `json:"request_count"`
		ResponseBytes *uint64       `json:"response_bytes"`
		Host          string        `json:"host"`
		Port          uint16        `json:"port"`
	}
	pages := map[RankDimension]RankPage{RankByDomain: {}, RankByIP: {}, RankByRegion: {}}
	if includeCarrier {
		pages[RankByCarrier] = RankPage{}
	}
	rows, err := queryRows[historyRow](queries.client, ctx, sql, params, 11*len(pages))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		page, ok := pages[row.Dimension]
		if !ok || len(page.Items) >= 11 || row.ResponseBytes == nil || row.Dimension != RankByDomain && (row.Port != 0 || row.Host != "") {
			return nil, ErrInvalidResponse
		}
		page.Items = append(page.Items, RankItem{Key: row.Key, RequestCount: row.RequestCount, ResponseBytes: *row.ResponseBytes, Host: row.Host, Port: row.Port})
		pages[row.Dimension] = page
	}
	for dim, page := range pages {
		if len(rows) > 0 && len(page.Items) == 0 || !validRankRows(page.Items, rankCursor{}, false) {
			return nil, ErrInvalidResponse
		}
		page.Items = page.Items[:min(10, len(page.Items))]
		page.SnapshotAt = queries.filter.SnapshotAt
		pages[dim] = page
	}
	return pages, nil
}

func (queries *DashboardQueries) DashboardBlockedIPs(ctx context.Context) (uint64, []BlockedIPTrendPoint, error) {
	maxHours := int(queries.filter.To.Sub(queries.filter.From) / time.Hour)
	rows, err := queryRows[blockedIPTrendResponseRow](queries.client, ctx, dashboardBlockedIPsSQL, queries.params, maxHours+1)
	if err != nil {
		return 0, nil, err
	}
	if len(rows) == 0 || rows[0].BucketUnix == nil || *rows[0].BucketUnix != -1 || rows[0].Count == nil {
		return 0, nil, ErrInvalidResponse
	}
	points, err := blockedIPTrendPoints(rows[1:], queries.filter)
	if err != nil {
		return 0, nil, err
	}
	count := *rows[0].Count
	remaining := count
	for _, point := range points {
		if point.BlockedIPCount == 0 || point.BlockedIPCount > count {
			return 0, nil, ErrInvalidResponse
		}
		remaining -= min(remaining, point.BlockedIPCount)
	}
	if remaining != 0 {
		return 0, nil, ErrInvalidResponse
	}
	return count, points, nil
}
