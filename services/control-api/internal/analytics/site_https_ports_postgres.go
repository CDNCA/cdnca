package analytics

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresSiteHTTPSPortReader reads sites.https_ports for the URL ranking's
// scheme. The site IDs come from an already scoped ranking page, and only
// ports are returned.
type PostgresSiteHTTPSPortReader struct {
	pool *pgxpool.Pool
}

func NewPostgresSiteHTTPSPortReader(pool *pgxpool.Pool) *PostgresSiteHTTPSPortReader {
	return &PostgresSiteHTTPSPortReader{pool: pool}
}

func (reader *PostgresSiteHTTPSPortReader) SiteHTTPSPorts(ctx context.Context, siteIDs []string) (map[string][]uint16, error) {
	return readSiteHTTPSPorts(reader.pool.Query(ctx,
		`SELECT id::text, https_ports FROM sites WHERE id = ANY($1::uuid[])`, siteIDs))
}

// ForDashboardSnapshot copies the service for one authorized transaction. A
// dashboard never returns RankPage.RetainedFrom, so it needs no retention read.
func (service Service) ForDashboardSnapshot(ctx context.Context, tx pgx.Tx, scopeID *uuid.UUID, factsDone <-chan struct{}, grace time.Time) *Service {
	service.retention = nil
	if _, ok := service.httpsPorts.(*PostgresSiteHTTPSPortReader); ok {
		service.httpsPorts = snapshotSiteHTTPSPortReader{ctx, tx, scopeID, factsDone, grace}
	}
	return &service
}

type snapshotSiteHTTPSPortReader struct {
	requestCtx context.Context
	tx         pgx.Tx
	scopeID    *uuid.UUID
	factsDone  <-chan struct{}
	grace      time.Time
}

func (reader snapshotSiteHTTPSPortReader) SiteHTTPSPorts(ctx context.Context, siteIDs []string) (map[string][]uint16, error) {
	if reader.factsDone != nil {
		select {
		case <-reader.factsDone:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Canceling pgx I/O can close the whole connection. Only the request may
	// do that. Let PostgreSQL interrupt optional work inside a savepoint and
	// always roll it back to restore the previous statement_timeout.
	tx, err := reader.tx.Begin(reader.requestCtx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(reader.requestCtx)
	budget := 350 * time.Millisecond
	// After the grace period a slow summary can still leave details active
	// until the detail context's own deadline.
	if remaining := time.Until(reader.grace); remaining > 0 {
		budget = min(budget, remaining)
	}
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline))
	}
	if budget < time.Millisecond {
		return nil, context.DeadlineExceeded
	}
	if _, err := tx.Exec(reader.requestCtx, `SELECT set_config('statement_timeout',
		LEAST(NULLIF(setting::integer, 0), $1::integer)::text, true)
		FROM pg_catalog.pg_settings WHERE name='statement_timeout'`, budget.Milliseconds()); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return readSiteHTTPSPorts(tx.Query(reader.requestCtx, `SELECT id::text, https_ports FROM sites
		WHERE id = ANY($1::uuid[]) AND ($2::uuid IS NULL OR scope_id=$2)`, siteIDs, reader.scopeID))
}

func readSiteHTTPSPorts(rows pgx.Rows, err error) (map[string][]uint16, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string][]uint16)
	for rows.Next() {
		var id string
		var raw []string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		result[id] = parseHTTPSPorts(raw)
	}
	return result, rows.Err()
}

// parseHTTPSPorts keeps the valid ports of sites.https_ports (text[]).
func parseHTTPSPorts(raw []string) []uint16 {
	ports := make([]uint16, 0, len(raw))
	for _, value := range raw {
		if port, err := strconv.ParseUint(value, 10, 16); err == nil && port != 0 {
			ports = append(ports, uint16(port))
		}
	}
	return ports
}
