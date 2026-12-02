package site

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// gRPC origins (migration 707; node capability SITE_ORIGIN_GRPC). The
// edge passes a visitor's gRPC call to the origin with grpc_pass: grpc on
// the pool's HTTP port, grpcs on its HTTPS port with the pool's TLS settings.
// gRPC needs HTTP/2 from the visitor, which the edge serves on HTTPS
// listeners: a gRPC site keeps HTTPS with HTTP/2 on.

const (
	OriginSchemeGRPC  = "grpc"
	OriginSchemeGRPCS = "grpcs"
)

var (
	// ErrOriginGRPCRequiresHTTP2: a gRPC origin on a site without HTTPS
	// access and HTTP/2 (API origin_grpc_requires_http2).
	ErrOriginGRPCRequiresHTTP2 = errors.New("site gRPC origin requires HTTPS access with HTTP/2")
	// ErrOriginGRPCUnsupported: an origin setting the gRPC pass does not
	// take (API origin_grpc_option_unsupported).
	ErrOriginGRPCUnsupported = errors.New("site gRPC origin does not take this origin setting")
)

func isGRPCScheme(scheme string) bool {
	return scheme == OriginSchemeGRPC || scheme == OriginSchemeGRPCS
}

// validateGRPCPool: a gRPC pool proxies every request with grpc_pass, so
// the settings of the HTTP proxy path (port following, search engine
// origin, redirect following, custom CA trust) do not apply.
func validateGRPCPool(pool OriginPool) error {
	if !isGRPCScheme(pool.Scheme) {
		return nil
	}
	if pool.FollowPort || pool.SearchEngineOrigin != "" ||
		pool.FollowRedirect != nil && pool.FollowRedirect.Enabled ||
		pool.Scheme == OriginSchemeGRPCS && pool.TLS.Trust == OriginTrustCustom {
		return ErrOriginGRPCUnsupported
	}
	return nil
}

// checkOriginGRPCIngress refuses a gRPC origin on a site without HTTPS
// access and HTTP/2. scheme "" reads the stored pool's.
func checkOriginGRPCIngress(ctx context.Context, tx pgx.Tx, siteID uuid.UUID, scheme string) error {
	var httpsEnabled, http2Enabled bool
	var httpsPorts int
	err := tx.QueryRow(ctx, `SELECT site.https_enabled, site.http2_enabled, cardinality(site.https_ports),
		       COALESCE(NULLIF($2, ''), (SELECT pool.origin_scheme FROM site_origin_pools pool WHERE pool.site_id=site.id), '')
		FROM sites site WHERE site.id=$1`, siteID, scheme).Scan(&httpsEnabled, &http2Enabled, &httpsPorts, &scheme)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if isGRPCScheme(scheme) && (!httpsEnabled || !http2Enabled || httpsPorts == 0) {
		return ErrOriginGRPCRequiresHTTP2
	}
	return nil
}
