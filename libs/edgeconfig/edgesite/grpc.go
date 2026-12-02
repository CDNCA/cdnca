package edgesite

import "fmt"

// gRPC origins (SITE_ORIGIN_GRPC): an origin pool whose
// endpoints have scheme grpc (cleartext HTTP/2) or grpcs (TLS) is passed
// with grpc_pass (edgeskeleton GRPCLocation). The node moves a request to
// the gRPC location once, before the cache, when its pool is chosen, so
// every pool a request of the site may use is gRPC of one kind, and the
// HTTP proxy path's extras (L2 tier, redirect following, the search engine
// pool, request signing) are absent. gRPC arrives over HTTP/2, served on the
// site's TLS listeners. grpcs verifies against the node's CA store
// ("system") or not at all ("none"): grpc_pass has no Lua verification hook.

// TLSScheme: the endpoint is reached over TLS (https or grpcs).
func (endpoint Endpoint) TLSScheme() bool {
	return endpoint.Scheme == "https" || endpoint.Scheme == "grpcs"
}

// UsesGRPC: an origin pool of the site reaches its endpoints over gRPC.
func (origin Origin) UsesGRPC() bool {
	for _, pool := range origin.Pools {
		for _, endpoint := range pool.Endpoints {
			if endpoint.Scheme == "grpc" || endpoint.Scheme == "grpcs" {
				return true
			}
		}
	}
	return false
}

func validateSiteGRPC(site Site) error {
	origin := site.Origin
	if !origin.UsesGRPC() {
		return nil
	}
	fail := func(what string) error { return fmt.Errorf("%w: grpc origin %s", ErrInvalid, what) }
	http2 := false
	for _, listener := range site.Listeners {
		http2 = http2 || listener.TLS != nil && listener.HTTP2
	}
	if !http2 {
		return fail("needs a TLS listener with HTTP/2")
	}
	if origin.L2 != nil || origin.FollowRedirect != nil || origin.SearchEngine != nil || len(origin.Auth) != 0 ||
		origin.HTTPSPoolID != "" {
		return fail("with L2, redirect following, a search engine pool, signing or an HTTPS pool")
	}
	for _, pool := range origin.Pools {
		if pool.Kind != PoolOrigin || pool.FollowPort {
			return fail("pool " + pool.ID)
		}
		for _, endpoint := range pool.Endpoints {
			switch {
			case endpoint.Scheme == "grpc":
			case endpoint.Scheme == "grpcs" && (endpoint.TrustAnchor == "system" || endpoint.TrustAnchor == TrustNone):
			default:
				return fail("endpoint " + endpoint.ID + " scheme or trust")
			}
		}
	}
	return nil
}
