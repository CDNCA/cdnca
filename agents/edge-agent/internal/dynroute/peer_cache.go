package dynroute

import (
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
)

// peerCache is the skeleton's node peer cache (ADR 0035): the rings'
// websites among the sites this render serves; nil without one.
func peerCache(nodeID string, rings []edgeskeleton.PeerRing, sites []edgesite.Site) *edgeskeleton.PeerCache {
	if len(rings) == 0 {
		return nil
	}
	serving := make(map[string]bool, len(sites))
	for _, site := range sites {
		serving[site.SiteID] = true
	}
	return edgeskeleton.PeerCacheFromRings(nodeID, rings, serving)
}
