package gatewayclient

import (
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

// peerRings is the node peer cache rings of a release (ADR 0035): the key
// document's rings with their websites (the bitmap over the root's websites,
// ascending site_id, as SelectNodeSites reads WithheldSites) and the ring
// keys derived from the scope's content key. nil without rings.
func peerRings(scopeID string, cache *siteobject.PeerCache, contentKey []byte, entries []siteobject.BucketEntry) []edgeskeleton.PeerRing {
	if cache == nil || len(contentKey) == 0 {
		return nil
	}
	siteIDs := make([]string, len(entries))
	for index, entry := range entries {
		siteIDs[index] = entry.SiteID
	}
	rings := make([]edgeskeleton.PeerRing, 0, len(cache.Rings))
	for _, ring := range cache.Rings {
		sites := ring.SiteIDs(siteIDs)
		if len(sites) == 0 {
			continue
		}
		rings = append(rings, edgeskeleton.PeerRing{ID: ring.ID, ScopeID: scopeID, ConnectTimeoutMS: ring.ConnectTimeoutMS,
			Key: siteobject.PeerCacheRingKey(contentKey, ring.ID), Members: ring.Members, SiteIDs: sites})
	}
	if len(rings) == 0 {
		return nil
	}
	return rings
}
