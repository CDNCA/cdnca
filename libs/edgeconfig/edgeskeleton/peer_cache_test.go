package edgeskeleton

import (
	"strings"
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

func TestPeerCacheOffRendersNothing(t *testing.T) {
	if peerCacheConfigure(Input{}) != "" {
		t.Fatal("configure without rings")
	}
	if PeerCacheFromRings("n1", nil, map[string]bool{"s": true}) != nil {
		t.Fatal("peer cache without rings")
	}
}

func TestPeerCacheFromRingsKeepsServedSites(t *testing.T) {
	ring := PeerRing{ID: "r", Key: []byte("k"), SiteIDs: []string{"a", "b"},
		Members: []siteobject.PeerCacheMember{{NodeID: "n1"}, {NodeID: "n2"}}}
	cache := PeerCacheFromRings("n1", []PeerRing{ring}, map[string]bool{"b": true})
	if cache == nil || len(cache.Rings) != 1 || len(cache.Rings[0].SiteIDs) != 1 || cache.Rings[0].SiteIDs[0] != "b" {
		t.Fatalf("cache = %+v", cache)
	}
	if PeerCacheFromRings("n1", []PeerRing{ring}, map[string]bool{"c": true}) != nil {
		t.Fatal("a ring with no served site was kept")
	}
	text := peerCacheConfigure(Input{PeerCache: cache})
	if !strings.HasPrefix(text, "      peer_cache = \"") || !strings.Contains(text, `\"node_id\":\"n1\"`) {
		t.Fatalf("configure = %q", text)
	}
	if peerCacheConfigure(Input{PeerCache: cache, Maintenance: &Maintenance{}}) != "" {
		t.Fatal("rendered under maintenance")
	}
}
