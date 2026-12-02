package edgepublish

import (
	"net/netip"
	"testing"

	"github.com/google/uuid"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
)

func TestPeerCacheForMembersAndCapability(t *testing.T) {
	capable := []*agentv1.Capability{{Name: agentv1.CapabilityName_CAPABILITY_NAME_PEER_CACHE, ApiVersion: siteobject.PeerCacheAPIVersion}}
	a, b, c := uuid.MustParse("00000000-0000-4000-8000-00000000000a"), uuid.MustParse("00000000-0000-4000-8000-00000000000b"),
		uuid.MustParse("00000000-0000-4000-8000-00000000000c")
	site := "00000000-0000-4000-8000-000000000001"
	member := func(id uuid.UUID, address string) peerCacheMember {
		parsed := netip.MustParseAddr(address)
		return peerCacheMember{nodeID: id, address: parsed, sources: []netip.Addr{parsed}, weight: 100}
	}
	rings := []*peerCacheRing{{id: uuid.MustParse("00000000-0000-4000-8000-0000000000ff"), connectTimeoutMS: 300,
		sites: map[string]bool{site: true}, members: []peerCacheMember{member(a, "192.0.2.1"), member(b, "192.0.2.2"), member(c, "192.0.2.3")}}}
	advertised := map[uuid.UUID][]*agentv1.Capability{a: capable, b: capable, c: nil}
	cache := peerCacheFor(rings, a, []string{site}, advertised)
	if cache == nil || !cache.Validate() || len(cache.Rings[0].Members) != 2 {
		t.Fatalf("cache = %+v", cache)
	}
	if peerCacheFor(rings, c, []string{site}, advertised) != nil {
		t.Fatal("a node without PEER_CACHE got rings")
	}
	delete(advertised, b)
	if peerCacheFor(rings, a, []string{site}, advertised) != nil {
		t.Fatal("a ring with one capable recipient was kept")
	}
}
