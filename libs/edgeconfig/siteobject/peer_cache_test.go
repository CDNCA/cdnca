package siteobject

import (
	"bytes"
	"testing"
)

func peerCacheFixture() *PeerCache {
	return &PeerCache{Rings: []PeerCacheRing{{
		ID: "11111111-1111-4111-8111-111111111111", ConnectTimeoutMS: 300,
		Members: []PeerCacheMember{
			{NodeID: "22222222-2222-4222-8222-222222222222", Address: "192.0.2.1", Sources: []string{"192.0.2.1"}, Weight: 100},
			{NodeID: "33333333-3333-4333-8333-333333333333", Address: "2001:db8::1", Sources: []string{"198.51.100.1", "2001:db8::1"}, Weight: 1},
		},
		Sites: NewSiteBitmap([]string{"a", "b"}, map[string]bool{"b": true}),
	}}}
}

func TestPeerCacheValidate(t *testing.T) {
	if !peerCacheFixture().Validate() || !(*PeerCache)(nil).Validate() {
		t.Fatal("valid peer cache refused")
	}
	for name, mutate := range map[string]func(*PeerCache){
		"no rings":         func(cache *PeerCache) { cache.Rings = nil },
		"one member":       func(cache *PeerCache) { cache.Rings[0].Members = cache.Rings[0].Members[:1] },
		"members unsorted": func(cache *PeerCache) { m := cache.Rings[0].Members; m[0], m[1] = m[1], m[0] },
		"timeout low":      func(cache *PeerCache) { cache.Rings[0].ConnectTimeoutMS = 49 },
		"timeout high":     func(cache *PeerCache) { cache.Rings[0].ConnectTimeoutMS = 2001 },
		"weight":           func(cache *PeerCache) { cache.Rings[0].Members[0].Weight = 0 },
		"address":          func(cache *PeerCache) { cache.Rings[0].Members[0].Address = "::ffff:192.0.2.1" },
		"sources unsorted": func(cache *PeerCache) { cache.Rings[0].Members[1].Sources = []string{"2001:db8::1", "198.51.100.1"} },
		"no sites":         func(cache *PeerCache) { cache.Rings[0].Sites = nil },
	} {
		cache := peerCacheFixture()
		mutate(cache)
		if cache.Validate() {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPeerCacheRingKeyAndSites(t *testing.T) {
	key := PeerCacheRingKey(bytes.Repeat([]byte{7}, ContentKeySize), "ring")
	if len(key) != 32 || !bytes.Equal(key, PeerCacheRingKey(bytes.Repeat([]byte{7}, ContentKeySize), "ring")) ||
		bytes.Equal(key, PeerCacheRingKey(bytes.Repeat([]byte{7}, ContentKeySize), "other")) {
		t.Fatal("ring key is not a deterministic per ring derivation")
	}
	sites := peerCacheFixture().Rings[0].SiteIDs([]string{"b", "a"})
	if len(sites) != 1 || sites[0] != "b" {
		t.Fatalf("sites = %v", sites)
	}
}
