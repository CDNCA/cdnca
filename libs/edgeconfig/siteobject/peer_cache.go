package siteobject

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"
	"sort"
)

// PeerCacheAPIVersion is the CAPABILITY_NAME_PEER_CACHE version (ADR 0035)
// an Agent declares and control needs to write KeyDocument.PeerCache.
const PeerCacheAPIVersion uint32 = 1

// Peer cache bounds (ADR 0035): rings per key document, members per ring,
// source addresses per member, the connect timeout range control enforces.
const (
	MaxPeerCacheRings            = 64
	MaxPeerCacheMembers          = 256
	MaxPeerCacheMemberSources    = 16
	MinPeerCacheConnectTimeoutMS = 50
	MaxPeerCacheConnectTimeoutMS = 2000
)

// PeerCache (PEER_CACHE v1, ADR 0035, per node: only a node that declares it
// and is a member of a ring gets the field) is the node peer cache rings of
// the release's websites: one ring per line group with peer cache on. The
// ring key is not carried: the Agent derives it from ContentKey
// (PeerCacheRingKey). Omitted when none.
type PeerCache struct {
	Rings []PeerCacheRing `json:"rings"`
}

// PeerCacheRing is one line group's ring. Members are sorted by NodeID and
// include this node; Sites marks the release's websites (root order) whose
// line group it is.
type PeerCacheRing struct {
	ID               string            `json:"id"`
	ConnectTimeoutMS int               `json:"connect_timeout_ms"`
	Members          []PeerCacheMember `json:"members"`
	Sites            *SiteBitmap       `json:"sites"`
}

// PeerCacheMember: Address is where peers reach the member (its first line
// endpoint address); Sources are the addresses its requests may come from
// (its line endpoint addresses and its node addresses, sorted, unique);
// Weight is its line endpoint weight (1..100).
type PeerCacheMember struct {
	NodeID  string   `json:"node_id"`
	Address string   `json:"address"`
	Sources []string `json:"sources"`
	Weight  int      `json:"weight"`
}

// Validate reports whether the peer cache is well formed.
func (cache *PeerCache) Validate() bool {
	if cache == nil {
		return true
	}
	if len(cache.Rings) == 0 || len(cache.Rings) > MaxPeerCacheRings {
		return false
	}
	for index, ring := range cache.Rings {
		if !uuidPattern.MatchString(ring.ID) || index > 0 && cache.Rings[index-1].ID >= ring.ID ||
			ring.ConnectTimeoutMS < MinPeerCacheConnectTimeoutMS || ring.ConnectTimeoutMS > MaxPeerCacheConnectTimeoutMS ||
			len(ring.Members) < 2 || len(ring.Members) > MaxPeerCacheMembers ||
			ring.Sites == nil || ring.Sites.Count() == 0 || ring.Sites.validate() != nil {
			return false
		}
		for position, member := range ring.Members {
			if !uuidPattern.MatchString(member.NodeID) || position > 0 && ring.Members[position-1].NodeID >= member.NodeID ||
				member.Weight < 1 || member.Weight > 100 || !validPeerAddress(member.Address) ||
				len(member.Sources) == 0 || len(member.Sources) > MaxPeerCacheMemberSources {
				return false
			}
			for at, source := range member.Sources {
				if !validPeerAddress(source) || at > 0 && member.Sources[at-1] >= source {
					return false
				}
			}
		}
	}
	return true
}

// validPeerAddress: a canonical IPv4 or IPv6 address (no zone, no mapped).
func validPeerAddress(value string) bool {
	address, err := netip.ParseAddr(value)
	return err == nil && address.Zone() == "" && !address.Is4In6() && address.String() == value
}

// PeerCacheRingKey is a ring's request signing key on a node (ADR 0035 §5):
// HMAC-SHA256(the scope's content key, "cdnca-peer-cache/v1|" + ring ID).
// Every node of a scope release holds the same content key, so the members
// sign and verify with the same key; control stores no other secret.
func PeerCacheRingKey(contentKey []byte, ringID string) []byte {
	mac := hmac.New(sha256.New, contentKey)
	mac.Write([]byte("cdnca-peer-cache/v1|" + ringID))
	return mac.Sum(nil)
}

// SiteIDs are the websites of siteIDs (the root's, any order) the ring's
// bitmap marks, in ascending order.
func (ring PeerCacheRing) SiteIDs(siteIDs []string) []string {
	sorted := append([]string(nil), siteIDs...)
	sort.Strings(sorted)
	var marked []string
	for index, id := range sorted {
		if ring.Sites.Withheld(index) {
			marked = append(marked, id)
		}
	}
	return marked
}
