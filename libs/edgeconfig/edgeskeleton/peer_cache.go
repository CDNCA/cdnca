package edgeskeleton

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

// Node peer cache (ADR 0035, PEER_CACHE v1). Rendered only when some
// ring has a website on this node: configure's peer_cache (cdnca_dynroute
// loads cdnca_peer), the breaker dictionary and the peer hop variable.
// Without a ring nothing here is rendered: the configuration is the same as
// without the feature.

// PeerRing is one ring of one scope release on this node: the line group's
// members (siteobject.PeerCacheMember, sorted by node ID), the websites of
// the scope that use it, and the ring key the Agent derived from the
// scope's content key (siteobject.PeerCacheRingKey).
type PeerRing struct {
	ID               string                       `json:"id"`
	ScopeID          string                       `json:"scope_id"`
	ConnectTimeoutMS int                          `json:"connect_timeout_ms"`
	Key              []byte                       `json:"key"`
	Members          []siteobject.PeerCacheMember `json:"members"`
	SiteIDs          []string                     `json:"site_ids"`
}

// PeerCache is Input.PeerCache: the rings, and this node's ID (its member
// in each ring).
type PeerCache struct {
	NodeID string
	Rings  []PeerRing
}

const (
	// PeerStateDictionary is the per node breaker state (cdnca_peer).
	PeerStateDictionary      = "cdnca_peer_state"
	PeerStateDictionaryBytes = 1 << 20
	// PeerHopVariable is "1" for a peer hop this node verified (set in
	// server_rewrite, survives ngx.exec): it serves it, never forwards it
	// to another peer, and checks the cache epoch.
	PeerHopVariable = "cdnca_peer_hop"
)

// PeerVariables are declared only with a ring.
var PeerVariables = []string{PeerHopVariable}

// PeerCacheFromRings keeps the rings' websites this node serves (sites) and
// the rings left with one; nil when none.
func PeerCacheFromRings(nodeID string, rings []PeerRing, serving map[string]bool) *PeerCache {
	var kept []PeerRing
	for _, ring := range rings {
		var sites []string
		for _, id := range ring.SiteIDs {
			if serving[id] {
				sites = append(sites, id)
			}
		}
		if len(sites) == 0 || len(ring.Members) < 2 || len(ring.Key) == 0 {
			continue
		}
		ring.SiteIDs = sites
		kept = append(kept, ring)
	}
	if len(kept) == 0 || nodeID == "" {
		return nil
	}
	return &PeerCache{NodeID: nodeID, Rings: kept}
}

func peerCacheHTTP(output *bytes.Buffer, input Input) {
	if input.PeerCache == nil || input.Maintenance != nil {
		return
	}
	fmt.Fprintf(output, "  lua_shared_dict %s %dm;\n", PeerStateDictionary, PeerStateDictionaryBytes>>20)
}

// peerCacheConfigure is configure's peer_cache: the rings as one JSON
// string cdnca_peer decodes once in the master.
func peerCacheConfigure(input Input) string {
	if input.PeerCache == nil || input.Maintenance != nil {
		return ""
	}
	encoded, err := json.Marshal(struct {
		NodeID string     `json:"node_id"`
		Rings  []PeerRing `json:"rings"`
	}{input.PeerCache.NodeID, input.PeerCache.Rings})
	if err != nil {
		return ""
	}
	return "      peer_cache = " + strconv.Quote(string(encoded)) + ",\n"
}
