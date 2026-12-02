package edgepublish

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
)

// Node peer cache (ADR 0035, migration 711). A line group with peer
// cache on (node_line_group_peer_cache) is one ring: its enabled endpoints'
// active nodes. Each key document of a member that declares PEER_CACHE
// carries the rings of the release's websites whose line group (the
// website's own, else its package's) has it; the ring's members are the
// release's recipients that declare it. No ring key is carried (the Agent
// derives it from the content key, siteobject.PeerCacheRingKey).

// peerCacheRing is a ring as read for one release.
type peerCacheRing struct {
	id               uuid.UUID
	connectTimeoutMS int
	sites            map[string]bool
	members          []peerCacheMember
}

type peerCacheMember struct {
	nodeID  uuid.UUID
	address netip.Addr
	sources []netip.Addr
	weight  int
}

// loadPeerCacheRings reads the rings of the release's websites; nil when no
// website's line group has peer cache on (the common case: one query).
func loadPeerCacheRings(ctx context.Context, tx pgx.Tx, scopeID uuid.UUID, siteIDs []string) ([]*peerCacheRing, error) {
	if len(siteIDs) == 0 {
		return nil, nil
	}
	parsed := make([]uuid.UUID, 0, len(siteIDs))
	for _, siteID := range siteIDs {
		id, err := uuid.Parse(siteID)
		if err != nil {
			return nil, fmt.Errorf("%w: release website id", ErrInvalidInput)
		}
		parsed = append(parsed, id)
	}
	rows, err := tx.Query(ctx, `
		SELECT setting.line_group_id,setting.connect_timeout_ms,site.id::text
		FROM sites site
		LEFT JOIN package_subscriptions subscription ON subscription.tenant_scope_id=site.scope_id
		 AND subscription.id=site.package_subscription_id AND subscription.deleted_at IS NULL
		LEFT JOIN LATERAL (SELECT package_subscription_current_product_snapshot(subscription.id,now()) AS product_snapshot) subscription_current ON true
		JOIN node_line_group_peer_cache setting ON setting.enabled AND setting.line_group_id=COALESCE(site.node_group_id,
		     (subscription_current.product_snapshot->'spec'->>'node_group_id')::uuid,
		     -- community edition: no package, no own group -> the platform default
		     (SELECT platform_default.id FROM node_line_groups platform_default WHERE platform_default.is_platform_default AND platform_default.deleted_at IS NULL AND site.node_group_id IS NULL AND site.package_subscription_id IS NULL))
		JOIN node_line_groups line_group ON line_group.id=setting.line_group_id AND line_group.deleted_at IS NULL
		WHERE site.scope_id=$1 AND site.id=ANY($2::uuid[]) AND site.deleted_at IS NULL
		ORDER BY 1`, scopeID, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: read peer cache line groups", ErrPersistence)
	}
	var rings []*peerCacheRing
	byID := map[uuid.UUID]*peerCacheRing{}
	for rows.Next() {
		var lineGroupID uuid.UUID
		var timeout int
		var siteID string
		if err := rows.Scan(&lineGroupID, &timeout, &siteID); err != nil {
			rows.Close()
			return nil, fmt.Errorf("%w: scan peer cache line groups", ErrPersistence)
		}
		ring := byID[lineGroupID]
		if ring == nil {
			ring = &peerCacheRing{id: lineGroupID, connectTimeoutMS: timeout, sites: map[string]bool{}}
			byID[lineGroupID] = ring
			rings = append(rings, ring)
		}
		ring.sites[siteID] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read peer cache line groups", ErrPersistence)
	}
	if len(rings) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, len(rings))
	for index, ring := range rings {
		ids[index] = ring.id
	}
	if err := loadPeerCacheMembers(ctx, tx, ids, byID); err != nil {
		return nil, err
	}
	return rings, nil
}

// loadPeerCacheMembers: the enabled endpoints of each group's current
// revision whose node is active, one member per node (address: its first
// endpoint, IPv4 first; weight: its endpoints' highest).
func loadPeerCacheMembers(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, byID map[uuid.UUID]*peerCacheRing) error {
	rows, err := tx.Query(ctx, `
		SELECT endpoint.line_group_id,endpoint.node_id,host(endpoint.address),endpoint.weight,
		       COALESCE(host(node.ipv4),''),COALESCE(host(node.ipv6),'')
		FROM node_line_groups line_group
		JOIN node_line_endpoints endpoint ON endpoint.tenant_scope_id=line_group.tenant_scope_id
		 AND endpoint.line_group_id=line_group.id AND endpoint.config_revision=line_group.current_revision
		 AND endpoint.enabled AND endpoint.node_id IS NOT NULL
		JOIN nodes node ON node.id=endpoint.node_id AND node.admin_state='active'
		WHERE line_group.id=ANY($1::uuid[]) AND line_group.deleted_at IS NULL
		ORDER BY endpoint.line_group_id,endpoint.node_id,family(endpoint.address),endpoint.address`, ids)
	if err != nil {
		return fmt.Errorf("%w: read peer cache members", ErrPersistence)
	}
	defer rows.Close()
	for rows.Next() {
		var lineGroupID, nodeID uuid.UUID
		var address, ipv4, ipv6 string
		var weight int
		if err := rows.Scan(&lineGroupID, &nodeID, &address, &weight, &ipv4, &ipv6); err != nil {
			return fmt.Errorf("%w: scan peer cache members", ErrPersistence)
		}
		ring := byID[lineGroupID]
		parsed, err := netip.ParseAddr(address)
		if ring == nil || err != nil {
			continue
		}
		parsed = parsed.Unmap()
		last := len(ring.members) - 1
		if last < 0 || ring.members[last].nodeID != nodeID {
			ring.members = append(ring.members, peerCacheMember{nodeID: nodeID, address: parsed, weight: weight})
			last++
			for _, extra := range []string{ipv4, ipv6} {
				if value, err := netip.ParseAddr(extra); err == nil {
					ring.members[last].sources = append(ring.members[last].sources, value.Unmap())
				}
			}
		}
		member := &ring.members[last]
		member.weight = max(member.weight, weight)
		member.sources = append(member.sources, parsed)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: read peer cache members", ErrPersistence)
	}
	return nil
}

// peerCapable: the node declares PEER_CACHE v1.
func peerCapable(advertised []*agentv1.Capability) bool {
	for _, capability := range advertised {
		if capability.GetName() == agentv1.CapabilityName_CAPABILITY_NAME_PEER_CACHE &&
			capability.GetApiVersion() >= siteobject.PeerCacheAPIVersion {
			return true
		}
	}
	return false
}

// peerCacheFor is nodeID's KeyDocument.PeerCache: the rings it is a member
// of, each with the members that receive this release and declare
// PEER_CACHE; a ring left with fewer than two such members is omitted (it
// would only ever choose this node). nil when none.
func peerCacheFor(rings []*peerCacheRing, nodeID uuid.UUID, siteIDs []string,
	advertised map[uuid.UUID][]*agentv1.Capability) *siteobject.PeerCache {
	if len(rings) == 0 || !peerCapable(advertised[nodeID]) {
		return nil
	}
	var result []siteobject.PeerCacheRing
	for _, ring := range rings {
		var members []siteobject.PeerCacheMember
		self := false
		for _, member := range ring.members {
			if _, recipient := advertised[member.nodeID]; !recipient || !peerCapable(advertised[member.nodeID]) {
				continue
			}
			self = self || member.nodeID == nodeID
			members = append(members, siteobject.PeerCacheMember{NodeID: member.nodeID.String(),
				Address: member.address.String(), Sources: peerSources(member.sources), Weight: min(max(member.weight, 1), 100)})
		}
		sites := siteobject.NewSiteBitmap(siteIDs, ring.sites)
		if !self || len(members) < 2 || len(members) > siteobject.MaxPeerCacheMembers || sites == nil {
			continue
		}
		slices.SortFunc(members, func(left, right siteobject.PeerCacheMember) int { return compareText(left.NodeID, right.NodeID) })
		result = append(result, siteobject.PeerCacheRing{ID: ring.id.String(), ConnectTimeoutMS: ring.connectTimeoutMS,
			Members: members, Sites: sites})
	}
	if len(result) == 0 {
		return nil
	}
	slices.SortFunc(result, func(left, right siteobject.PeerCacheRing) int { return compareText(left.ID, right.ID) })
	if len(result) > siteobject.MaxPeerCacheRings {
		result = result[:siteobject.MaxPeerCacheRings]
	}
	return &siteobject.PeerCache{Rings: result}
}

// peerSources: canonical, sorted, unique, at most MaxPeerCacheMemberSources.
func peerSources(addresses []netip.Addr) []string {
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		values = append(values, address.String())
	}
	slices.Sort(values)
	values = slices.Compact(values)
	if len(values) > siteobject.MaxPeerCacheMemberSources {
		values = values[:siteobject.MaxPeerCacheMemberSources]
	}
	return values
}

func compareText(left, right string) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	}
	return 0
}
