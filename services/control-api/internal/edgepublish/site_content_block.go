package edgepublish

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 内容封禁 (internal/contentblock, migration 710): a site's active
// content blocks are its own items and the platform-wide items whose host the
// site serves (its name, or the wildcard of the host's parent). A scope
// without any adds nothing to its site objects and requires nothing.

// activeContentBlocksSQL selects (site_id, rule) of the scope's live sites
// ($1); $2 optionally narrows to site IDs (text[]; NULL: every site).
const activeContentBlocksSQL = `
	SELECT s.id::text, b.id::text, b.match, b.host, b.path, b.resource_type
	FROM content_blocks b JOIN sites s ON s.id=b.site_id AND s.scope_id=b.site_scope_id
	WHERE b.status='active' AND s.scope_id=$1 AND s.deleted_at IS NULL AND ($2::text[] IS NULL OR s.id::text=ANY($2::text[]))
	UNION ALL
	SELECT DISTINCT s.id::text, b.id::text, b.match, b.host, b.path, b.resource_type
	FROM content_blocks b
	JOIN site_domain_active active ON active.canonical_domain IN (b.host, b.wildcard_host)
	JOIN sites s ON s.id=active.site_id AND s.scope_id=active.scope_id
	WHERE b.status='active' AND b.site_id IS NULL AND active.scope_id=$1 AND s.deleted_at IS NULL
	  AND ($2::text[] IS NULL OR s.id::text=ANY($2::text[]))`

// loadSiteContentBlocks fills facts[site].ContentBlocks for every live site
// of the scope with an active item (convertSiteObjectV2 keeps the ones the
// published names serve: siteContentBlock).
func loadSiteContentBlocks(ctx context.Context, tx pgx.Tx, scopeID uuid.UUID, facts map[string]siteObjectV2Facts) error {
	rows, err := tx.Query(ctx, activeContentBlocksSQL, scopeID, nil)
	if err != nil {
		return fmt.Errorf("%w: load site content blocks", ErrPersistence)
	}
	defer rows.Close()
	for rows.Next() {
		var siteID string
		var rule edgesite.ContentBlockRule
		if err := rows.Scan(&siteID, &rule.ID, &rule.Match, &rule.Host, &rule.Path, &rule.Type); err != nil {
			return fmt.Errorf("%w: scan site content block", ErrPersistence)
		}
		if value, ok := facts[siteID]; ok {
			value.ContentBlocks = append(value.ContentBlocks, rule)
			facts[siteID] = value
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: iterate site content blocks", ErrPersistence)
	}
	return nil
}

// requireContentBlockCapability: a release whose sites include one with an
// active item requires SITE_CONTENT_BLOCK v1, so a target node without it is
// refused and named (TargetCapabilityError). Both the compiled document and
// the system overlay call it.
func requireContentBlockCapability(ctx context.Context, tx pgx.Tx, scopeID uuid.UUID, document *siteRuntimeV2Document) error {
	ids := make([]string, len(document.Sites))
	for index, site := range document.Sites {
		ids[index] = site.ID
	}
	var required bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (`+activeContentBlocksSQL+`)`, scopeID, ids).Scan(&required); err != nil {
		return fmt.Errorf("%w: load site content blocks", ErrPersistence)
	}
	if required {
		requireSiteRuntimeV2Capability(document, siteobject.ContentBlockCapability, siteobject.ContentBlockAPIVersion)
	}
	return nil
}

// withoutContentBlockCapability drops the items unless the release root
// requires SITE_CONTENT_BLOCK (an older node would refuse the field).
func withoutContentBlockCapability(source siteObjectsV2Source, facts map[string]siteObjectV2Facts) {
	for _, capability := range source.Capabilities {
		if capability.Name == siteobject.ContentBlockCapability && capability.APIVersion >= siteobject.ContentBlockAPIVersion {
			return
		}
	}
	for siteID, value := range facts {
		if value.ContentBlocks != nil {
			value.ContentBlocks = nil
			facts[siteID] = value
		}
	}
}

// siteContentBlock is the site object field of rules: the URL items whose
// host one of domains serves (the name itself, or a "*.<parent>" wildcard)
// and every path item, sorted; nil when none remains.
func siteContentBlock(rules []edgesite.ContentBlockRule, domains []string) *edgesite.ContentBlock {
	kept := make([]edgesite.ContentBlockRule, 0, len(rules))
	for _, rule := range rules {
		if edgesite.ContentBlockHostMatch(rule.Match) && !contentBlockHostServed(rule.Host, domains) {
			continue
		}
		kept = append(kept, rule)
	}
	if len(kept) == 0 {
		return nil
	}
	slices.SortFunc(kept, func(a, b edgesite.ContentBlockRule) int {
		for _, pair := range [][2]string{{a.Match, b.Match}, {a.Host, b.Host}, {a.Path, b.Path}, {a.Type, b.Type}, {a.ID, b.ID}} {
			if c := strings.Compare(pair[0], pair[1]); c != 0 {
				return c
			}
		}
		return 0
	})
	kept = slices.CompactFunc(kept, func(a, b edgesite.ContentBlockRule) bool { return a.ID == b.ID })
	return &edgesite.ContentBlock{Rules: kept}
}

func contentBlockHostServed(host string, domains []string) bool {
	if slices.Contains(domains, host) {
		return true
	}
	if index := strings.IndexByte(host, '.'); index > 0 {
		return slices.Contains(domains, "*."+host[index+1:])
	}
	return false
}
