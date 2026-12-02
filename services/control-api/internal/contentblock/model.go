// Package contentblock is 内容封禁: blocked URLs and paths of violating
// images, videos and audio. A tenant blocks items on its own sites; a platform
// administrator also on any site, and platform-wide by exact URL or URL
// prefix (the publication gives such an item to every site serving its
// host). An item is active until lifted (kept for the record) or deleted.
//
// Every write advances the affected sites' revision and queues their
// publication (edgeautopublish.EnqueueSiteSettingTx; a manual scope shows it
// pending), so the next publication carries the active items in the site
// objects (edgepublish loadSiteContentBlocks) and drops lifted ones. Nodes
// answer a matching request with the fixed 451 page
// (edge/openresty/dynroute/cdnca_content_block.lua).
package contentblock

import (
	"errors"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/services/control-api/internal/domaintrust"
	"github.com/google/uuid"
)

var (
	ErrInvalidInput     = errors.New("invalid content block input")
	ErrNotFound         = errors.New("content block not found")
	ErrConflict         = errors.New("content block already active")
	ErrPermissionDenied = errors.New("content block permission denied")
	ErrHostNotServed    = errors.New("the URL's host is not one of the site's domains")
	ErrAlreadyLifted    = errors.New("content block already lifted")
)

const (
	StatusActive = "active"
	StatusLifted = "lifted"

	MaxReasonRunes = 512
	// MaxImportItems bounds one import request; the console splits larger
	// imports into batches, so the number of items is not bounded.
	MaxImportItems = 5000
	MaxListLimit   = 200

	AuditCreate = "content_block.create"
	AuditImport = "content_block.import"
	AuditLift   = "content_block.lift"
	AuditDelete = "content_block.delete"
)

// Actor is the authenticated principal (security_policies.read / manage
// checked by the caller).
type Actor struct {
	UserID    uuid.UUID
	ScopeID   uuid.UUID
	ScopeKind string
}

func (actor Actor) platform() bool { return actor.ScopeKind == "platform" }

func validActor(actor Actor) bool {
	return actor.UserID != uuid.Nil && actor.ScopeID != uuid.Nil && (actor.ScopeKind == "platform" || actor.ScopeKind == "tenant")
}

// Item is one content block.
type Item struct {
	ID uuid.UUID `json:"id"`
	// SiteID nil: a platform-wide item.
	SiteID       *uuid.UUID `json:"site_id"`
	SiteDomain   string     `json:"site_domain,omitempty"`
	Match        string     `json:"match"`
	Host         string     `json:"host"`
	Path         string     `json:"path"`
	ResourceType string     `json:"resource_type"`
	Reason       string     `json:"reason"`
	Status       string     `json:"status"`
	// Platform: created by a platform administrator (a tenant cannot lift
	// or delete it).
	Platform     bool       `json:"platform"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	LiftedBy     string     `json:"lifted_by,omitempty"`
	LiftedAt     *time.Time `json:"lifted_at,omitempty"`
	LiftReason   string     `json:"lift_reason,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
	Republished  int        `json:"republished_sites,omitempty"`
	ReadOnly     bool       `json:"read_only"`
	ownerScopeID uuid.UUID
	siteScopeID  uuid.UUID
}

// Input is one item to create. Target is the URL (url, url_prefix: with or
// without scheme, the query is ignored) or the path (path, path_prefix).
type Input struct {
	SiteID       *uuid.UUID `json:"site_id"`
	Match        string     `json:"match"`
	Target       string     `json:"target"`
	ResourceType string     `json:"resource_type"`
	Reason       string     `json:"reason"`
}

// ListFilter: SiteID narrows to one site, Global to platform-wide items
// (platform only), Status to active / lifted, Query searches host, path and
// reason.
type ListFilter struct {
	SiteID *uuid.UUID
	Global bool
	Status string
	Query  string
	Limit  int
	Offset int
}

type ListResult struct {
	Items []Item `json:"items"`
	Total int64  `json:"total"`
}

// ImportResult: Created items, and the refused lines (1-based index of the
// input) with their error code.
type ImportResult struct {
	Created []Item        `json:"created"`
	Refused []ImportError `json:"refused"`
}

type ImportError struct {
	Index int    `json:"index"`
	Code  string `json:"code"`
}

// Request carries the request facts of a write.
type Request struct {
	RequestID string
	SourceIP  string
}

// normalized is a validated Input.
type normalized struct {
	siteID       *uuid.UUID
	match        string
	host         string
	path         string
	resourceType string
	reason       string
}

// normalize validates input. A platform-wide item must be a URL match.
func normalize(input Input) (normalized, error) {
	result := normalized{siteID: input.SiteID, match: strings.TrimSpace(input.Match),
		resourceType: strings.TrimSpace(input.ResourceType), reason: strings.TrimSpace(input.Reason)}
	if result.siteID != nil && *result.siteID == uuid.Nil {
		return normalized{}, ErrInvalidInput
	}
	if !edgesite.ValidContentBlockMatch(result.match) || !edgesite.ValidContentBlockType(result.resourceType) ||
		result.reason == "" || utf8.RuneCountInString(result.reason) > MaxReasonRunes || !utf8.ValidString(result.reason) {
		return normalized{}, ErrInvalidInput
	}
	target := strings.TrimSpace(input.Target)
	if edgesite.ContentBlockHostMatch(result.match) {
		host, rawPath, err := splitURL(target)
		if err != nil {
			return normalized{}, err
		}
		result.host, result.path = host, rawPath
	} else {
		if result.siteID == nil {
			return normalized{}, ErrInvalidInput
		}
		if index := strings.IndexAny(target, "?#"); index >= 0 {
			target = target[:index]
		}
		result.path = target
	}
	cleaned, ok := cleanPath(result.path)
	if !ok {
		return normalized{}, ErrInvalidInput
	}
	result.path = cleaned
	return result, nil
}

// splitURL is the host and decoded path of a URL with or without scheme.
func splitURL(target string) (string, string, error) {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Hostname() == "" {
		return "", "", ErrInvalidInput
	}
	host, err := domaintrust.Normalize(parsed.Hostname(), false)
	if err != nil {
		return "", "", ErrInvalidInput
	}
	rawPath := parsed.Path
	if rawPath == "" {
		rawPath = "/"
	}
	return host, rawPath, nil
}

// cleanPath is the path as nginx $uri has it (dot segments resolved, slashes
// merged); a trailing slash stays.
func cleanPath(value string) (string, bool) {
	if !strings.HasPrefix(value, "/") {
		return "", false
	}
	cleaned := path.Clean(value)
	if strings.HasSuffix(value, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned, edgesite.ValidContentBlockPath(cleaned)
}

// wildcardOf is the "*.<parent>" name that also serves host.
func wildcardOf(host string) string {
	if index := strings.IndexByte(host, '.'); index > 0 {
		return "*." + host[index+1:]
	}
	return ""
}
