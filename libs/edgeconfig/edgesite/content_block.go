package edgesite

import (
	"strings"
	"unicode/utf8"
)

// ContentBlock (内容封禁) is the site's active blocked URLs and paths:
// its own items and the platform's items whose host the site serves. The node
// answers a matching request with the fixed blocked page and status
// ContentBlockStatus (cdnca_content_block.lua). Omitted when the site has
// none; a site with it requires siteobject.ContentBlockCapability
// (CAPABILITY_NAME_SITE_CONTENT_BLOCK).
type ContentBlock struct {
	// Rules are sorted by (Match, Host, Path, Type, ID). Every active item
	// is carried: blocking has no item cap.
	Rules []ContentBlockRule `json:"rules"`
}

// ContentBlockRule is one blocked item. Match: url (Host + Path exact),
// url_prefix (Host + Path prefix), path (Path exact on any of the site's
// names), path_prefix. Path is the decoded, normalized URI path (nginx
// $uri), the query never counts. Type narrows the match to a resource type:
// image / video / audio by the path's extension or the response
// Content-Type ("" any). ID is the control plane item ID the node logs as
// the security rule ID.
type ContentBlockRule struct {
	ID    string `json:"id"`
	Match string `json:"match"`
	Host  string `json:"host,omitempty"`
	Path  string `json:"path"`
	Type  string `json:"type,omitempty"`
}

const (
	ContentBlockMatchURL        = "url"
	ContentBlockMatchURLPrefix  = "url_prefix"
	ContentBlockMatchPath       = "path"
	ContentBlockMatchPathPrefix = "path_prefix"

	ContentBlockTypeImage = "image"
	ContentBlockTypeVideo = "video"
	ContentBlockTypeAudio = "audio"

	// ContentBlockStatus is the status of the blocked page (451 Unavailable
	// For Legal Reasons).
	ContentBlockStatus      = 451
	MaxContentBlockPathSize = 2048
)

// ContentBlockHostMatch reports whether match carries a host.
func ContentBlockHostMatch(match string) bool {
	return match == ContentBlockMatchURL || match == ContentBlockMatchURLPrefix
}

// ValidContentBlockMatch / ValidContentBlockType are the accepted values.
func ValidContentBlockMatch(match string) bool {
	switch match {
	case ContentBlockMatchURL, ContentBlockMatchURLPrefix, ContentBlockMatchPath, ContentBlockMatchPathPrefix:
		return true
	}
	return false
}

func ValidContentBlockType(value string) bool {
	return value == "" || value == ContentBlockTypeImage || value == ContentBlockTypeVideo || value == ContentBlockTypeAudio
}

// ValidContentBlockPath: an absolute decoded path without query, fragment,
// control characters, dot segments or repeated slashes (what nginx $uri
// can equal).
func ValidContentBlockPath(value string) bool {
	if len(value) == 0 || len(value) > MaxContentBlockPathSize || value[0] != '/' || !utf8.ValidString(value) ||
		strings.ContainsAny(value, "?#") || strings.Contains(value, "//") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func contentBlockLess(a, b ContentBlockRule) bool {
	if a.Match != b.Match {
		return a.Match < b.Match
	}
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	return a.ID < b.ID
}

// Valid checks the rules and their order.
func (block ContentBlock) Valid() bool {
	if len(block.Rules) == 0 {
		return false
	}
	for index, rule := range block.Rules {
		if !validUUID(rule.ID) || !ValidContentBlockMatch(rule.Match) || !ValidContentBlockType(rule.Type) ||
			!ValidContentBlockPath(rule.Path) {
			return false
		}
		if ContentBlockHostMatch(rule.Match) {
			if !validName(rule.Host) || strings.HasPrefix(rule.Host, "*.") {
				return false
			}
		} else if rule.Host != "" {
			return false
		}
		if index > 0 && !contentBlockLess(block.Rules[index-1], rule) {
			return false
		}
	}
	return true
}
