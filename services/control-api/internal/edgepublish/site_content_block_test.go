package edgepublish

import (
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

func TestSiteContentBlockKeepsServedHostsAndSorts(t *testing.T) {
	rules := []edgesite.ContentBlockRule{
		{ID: "00000000-0000-7000-8000-000000000003", Match: "url", Host: "img.example.com", Path: "/a.jpg"},
		{ID: "00000000-0000-7000-8000-000000000002", Match: "url", Host: "other.example.net", Path: "/a.jpg"},
		{ID: "00000000-0000-7000-8000-000000000001", Match: "path_prefix", Path: "/uploads/", Type: "video"},
		{ID: "00000000-0000-7000-8000-000000000001", Match: "path_prefix", Path: "/uploads/", Type: "video"},
	}
	block := siteContentBlock(rules, []string{"*.example.com", "example.com"})
	if block == nil || len(block.Rules) != 2 {
		t.Fatalf("block = %+v", block)
	}
	if block.Rules[0].Match != "path_prefix" || block.Rules[1].Host != "img.example.com" {
		t.Fatalf("order = %+v", block.Rules)
	}
	if !block.Valid() {
		t.Fatalf("invalid block %+v", block)
	}
	if siteContentBlock(rules[1:2], []string{"example.com"}) != nil {
		t.Fatal("an unserved host must leave no field")
	}
}

func TestWithoutContentBlockCapabilityDropsItems(t *testing.T) {
	facts := map[string]siteObjectV2Facts{"a": {ContentBlocks: []edgesite.ContentBlockRule{{ID: "x"}}}}
	withoutContentBlockCapability(siteObjectsV2Source{}, facts)
	if facts["a"].ContentBlocks != nil {
		t.Fatal("items kept without the capability")
	}
	facts = map[string]siteObjectV2Facts{"a": {ContentBlocks: []edgesite.ContentBlockRule{{ID: "x"}}}}
	withoutContentBlockCapability(siteObjectsV2Source{Capabilities: []siteobject.Capability{
		{Name: siteobject.ContentBlockCapability, APIVersion: siteobject.ContentBlockAPIVersion}}}, facts)
	if facts["a"].ContentBlocks == nil {
		t.Fatal("items dropped with the capability")
	}
}
