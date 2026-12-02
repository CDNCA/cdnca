package node

import (
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

func TestNormalizeCacheDirectories(t *testing.T) {
	// an older client: the single fields become the first entry
	old := NodeManagementSettings{CacheDirectory: "/data/cache", CacheLimitGB: 100}
	if err := normalizeCacheDirectories(&old); err != nil || len(old.CacheDirectories) != 1 ||
		old.CacheDirectories[0] != (NodeCacheDirectory{Path: "/data/cache", LimitGB: 100}) {
		t.Fatalf("old client: %v %+v", err, old.CacheDirectories)
	}
	if storage := old.Storage(); storage.CacheDirectory != "/data/cache" || storage.CacheMaxBytes != 100<<30 || storage.CacheDirectories != nil {
		t.Fatalf("one directory keeps the single fields: %+v", storage)
	}
	// the list decides and is mirrored
	list := NodeManagementSettings{CacheDirectory: "/data/stale", CacheDirectories: []NodeCacheDirectory{
		{Path: " /data/disk1/cache ", LimitGB: 0}, {Path: "/data/disk2/cache", LimitGB: 500}}}
	if err := normalizeCacheDirectories(&list); err != nil || list.CacheDirectory != "/data/disk1/cache" || list.CacheLimitGB != 0 {
		t.Fatalf("list: %v %+v", err, list)
	}
	storage := list.Storage()
	if storage.CacheDirectory != "" || len(storage.CacheDirectories) != 2 || storage.CacheDirectories[1] !=
		(siteobject.NodeCacheDirectory{Directory: "/data/disk2/cache", MaxBytes: 500 << 30}) || !storage.Validate() {
		t.Fatalf("two directories go as the list: %+v", storage)
	}
	cleared := NodeManagementSettings{CacheDirectory: "/data/stale", CacheLimitGB: 7, CacheDirectories: []NodeCacheDirectory{}}
	if err := normalizeCacheDirectories(&cleared); err != nil || cleared.CacheDirectory != "" || cleared.CacheLimitGB != 7 {
		t.Fatalf("empty list clears the directory, keeps the default limit: %v %+v", err, cleared)
	}
	for name, entries := range map[string][]NodeCacheDirectory{
		"duplicate": {{Path: "/data/a"}, {Path: "/data/a"}},
		"nested":    {{Path: "/data/a"}, {Path: "/data/a/b"}},
		"system":    {{Path: "/etc/a"}},
		"limit":     {{Path: "/data/a", LimitGB: MaxCacheLimitGB + 1}},
	} {
		settings := NodeManagementSettings{CacheDirectories: entries}
		if normalizeCacheDirectories(&settings) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCacheDevice(t *testing.T) {
	telemetry := []byte(`{"mounts":[{"path":"/","device":"8:1"},{"path":"/data/disk2","device":"8:17"}]}`)
	if got := cacheDevice(telemetry, "/data/disk2/cache"); got != "8:17" {
		t.Fatalf("disk2 = %q", got)
	}
	if got := cacheDevice(telemetry, "/data/disk1/cache"); got != "8:1" {
		t.Fatalf("disk1 = %q", got)
	}
}
