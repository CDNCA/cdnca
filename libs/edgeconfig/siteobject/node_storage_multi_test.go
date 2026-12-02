package siteobject

import "testing"

func TestNodeStorageCacheDirectoriesValidate(t *testing.T) {
	two := []NodeCacheDirectory{{Directory: "/data/disk1/cache"}, {Directory: "/data/disk2/cache", MaxBytes: 100 << 30}}
	for name, test := range map[string]struct {
		storage NodeStorage
		valid   bool
	}{
		"two":             {NodeStorage{CacheDirectories: two}, true},
		"with log":        {NodeStorage{CacheDirectories: two, LogDirectory: "/data/logs"}, true},
		"one in list":     {NodeStorage{CacheDirectories: two[:1]}, false},
		"single as well":  {NodeStorage{CacheDirectories: two, CacheDirectory: "/data/disk1/cache"}, false},
		"duplicate":       {NodeStorage{CacheDirectories: []NodeCacheDirectory{two[0], two[0]}}, false},
		"nested":          {NodeStorage{CacheDirectories: []NodeCacheDirectory{two[0], {Directory: "/data/disk1/cache/x"}}}, false},
		"system":          {NodeStorage{CacheDirectories: []NodeCacheDirectory{two[0], {Directory: "/etc/cache"}}}, false},
		"log overlaps":    {NodeStorage{CacheDirectories: two, LogDirectory: "/data/disk2/cache/logs"}, false},
		"limit too small": {NodeStorage{CacheDirectories: []NodeCacheDirectory{two[0], {Directory: "/data/disk2/cache", MaxBytes: 1 << 20}}}, false},
	} {
		if got := test.storage.Validate(); got != test.valid {
			t.Errorf("%s: Validate = %v, want %v", name, got, test.valid)
		}
	}
	if !(NodeStorage{CacheDirectories: []NodeCacheDirectory{}}).IsZero() {
		t.Error("an empty directory list is zero")
	}
}
