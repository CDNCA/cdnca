package edgepublish

import (
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
)

func TestNodeStorageForCacheDirectories(t *testing.T) {
	storage := siteobject.NodeStorage{LogDirectory: "/data/logs", CacheDirectories: []siteobject.NodeCacheDirectory{
		{Directory: "/data/a/cache", MaxBytes: 100 << 30}, {Directory: "/data/b/cache"}}}
	storageOnly := []*agentv1.Capability{{Name: agentv1.CapabilityName_CAPABILITY_NAME_NODE_STORAGE, ApiVersion: 1}}
	older := nodeStorageFor(storageOnly, storage, true)
	if older == nil || older.CacheDirectory != "/data/a/cache" || older.CacheMaxBytes != 100<<30 || older.CacheDirectories != nil ||
		older.LogDirectory != "/data/logs" {
		t.Fatalf("an older agent gets the first directory: %+v", older)
	}
	multi := append(storageOnly, &agentv1.Capability{Name: agentv1.CapabilityName_CAPABILITY_NAME_NODE_MULTI_CACHE_DIRECTORY, ApiVersion: 1})
	if got := nodeStorageFor(multi, storage, true); got == nil || len(got.CacheDirectories) != 2 || got.CacheDirectory != "" {
		t.Fatalf("a multi directory agent gets the list: %+v", got)
	}
	if len(storage.CacheDirectories) != 2 {
		t.Fatal("the caller's storage is not changed")
	}
	if nodeStorageFor(nil, storage, true) != nil {
		t.Fatal("no NODE_STORAGE: nothing")
	}
}
