package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/dynroute"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/objectstore"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

// Multiple cache directories (NODE_MULTI_CACHE_DIRECTORY v1;
// tests/node-cache-directories/run.sh, -suite node-cache-directories) on a
// real OpenResty with two tmpfs mounts (two devices) at /mnt/cdnca-cache-a
// and /mnt/cdnca-cache-b:
//   - two directories (256 MiB and 768 MiB) render 8 zones, 2 in a and 6 in
//     b, each max_size=128m, and the sites' objects land in both, more in b;
//   - the status lists both directories applied with their budgets;
//   - a directory without a limit gets 80% of its file system;
//   - two directories on one device are refused, the previous ones serve;
//   - back to one directory renders the same configuration as before.
func runNodeCacheDirectories(ctx context.Context) {
	_ = os.RemoveAll(*state)
	if err := os.MkdirAll(filepath.Join(*state, "node"), 0o750); err != nil {
		fmt.Println("FAIL state", err)
		os.Exit(1)
	}
	_ = os.Chmod(*state, 0o755)
	diskA, diskB := "/mnt/cdnca-cache-a", "/mnt/cdnca-cache-b"
	objectsRoot := filepath.Join(*state, "node", "objects")
	var err error
	if siteObjects, err = objectstore.OpenShared(objectsRoot, max(workerGID(), 0)); err != nil {
		fmt.Println("FAIL object store", err)
		os.Exit(1)
	}
	config := dynroute.Config{StateRoot: filepath.Join(*state, "node"), SharedRoot: filepath.Join(*state, "shared"), ObjectsRoot: objectsRoot,
		LuaRoot: *luaRoot, OpenResty: *binary, WorkerGID: workerGID(), CacheMaxBytes: 512 << 20, Workers: *workers,
		HealthTimeout: 20 * time.Second, Telemetry: true}
	runtime, err := dynroute.New(config)
	if err != nil {
		fmt.Println("FAIL runtime", err)
		os.Exit(1)
	}
	h := &harness{ctx: ctx, config: config, runtime: runtime,
		input: dynroute.Input{ScopeVersions: map[string]string{scope: "0d130000-0000-4000-8000-0000000000a2"}}}
	var sites []edgesite.Site
	for number := 1; number <= 16; number++ {
		sites = append(sites, withCache(makeSite(number, fmt.Sprintf("s%d.cachedirs.test", number), 1, portPlain), 64<<20))
	}
	conf := func() string {
		raw, _ := os.ReadFile(filepath.Join(config.SharedRoot, "nginx.conf"))
		return string(raw)
	}

	// one directory: the render to compare with at the end
	single := &siteobject.NodeStorage{CacheDirectory: filepath.Join(diskA, "one"), CacheMaxBytes: 256 << 20}
	h.input.NodeStorage = single
	h.apply("cachedirs-single-apply", sites...)
	singleConf := conf()

	// two directories by capacity
	a, b := filepath.Join(diskA, "cache"), filepath.Join(diskB, "cache")
	h.input.NodeStorage = &siteobject.NodeStorage{CacheDirectories: []siteobject.NodeCacheDirectory{
		{Directory: a, MaxBytes: 256 << 20}, {Directory: b, MaxBytes: 768 << 20}}}
	spread := h.apply("cachedirs-two-apply", sites...)
	rendered := conf()
	check("cachedirs-two-zones", spread.Reloaded && strings.Contains(rendered, `"`+a+`/cdnca-0"`) && strings.Contains(rendered, `"`+a+`/cdnca-1"`) &&
		strings.Contains(rendered, `"`+b+`/cdnca-2"`) && strings.Contains(rendered, `"`+b+`/cdnca-7"`) &&
		!strings.Contains(rendered, `/cdnca-8"`) && strings.Count(rendered, "max_size=128m") == 8 &&
		strings.Contains(rendered, "cache_zone_suffixes = {"), "reloaded %v", spread.Reloaded)
	for _, site := range sites {
		host := site.Hosts.Primary
		first, second := get(portPlain, host, "/spread.css"), get(portPlain, host, "/spread.css")
		check("cachedirs-hit-"+host, first.cache == "MISS" && second.cache == "HIT", "%s/%s %s", first.cache, second.cache, first.err)
	}
	filesA, filesB := cacheFiles(a), cacheFiles(b)
	check("cachedirs-by-capacity", filesA > 0 && filesB > filesA && filesA+filesB == len(sites), "a %d b %d", filesA, filesB)
	status := runtime.StorageStatus()
	check("cachedirs-status", status.State == dynroute.StorageApplied && len(status.CacheDirectories) == 2 &&
		status.CacheDirectories[0].Path == a && status.CacheDirectories[0].MaxBytes == 256<<20 &&
		status.CacheDirectories[1].Path == b && status.CacheDirectories[1].MaxBytes == 768<<20 &&
		status.CacheDirectories[1].TotalBytes == 1<<30 && status.CacheDirectories[1].State == dynroute.StorageApplied &&
		status.CacheMaxBytes == 1<<30, "%+v", status)

	// no limit: 80% of the 1 GiB file system
	h.input.NodeStorage = &siteobject.NodeStorage{CacheDirectories: []siteobject.NodeCacheDirectory{
		{Directory: a, MaxBytes: 256 << 20}, {Directory: b}}}
	h.apply("cachedirs-auto-apply", sites...)
	status = runtime.StorageStatus()
	check("cachedirs-auto-limit", len(status.CacheDirectories) == 2 && status.CacheDirectories[1].MaxBytes == (1<<30)/100*80>>20<<20,
		"%+v", status.CacheDirectories)

	// one device twice: refused, the previous directories keep serving
	before := conf()
	h.input.NodeStorage = &siteobject.NodeStorage{CacheDirectories: []siteobject.NodeCacheDirectory{
		{Directory: filepath.Join(diskA, "x")}, {Directory: filepath.Join(diskA, "y")}}}
	h.apply("cachedirs-same-device-apply", sites...)
	status = runtime.StorageStatus()
	served := get(portPlain, sites[0].Hosts.Primary, "/spread.css")
	check("cachedirs-same-device-refused", conf() == before && status.State == dynroute.StorageFailed &&
		strings.Contains(status.Reason, "same disk") && served.cache == "HIT", "%+v %s", status, served.cache)

	// back to one directory: the configuration of the single render
	h.input.NodeStorage = single
	h.apply("cachedirs-single-again-apply", sites...)
	check("cachedirs-single-same-render", conf() == singleConf && runtime.StorageStatus().CacheDirectories == nil,
		"%d/%d bytes", len(conf()), len(singleConf))

	_ = runtime.Stop(ctx)
	fmt.Printf("RESULT failures=%d\n", failures)
	if failures != 0 {
		os.Exit(1)
	}
}
