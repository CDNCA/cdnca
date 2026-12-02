package dynroute

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"syscall"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/dyncache"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/siteindex"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgecache"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

// Node storage (NODE_STORAGE v1, fix-nodesettings): the control plane's
// cache directory and limit apply on the next render (reload); its log
// directory is recorded and applies when New runs again (Agent restart).
// Settings the node cannot use never block a publication: the previous
// ones keep running and StorageStatus says why.

// Storage states (NodeStorageV1.state).
const (
	StorageApplied        = "applied"
	StorageDefault        = "default"
	StorageFailed         = "failed"
	StorageRestartPending = "restart_pending"
)

// StorageStatus is what the node runs and the last outcome.
type StorageStatus struct {
	CacheDirectory        string
	CacheMaxBytes         int64
	LogDirectory          string
	State                 string
	Reason                string
	RequestedLogDirectory string
	// CacheDirectories: each directory of a spread pool (NodeCacheDirectoryV1);
	// nil with one cache directory.
	CacheDirectories []CacheDirectoryStatus
}

// CacheDirectoryStatus is one cache directory: MaxBytes its zones' budget,
// TotalBytes and UsedBytes its file system; State applied or failed.
type CacheDirectoryStatus struct {
	Path       string
	MaxBytes   int64
	TotalBytes int64
	UsedBytes  int64
	State      string
	Reason     string
}

// effectiveStorage is the cache part a render uses ("" / 0 = defaults);
// CacheDirectories (NODE_MULTI_CACHE_DIRECTORY) spreads the zone pool over
// two or more directories instead.
type effectiveStorage struct {
	CacheDirectory   string                          `json:"cache_directory,omitempty"`
	CacheMaxBytes    int64                           `json:"cache_max_bytes,omitempty"`
	CacheDirectories []siteobject.NodeCacheDirectory `json:"cache_directories,omitempty"`
}

func (storage effectiveStorage) equal(other effectiveStorage) bool {
	return storage.CacheDirectory == other.CacheDirectory && storage.CacheMaxBytes == other.CacheMaxBytes &&
		slices.Equal(storage.CacheDirectories, other.CacheDirectories)
}

// fileSystemUsage is the size and the bytes in use of the file system
// holding dir (a variable: tests fake it).
var fileSystemUsage = func(dir string) (total, used int64, err error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, 0, err
	}
	return int64(stat.Blocks) * int64(stat.Bsize), int64(stat.Blocks-stat.Bfree) * int64(stat.Bsize), nil
}

// deviceOf is the device holding dir (a variable: tests fake it).
var deviceOf = func(dir string) (uint64, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no device")
	}
	return uint64(stat.Dev), nil
}

// fileSystemSize is the size of the file system holding dir (a variable:
// tests fake it).
var fileSystemSize = func(dir string) (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return int64(stat.Blocks) * int64(stat.Bsize), nil
}

// prepareStorage checks and creates the requested cache directory; the
// returned settings are the ones to render. An error leaves the caller on
// its previous settings.
func (runtime *Runtime) prepareStorage(requested *siteobject.NodeStorage) (effectiveStorage, error) {
	if requested == nil {
		return effectiveStorage{}, nil
	}
	if !requested.Validate() {
		return effectiveStorage{}, fmt.Errorf("%w: node storage settings", ErrInvalid)
	}
	storage := effectiveStorage{CacheDirectory: requested.CacheDirectory, CacheMaxBytes: requested.CacheMaxBytes}
	if len(requested.CacheDirectories) > 0 {
		devices := map[uint64]string{}
		for _, entry := range requested.CacheDirectories {
			if err := runtime.prepareWorkerDirectory(entry.Directory); err != nil {
				return effectiveStorage{}, fmt.Errorf("cache directory %s: %w", entry.Directory, err)
			}
			device, err := deviceOf(entry.Directory)
			if err != nil {
				return effectiveStorage{}, fmt.Errorf("cache directory %s: %w", entry.Directory, err)
			}
			if other, taken := devices[device]; taken {
				return effectiveStorage{}, fmt.Errorf("cache directories %s and %s are on the same disk", other, entry.Directory)
			}
			devices[device] = entry.Directory
		}
		storage.CacheDirectories = slices.Clone(requested.CacheDirectories)
		return storage, nil
	}
	if storage.CacheDirectory == "" {
		return storage, nil
	}
	if err := runtime.prepareWorkerDirectory(storage.CacheDirectory); err != nil {
		return effectiveStorage{}, fmt.Errorf("cache directory %s: %w", storage.CacheDirectory, err)
	}
	return storage, nil
}

// prepareWorkerDirectory creates dir (worker group, 0750) and checks the
// workers can reach it: every existing ancestor is searchable by them.
func (runtime *Runtime) prepareWorkerDirectory(dir string) error {
	if overlapsRuntimeRoot(dir, runtime.config) {
		return errors.New("overlaps the node runtime directories")
	}
	if err := mkdirWorker(dir, runtime.config.WorkerGID); err != nil {
		return err
	}
	if runtime.config.WorkerGID < 0 {
		return nil // no worker group (tests): mkdirWorker sets none either
	}
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil {
			return err
		}
		if !workerSearchable(info, runtime.config.WorkerGID) {
			return fmt.Errorf("%s is not searchable by the OpenResty workers", parent)
		}
		if parent == "/" {
			return nil
		}
	}
}

func workerSearchable(info os.FileInfo, gid int) bool {
	mode := info.Mode().Perm()
	if mode&0o001 != 0 {
		return true
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && gid >= 0 && int(stat.Gid) == gid && mode&0o010 != 0
}

// overlapsRuntimeRoot: a storage directory must not be, contain or lie in
// the state or Lua roots (the shared root's own cache/ is fine: the default).
func overlapsRuntimeRoot(dir string, config Config) bool {
	for _, root := range []string{config.StateRoot, config.LuaRoot, config.SharedRoot} {
		if root == config.SharedRoot && siteobject.NodeStorageDirectoriesOverlap(dir, filepath.Join(root, "cache")) &&
			dir != root {
			continue
		}
		if siteobject.NodeStorageDirectoriesOverlap(dir, root) {
			return true
		}
	}
	return false
}

// refuseStorage records why the control plane's settings are not in effect;
// the same settings are not tried again until they change (Apply).
func (runtime *Runtime) refuseStorage(requested *siteobject.NodeStorage, err error) {
	runtime.storageError = err.Error()
	if len(runtime.storageError) > 512 {
		runtime.storageError = runtime.storageError[:512]
	}
	if requested != nil {
		copied := *requested
		runtime.refusedStorage = &copied
	}
	log.Printf("dynamic routing: node storage settings refused, previous ones keep running: %v", err)
}

// cacheBudget is the node's own budget before the system configuration's
// cap: the control plane's limit (at most the size of the file system
// holding the cache directory) or the Agent's configured one.
func (runtime *Runtime) cacheBudget() int64 {
	if len(runtime.storage.CacheDirectories) > 0 {
		total := int64(0)
		for _, directory := range runtime.cacheDirectories() {
			total += directory.MaxBytes
		}
		return total
	}
	limit := runtime.storage.CacheMaxBytes
	if limit <= 0 {
		return runtime.config.CacheMaxBytes
	}
	if size, err := fileSystemSize(runtime.cacheRoot()); err == nil && size > 0 && limit > size {
		limit = max(size>>20<<20, siteobject.NodeStorageMinCacheBytes)
	}
	return limit
}

// cacheDirectories is the budget of each cache directory of a spread pool:
// its set limit (at most its file system) or, unset,
// NodeCacheDirectoryAutoPercent of its file system (the Agent's own budget
// when the size is unknown). Nil with one cache directory.
func (runtime *Runtime) cacheDirectories() []edgecache.PoolDirectory {
	if len(runtime.storage.CacheDirectories) == 0 {
		return nil
	}
	defaultRoot := filepath.Join(runtime.config.SharedRoot, "cache")
	directories := make([]edgecache.PoolDirectory, 0, len(runtime.storage.CacheDirectories))
	for _, entry := range runtime.storage.CacheDirectories {
		limit := entry.MaxBytes
		size, err := fileSystemSize(entry.Directory)
		switch {
		case limit <= 0 && err == nil && size > 0:
			limit = size / 100 * siteobject.NodeCacheDirectoryAutoPercent
		case limit <= 0:
			limit = runtime.config.CacheMaxBytes
		case err == nil && size > 0 && limit > size:
			limit = size
		}
		limit = max(limit>>20<<20, siteobject.NodeStorageMinCacheBytes)
		directories = append(directories, edgecache.PoolDirectory{Root: entry.Directory,
			Suffix: edgecache.ZoneSuffix(entry.Directory, defaultRoot), MaxBytes: limit})
	}
	return directories
}

// cacheRoot is the cache zone root (edgeskeleton.Paths.Cache): the first
// directory of a spread pool.
func (runtime *Runtime) cacheRoot() string {
	if len(runtime.storage.CacheDirectories) > 0 {
		return runtime.storage.CacheDirectories[0].Directory
	}
	if runtime.storage.CacheDirectory != "" {
		return runtime.storage.CacheDirectory
	}
	return filepath.Join(runtime.config.SharedRoot, "cache")
}

// logRootFor is the log directory New runs with: the recorded request when
// it is usable, else the shared root.
func (runtime *Runtime) logRootFor(requested string) (string, error) {
	if requested == "" {
		return runtime.config.SharedRoot, nil
	}
	if !siteobject.ValidNodeStorageDirectory(requested) {
		return runtime.config.SharedRoot, fmt.Errorf("%w: log directory %q", ErrInvalid, requested)
	}
	if overlapsRuntimeRoot(requested, runtime.config) {
		return runtime.config.SharedRoot, fmt.Errorf("log directory %s overlaps the node runtime directories", requested)
	}
	if err := mkdirWorker(requested, runtime.config.WorkerGID); err != nil {
		return runtime.config.SharedRoot, fmt.Errorf("log directory %s: %w", requested, err)
	}
	return requested, nil
}

// LogRoot is the directory of error.log and the node-level telemetry logs
// for this process.
func (runtime *Runtime) LogRoot() string { return runtime.logRoot }

// StorageStatus is the node storage in effect (NodeStorageV1).
func (runtime *Runtime) StorageStatus() StorageStatus {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	status := StorageStatus{CacheDirectory: runtime.cacheRoot(), CacheMaxBytes: runtime.cacheBudget(),
		LogDirectory: runtime.logRoot, State: StorageDefault}
	requested := runtime.state.RequestedStorage
	if requested != nil {
		status.State = StorageApplied
		if requested.LogDirectory != "" && requested.LogDirectory != runtime.logRoot {
			status.State, status.RequestedLogDirectory = StorageRestartPending, requested.LogDirectory
		}
	}
	if runtime.storageError != "" {
		status.State, status.Reason, status.RequestedLogDirectory = StorageFailed, runtime.storageError, ""
	}
	status.CacheDirectories = runtime.cacheDirectoryStatus()
	return status
}

// cacheDirectoryStatus: the spread pool's directories in effect (applied),
// then those of refused settings that are not in effect (failed, why).
func (runtime *Runtime) cacheDirectoryStatus() []CacheDirectoryStatus {
	limit := int64(0)
	if runtime.state.System != nil {
		limit = runtime.state.System.Nginx.ProxyCacheMaxBytes
	}
	var result []CacheDirectoryStatus
	running := map[string]bool{}
	for _, directory := range runtime.spreadDirectories(limit) {
		entry := CacheDirectoryStatus{Path: directory.Root, MaxBytes: directory.MaxBytes, State: StorageApplied}
		if total, used, err := fileSystemUsage(directory.Root); err == nil {
			entry.TotalBytes, entry.UsedBytes = total, used
		}
		running[directory.Root] = true
		result = append(result, entry)
	}
	if runtime.storageError != "" && runtime.refusedStorage != nil {
		for _, refused := range runtime.refusedStorage.CacheDirectories {
			if !running[refused.Directory] {
				result = append(result, CacheDirectoryStatus{Path: refused.Directory, MaxBytes: refused.MaxBytes,
					State: StorageFailed, Reason: runtime.storageError})
			}
		}
	}
	return result
}

// StringSetOverBudget lists the WAF string sets OpenResty refused to compile
// for the worker memory budget (site index control socket /status), sorted by
// set id and unique. An unreachable socket reports none.
func (runtime *Runtime) StringSetOverBudget(ctx context.Context) []siteindex.StringSetOver {
	status, err := runtime.activator.Control.Status(ctx)
	if err != nil || len(status.StringSetOver) == 0 {
		return nil
	}
	byID := make(map[string]siteindex.StringSetOver, len(status.StringSetOver))
	for _, set := range status.StringSetOver {
		byID[set.ID] = set
	}
	sets := make([]siteindex.StringSetOver, 0, len(byID))
	for _, set := range byID {
		sets = append(sets, set)
	}
	sort.Slice(sets, func(i, j int) bool { return sets[i].ID < sets[j].ID })
	return sets
}

// zonesOf is the zone directories of pool (dyncache.Zones.Dirs for a pool
// spread over several cache directories).
func (runtime *Runtime) zonesOf(pool edgecache.Pool) dyncache.Zones {
	zones := dyncache.Zones{Root: runtime.cacheRoot(), Count: pool.Zones}
	if pool.Spread != nil {
		zones.Dirs = make([]string, len(pool.Spread.Zones))
		for index, zone := range pool.Spread.Zones {
			zones.Dirs[index] = zone.Root
		}
	}
	return zones
}

// spreadDirectories is cacheDirectories under the system configuration's
// proxy_cache_max_size: each directory's budget scaled down in proportion
// when the total is over it.
func (runtime *Runtime) spreadDirectories(limit int64) []edgecache.PoolDirectory {
	directories := runtime.cacheDirectories()
	total := int64(0)
	for _, directory := range directories {
		total += directory.MaxBytes
	}
	if limit <= 0 || limit >= total {
		return directories
	}
	for index := range directories {
		scaled := int64(float64(directories[index].MaxBytes) * float64(limit) / float64(total))
		directories[index].MaxBytes = max(scaled>>20<<20, siteobject.NodeStorageMinCacheBytes)
	}
	return directories
}
