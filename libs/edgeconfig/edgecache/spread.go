package edgecache

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
)

// Multiple cache directories (NODE_MULTI_CACHE_DIRECTORY):
// the zone pool is spread over the directories, each zone living in one of
// them. The site to zone mapping (ZoneIndex) stays as it is; every directory
// gets a number of zones in proportion to its budget and each zone's
// max_size is its directory's budget over its zone count, so the share of
// sites (and so of cache keys) a directory holds follows its capacity.
// Nothing is decided per request: the cache module names a site's zone once
// when it builds the site's plan (zone_suffixes), as with one directory.

// PoolDirectory is one cache directory of a spread pool and its budget.
type PoolDirectory struct {
	Root     string // holds the zones' cdnca-<index> directories
	Suffix   string // ZoneSuffix of Root
	MaxBytes int64
}

// PoolZone is one zone of a spread pool.
type PoolZone struct {
	Root          string
	Suffix        string
	MaxBytes      int64 // whole MiB
	KeysZoneBytes int64 // whole MiB
}

// PoolSpread is the zones of a pool over several directories, by zone index.
type PoolSpread struct {
	Zones []PoolZone
}

var zoneSuffixPattern = regexp.MustCompile(`^(_[0-9a-f]{8})?$`)

// PlanSpreadPool sizes a pool over two or more directories: PlanPool for the
// total, at least four zones per directory where the budget allows (64 MiB
// a zone), then the zones dealt out by budget (largest remainder, at least
// one each) in directory order.
func PlanSpreadPool(input PoolInput, directories []PoolDirectory) (Pool, error) {
	if len(directories) < 2 || len(directories) > MaxZones {
		return Pool{}, fmt.Errorf("%w: %d cache directories", ErrInvalid, len(directories))
	}
	total := int64(0)
	for _, directory := range directories {
		if directory.MaxBytes < 64<<20 || directory.Root == "" || filepath.Clean(directory.Root) != directory.Root ||
			!zoneSuffixPattern.MatchString(directory.Suffix) {
			return Pool{}, fmt.Errorf("%w: cache directory %+v", ErrInvalid, directory)
		}
		total += directory.MaxBytes
	}
	input.MaxBytes = total
	pool, err := PlanPool(input)
	if err != nil {
		return Pool{}, err
	}
	zones := pool.Zones
	for zones < MaxZones && zones < 4*len(directories) && total/int64(zones*2) >= 64<<20 {
		zones *= 2
	}
	for zones < MaxZones && zones < len(directories) {
		zones *= 2
	}
	counts := dealZones(zones, directories, total)
	spread := &PoolSpread{Zones: make([]PoolZone, 0, zones)}
	for index, directory := range directories {
		perZone := max(floorMiB(directory.MaxBytes/int64(counts[index])), 1<<20)
		keys := int64(0)
		if input.KeysZoneBytes > 0 {
			keys = input.KeysZoneBytes / int64(zones)
		} else {
			keys = (perZone/AverageObjectBytes + KeysPerMiB - 1) / KeysPerMiB << 20
		}
		keys = min(max(floorMiB(keys), minKeysZoneBytes), maxKeysZoneBytes)
		for range counts[index] {
			spread.Zones = append(spread.Zones, PoolZone{Root: directory.Root, Suffix: directory.Suffix, MaxBytes: perZone, KeysZoneBytes: keys})
		}
	}
	pool.Zones, pool.MaxBytes, pool.Spread = zones, floorMiB(total/int64(zones)), spread
	return pool, nil
}

// dealZones gives every directory at least one zone and the rest by budget.
func dealZones(zones int, directories []PoolDirectory, total int64) []int {
	counts := make([]int, len(directories))
	remainders := make([]float64, len(directories))
	sum := 0
	for index, directory := range directories {
		share := float64(zones) * float64(directory.MaxBytes) / float64(total)
		counts[index] = max(1, int(share))
		remainders[index] = share - float64(counts[index])
		sum += counts[index]
	}
	order := make([]int, len(directories))
	for index := range order {
		order[index] = index
	}
	sort.SliceStable(order, func(left, right int) bool { return remainders[order[left]] > remainders[order[right]] })
	for index := 0; sum < zones; index = (index + 1) % len(order) {
		counts[order[index]]++
		sum++
	}
	for index := len(order) - 1; sum > zones; index = (index - 1 + len(order)) % len(order) {
		if counts[order[index]] > 1 {
			counts[order[index]]--
			sum--
		}
	}
	return counts
}

// zoneRoot, zoneSuffix and zoneSizes are zone index's directory, name
// suffix and sizes: the spread's when there is one, else the pool's.
func (pool Pool) zone(index int, cacheRoot, suffix string) PoolZone {
	if pool.Spread != nil && index < len(pool.Spread.Zones) {
		return pool.Spread.Zones[index]
	}
	return PoolZone{Root: cacheRoot, Suffix: suffix, MaxBytes: pool.MaxBytes, KeysZoneBytes: pool.KeysZoneBytes}
}

// ZoneSuffixes are the zone name suffixes by zone index of a spread pool
// (the cache module's zone_suffixes), nil without a spread.
func (pool Pool) ZoneSuffixes() []string {
	if pool.Spread == nil {
		return nil
	}
	suffixes := make([]string, len(pool.Spread.Zones))
	for index, zone := range pool.Spread.Zones {
		suffixes[index] = zone.Suffix
	}
	return suffixes
}

// zoneNamePattern matches the pool's zone names in the status maps.
func (pool Pool) zoneNamePattern(suffix string) string {
	if pool.Spread == nil {
		return "cdnca_cache_[0-9]+" + suffix
	}
	seen, alternatives := map[string]bool{}, ""
	for _, zone := range pool.Spread.Zones {
		if !seen[zone.Suffix] {
			seen[zone.Suffix] = true
			if alternatives != "" {
				alternatives += "|"
			}
			alternatives += zone.Suffix
		}
	}
	return "cdnca_cache_[0-9]+(?:" + alternatives + ")"
}
