package edgecache

import (
	"strings"
	"testing"
	"time"
)

func TestPlanSpreadPoolByCapacity(t *testing.T) {
	pool, err := PlanSpreadPool(PoolInput{MaxRuleTTL: time.Hour}, []PoolDirectory{
		{Root: "/data/a", Suffix: "_aaaaaaaa", MaxBytes: 256 << 20}, {Root: "/data/b", Suffix: "_bbbbbbbb", MaxBytes: 768 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if pool.Zones != 8 || pool.Spread == nil || len(pool.Spread.Zones) != 8 {
		t.Fatalf("pool %+v", pool)
	}
	for index, zone := range pool.Spread.Zones {
		want := "/data/b"
		if index < 2 {
			want = "/data/a"
		}
		if zone.Root != want || zone.MaxBytes != 128<<20 {
			t.Fatalf("zone %d = %+v", index, zone)
		}
	}
	http := HTTP(pool, "/data/a", "", 1)
	for _, want := range []string{`"/data/a/cdnca-1" levels=1:2 keys_zone=cdnca_cache_1_aaaaaaaa:1m max_size=128m`,
		`"/data/b/cdnca-2" levels=1:2 keys_zone=cdnca_cache_2_bbbbbbbb:1m max_size=128m`, `cdnca_cache_[0-9]+(?:_aaaaaaaa|_bbbbbbbb)`} {
		if !strings.Contains(http, want) {
			t.Fatalf("missing %q in\n%s", want, http)
		}
	}
	if got := pool.ZoneSuffixes(); len(got) != 8 || got[0] != "_aaaaaaaa" || got[7] != "_bbbbbbbb" {
		t.Fatalf("suffixes %v", got)
	}
}

func TestPlanSpreadPoolEveryDirectoryGetsAZone(t *testing.T) {
	pool, err := PlanSpreadPool(PoolInput{}, []PoolDirectory{
		{Root: "/data/a", MaxBytes: 64 << 20}, {Root: "/data/b", Suffix: "_bbbbbbbb", MaxBytes: 100 << 30},
		{Root: "/data/c", Suffix: "_cccccccc", MaxBytes: 64 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, zone := range pool.Spread.Zones {
		seen[zone.Root]++
	}
	if seen["/data/a"] != 1 || seen["/data/c"] != 1 || seen["/data/b"] != pool.Zones-2 {
		t.Fatalf("zones %v of %d", seen, pool.Zones)
	}
}

func TestSingleDirectoryHTTPUnchanged(t *testing.T) {
	pool, err := PlanPool(PoolInput{MaxBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	if pool.Spread != nil || pool.ZoneSuffixes() != nil || pool.zoneNamePattern("_12345678") != "cdnca_cache_[0-9]+_12345678" {
		t.Fatalf("a single directory pool has no spread: %+v", pool)
	}
}
