package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// Migrations 707-711 (gRPC origin, object storage origin, cache directories, content blocks, line group peer
// cache): each guard pins the predecessor by version and name, and each file is pinned by checksum.
func TestOriginCacheContent707To711Contract(t *testing.T) {
	for _, migration := range []struct {
		id, previous, upSHA, downSHA string
		upCode, downCode             string
	}{
		{"707_site_origin_grpc", "706_community_l2_platform_default", "f89249379df4b881bc913ff3e563aefc0e06ea8a2dbddc69c26d68ac1049ae44", "d87653a3d043a64fbf0bffb7ff65bd628c4464d9d572d4d0b6c5ce262341ab26", "P7070", "P7071"},
		{"708_site_origin_object_storage", "707_site_origin_grpc", "f2af56c8c3dac29c0374d5c6808e3592efce00aa99b48c8b8d22a193b3c1adfe", "3b60bd8ac259ea0d23308a645d590a4c342a4092d58c165a967c4f58d484a81c", "P7080", "P7081"},
		{"709_node_cache_directories", "708_site_origin_object_storage", "1540f4208269045ff0326bdafe2ee50a3f2e0cef7d8e1ae4928dfe359e0ee23d", "3e4d22fb7d34a577e2844140906b0f6bb283f769b63a7a1fa5f7bb198185968e", "P7090", "P7091"},
		{"710_content_blocks", "709_node_cache_directories", "3dfd6eda326c71f03d2c62d0fd1a423651e32ec1f9d162298950adfef9719237", "a91d08d0c27990f273cf52d4ca0d1f03ff0e6130ef9efa702bd2e74375f3bf76", "P7105", "P7106"},
		{"711_line_group_peer_cache", "710_content_blocks", "7381c9101178e64dca2103263cee6bc4caa44e5a7beeb2c337b0f65c41143ce0", "e27a91dda85f5a78905a96544f9c95053662c8acc1545899aa02235ad1cefd3a", "P7110", "P7111"},
	} {
		version, previous := migration.id[:3], migration.previous[:3]
		for _, file := range []struct{ name, sha, head, code string }{
			{migration.id + ".up.sql", migration.upSHA, previous, migration.upCode},
			{migration.id + ".down.sql", migration.downSHA, version, migration.downCode},
		} {
			raw, err := FS.ReadFile(file.name)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != file.sha {
				t.Errorf("%s checksum drift: %s", file.name, got)
			}
			body := strings.ReplaceAll(string(raw), " ", "")
			name := migration.previous
			if file.head == version {
				name = migration.id
			}
			for _, required := range []string{
				"(SELECTcount(*)FROMschema_migrations)<>" + file.head,
				"(SELECTmax(version)FROMschema_migrations)<>" + file.head,
				"version=" + file.head + "AND", "migration_id='" + name + "'", "ERRCODE='" + file.code + "'",
			} {
				if !strings.Contains(body, required) {
					t.Errorf("%s missing %q", file.name, required)
				}
			}
		}
	}
}
