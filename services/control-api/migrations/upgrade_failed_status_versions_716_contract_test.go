package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestUpgradeFailedStatusVersions716PreservesPriorMigration(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	up := read("716_upgrade_failed_status_versions.up.sql")
	down := read("716_upgrade_failed_status_versions.down.sql")
	prior := read("712_upgrade_rollback_status_direction.up.sql")
	prior = prior[strings.Index(prior, "CREATE OR REPLACE FUNCTION"):]
	if !strings.HasSuffix(down, prior) {
		t.Fatal("716 down does not restore the prior status semantics exactly")
	}
	for _, suffix := range []string{"up", "down"} {
		sum := sha256.Sum256([]byte(read("715_node_line_endpoint_health_dns." + suffix + ".sql")))
		if !strings.Contains(up, fmt.Sprintf("'%x'", sum)) {
			t.Fatalf("716 does not pin the exact 715 %s migration", suffix)
		}
	}
	const evidenceBoundary = "    IF status_document->>'schema'='cdnca.edge.upgrade.status/v2'"
	if up[strings.Index(up, evidenceBoundary):] != prior[strings.Index(prior, evidenceBoundary):] {
		t.Fatal("716 changed active probe evidence semantics")
	}
}
