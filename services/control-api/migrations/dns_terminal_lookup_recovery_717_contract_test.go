package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestDNSTerminalLookup717OnlyExtendsLeaseAdmissionAndRestoresPriorGuard(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	up := read("717_dns_terminal_lookup_recovery.up.sql")
	down := read("717_dns_terminal_lookup_recovery.down.sql")
	prior := read("089_dns_reconcile_provider_mutation_claims.up.sql")
	start := strings.Index(prior, "CREATE FUNCTION protect_dns_reconcile_provider_recovery_lease_089()")
	end := strings.Index(prior[start:], "\nCREATE TRIGGER dns_reconcile_provider_recovery_leases_protect_089") + start
	original := strings.Replace(prior[start:end], "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
	if !strings.Contains(down, original) {
		t.Fatal("down does not restore the exact original recovery lease function")
	}
	for _, direction := range []string{"up", "down"} {
		sum := sha256.Sum256([]byte(read("716_upgrade_failed_status_versions." + direction + ".sql")))
		if !strings.Contains(up, fmt.Sprintf("'%x'", sum)) {
			t.Fatal("717 does not pin the exact716 predecessor")
		}
	}
	for _, forbidden := range []string{"ALTER TABLE", "CREATE TABLE", "UPDATE background_jobs", "UPDATE cname_", "SET max_attempts", "DELETE FROM"} {
		if strings.Contains(up, forbidden) {
			t.Fatal("lookup admission changes storage or existing task facts: " + forbidden)
		}
	}
}
