package migrations

import (
	"strings"
	"testing"
)

func TestACMEChallengeFailureProvenance718Contract(t *testing.T) {
	up, err := FS.ReadFile("718_acme_challenge_failure_provenance.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	down, err := FS.ReadFile("718_acme_challenge_failure_provenance.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"migration_id='717_dns_terminal_lookup_recovery'",
		"614081492152570f274c230f226d2cd14599572fbb30d2340b21b3bcdef4c122",
		"ab11f991dac802e7668472744724f31a24329595d3d47431baee37bf45fc3ff3",
		"challenge_publish_error_code", "challenge_publish_error_reason",
		"challenge_cleanup_error_code", "challenge_cleanup_error_reason",
		"DISABLE TRIGGER dns_acme_outbox_runtime_048",
		"ENABLE TRIGGER dns_acme_outbox_runtime_048",
		"WHERE last_error_code='acme_challenge_publish_failed'",
		"WHERE last_error_code='acme_challenge_cleanup_failed'",
	} {
		if !strings.Contains(string(up), fragment) {
			t.Errorf("up lacks %q", fragment)
		}
	}
	for _, fragment := range []string{
		"ERRCODE='P7181'", "challenge_publish_error_code IS NOT NULL",
		"challenge_cleanup_error_code IS NOT NULL",
	} {
		if !strings.Contains(string(down), fragment) {
			t.Errorf("down lacks %q", fragment)
		}
	}
	if strings.Index(string(up), "DISABLE TRIGGER dns_acme_outbox_runtime_048") >
		strings.Index(string(up), "ENABLE TRIGGER dns_acme_outbox_runtime_048") {
		t.Fatal("runtime trigger must be restored after the locked legacy backfill")
	}
	for _, forbidden := range []string{"DELETE FROM", "TRUNCATE ", "DROP TABLE"} {
		if strings.Contains(string(up), forbidden) || strings.Contains(string(down), forbidden) {
			t.Errorf("migration contains %q", forbidden)
		}
	}
}
