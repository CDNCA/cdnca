//go:build integration

package migrations_test

import (
	"testing"
)

func TestDNSReconcileNotAppliedRetry714RoundTripPreservesClaim(t *testing.T) {
	pool := migrationPoolAt(t, 713)
	fixture := seedDNSProviderClaim089(t, pool, "not-applied-retry-714")
	claimID := insertDNSProviderClaim089(t, pool, fixture)
	claimDigest := func() string {
		t.Helper()
		var digest string
		if err := pool.QueryRow(t.Context(), `SELECT encode(sha256(convert_to(to_jsonb(claim)::text,'UTF8')),'hex')
			FROM dns_reconcile_provider_mutation_claims claim WHERE tenant_id=$1 AND claim_id=$2`,
			fixture.tenantID, claimID).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	wantClaim := claimDigest()
	for _, step := range []struct {
		direction string
		head      int64
		guardSHA  string
	}{
		{"up", 714, "147550214287cb9064296d08572f4f3ffed3a2a6bf2e9d30153cec205fbf5f0b"},
		{"down", 713, "a500a9b0509c2e8b4b1843633f212b9a122cdeea8c9ed68adc138a734121d025"},
		{"up", 714, "147550214287cb9064296d08572f4f3ffed3a2a6bf2e9d30153cec205fbf5f0b"},
	} {
		if err := migrateVersionIsolated(t.Context(), pool, step.direction, 714); err != nil {
			t.Fatalf("714 %s with existing claim: %v", step.direction, err)
		}
		var head int64
		var guardSHA string
		if err := pool.QueryRow(t.Context(), `SELECT max(version),
			(SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc
			WHERE oid='protect_dns_reconcile_provider_mutation_claim_089()'::regprocedure)
			FROM schema_migrations`).Scan(&head, &guardSHA); err != nil || head != step.head || guardSHA != step.guardSHA {
			t.Fatalf("714 %s head=%d guard=%s error=%v", step.direction, head, guardSHA, err)
		}
		if got := claimDigest(); got != wantClaim {
			t.Fatalf("714 %s changed existing claim: %s want %s", step.direction, got, wantClaim)
		}
	}
}
