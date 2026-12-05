package database

import "testing"

func TestPlatformDNSRetirementMigrationRoundTrip(t *testing.T) {
	pool := migrationTestPool(t)
	ctx := t.Context()
	if err := Migrate(ctx, pool, "up"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool, "down"); err != nil {
		t.Fatalf("retirement migration down: %v", err)
	}
	var head int
	if err := pool.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&head); err != nil || head != 712 {
		t.Fatalf("rollback head = %d: %v", head, err)
	}
	if err := Migrate(ctx, pool, "up"); err != nil {
		t.Fatalf("retirement migration reapply: %v", err)
	}
	var retired bool
	if err := pool.QueryRow(ctx, `SELECT site_cname_zone_retired_713('00000000-0000-0000-0000-000000000000','00000000-0000-0000-0000-000000000000')`).Scan(&retired); err != nil || retired {
		t.Fatalf("unbound site retired = %t: %v", retired, err)
	}
}
