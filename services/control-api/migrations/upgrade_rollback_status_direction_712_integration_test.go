//go:build integration

package migrations_test

import (
	"strings"
	"testing"
)

// TestUpgradeRollbackStatusDirection712RoundTrip: 712 goes up, down and up again on the verified 711 head;
// up replaces validate_control_upgrade_status_semantics_105 with the command-direction rollback tuples and
// down restores the 674 function verbatim.
func TestUpgradeRollbackStatusDirection712RoundTrip(t *testing.T) {
	pool := migrationPoolAt(t, 711)
	ctx := t.Context()
	definition := func() string {
		var value string
		if err := pool.QueryRow(ctx, `SELECT pg_get_functiondef('validate_control_upgrade_status_semantics_105()'::regprocedure)`).
			Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	step := func(direction string, version int64) {
		t.Helper()
		if err := migrateVersionIsolated(ctx, pool, direction, version); err != nil {
			t.Fatalf("%s %d: %v", direction, version, err)
		}
	}
	original := definition()
	step("up", 712)
	upgraded := definition()
	if upgraded == original {
		t.Fatal("712 up left the 674 status semantics function unchanged")
	}
	step("down", 712)
	if got := definition(); got != original {
		t.Fatalf("712 down did not restore the 674 function:\n%s", firstDifference(original, got))
	}
	step("up", 712)
	if got := definition(); got != upgraded {
		t.Fatalf("712 second up differs from the first:\n%s", firstDifference(upgraded, got))
	}
}

func firstDifference(want, got string) string {
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	for index := 0; index < len(wantLines) && index < len(gotLines); index++ {
		if wantLines[index] != gotLines[index] {
			return "want: " + wantLines[index] + "\ngot:  " + gotLines[index]
		}
	}
	return "line counts differ"
}
