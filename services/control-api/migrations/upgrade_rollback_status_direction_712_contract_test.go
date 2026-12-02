package migrations

import (
	"strings"
	"testing"
)

// Migration 712: rollback command status tuples are judged in the command's direction
// (plan target -> plan current), like the Go check in controlupgrade.validRolloutStatusSemantics.
func TestUpgradeRollbackStatusDirection712Contract(t *testing.T) {
	up, err := FS.ReadFile("712_upgrade_rollback_status_direction.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	down, err := FS.ReadFile("712_upgrade_rollback_status_direction.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	upText := strings.Join(strings.Fields(string(up)), " ")
	for _, required := range []string{
		"(SELECT count(*) FROM schema_migrations)<>711",
		"version=711 AND migration_id='711_line_group_peer_cache'",
		"ERRCODE='P7120'",
		"command_row.action='rollback' AND NEW.state='rolled_back' AND ( previous_state NOT IN ('installing','uncertain') OR " +
			"status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR " +
			"status_document->>'previous_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion'",
		"(command_row.action='rollback' AND ( status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR " +
			"status_document->>'previous_version' NOT IN ('',plan_snapshot->>'CurrentVersion')))",
		"(command_row.action='rollback' AND status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion' AND " +
			"status_document->>'previous_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion')",
	} {
		if !strings.Contains(upText, required) {
			t.Errorf("712 up missing %q", required)
		}
	}
	original, err := FS.ReadFile("674_upgrade_rerelease_health_cancel.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	function := string(original[strings.Index(string(original),
		"CREATE OR REPLACE FUNCTION validate_control_upgrade_status_semantics_105()"):])
	if !strings.HasSuffix(string(down), function) || !strings.Contains(string(down), "ERRCODE='P7121'") {
		t.Error("712 down does not restore the 674 status semantics function verbatim")
	}
}
