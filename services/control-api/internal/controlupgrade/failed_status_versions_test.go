package controlupgrade

import "testing"

type failedStatusVersionCase struct {
	name, current, previous, transaction, code string
	alert, want                                bool
}

func failedStatusVersionCases(source, target string) []failedStatusVersionCase {
	return []failedStatusVersionCase{
		{"unchanged", source, "", "txn-terminal-status", "INSTALLER_ROLLED_BACK", true, true},
		{"restored source", source, target, "txn-terminal-status", "INSTALLER_ROLLED_BACK", true, true},
		{"candidate active", target, source, "txn-terminal-status", "HEALTH_FAILED", true, true},
		{"source source", source, source, "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"target target", target, target, "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"target without previous", target, "", "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"unrelated current", "9.9.9", source, "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"unrelated previous", source, "9.9.9", "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"unproven", "", "", "txn-terminal-status", "HEALTH_FAILED", true, false},
		{"missing transaction", source, target, "", "INSTALLER_ROLLED_BACK", true, false},
		{"different transaction", source, target, "txn-other", "INSTALLER_ROLLED_BACK", true, false},
		{"missing error", source, target, "txn-terminal-status", "", true, false},
		{"unresolved rollback", source, target, "txn-terminal-status", "ROLLBACK_FAILED", true, false},
		{"missing alert", source, target, "txn-terminal-status", "INSTALLER_ROLLED_BACK", false, false},
	}
}

func TestFailedStatusVersionsMatchCommandDirection(t *testing.T) {
	plan := RolloutPlan{CurrentVersion: "1.0.55", TargetVersion: "1.0.56"}
	for _, action := range []string{"upgrade", "rollback"} {
		source, target := plan.CurrentVersion, plan.TargetVersion
		if action == "rollback" {
			source, target = target, source
		}
		for _, test := range failedStatusVersionCases(source, target) {
			t.Run(action+"/"+test.name, func(t *testing.T) {
				payload := rolloutStatusPayload{State: "failed", CurrentVersion: test.current,
					PreviousVersion: test.previous, InstallerTransactionID: test.transaction,
					ErrorCode: test.code, AlertRequired: test.alert}
				previous := rolloutStatusPayload{InstallerTransactionID: "txn-terminal-status"}
				if got := validRolloutStatusSemantics(plan, RolloutNodeCommand{Action: action},
					payload, "installing", previous, ""); got != test.want {
					t.Fatalf("failed %s/%s accepted=%v, want %v", test.current, test.previous, got, test.want)
				}
			})
		}
	}
}
