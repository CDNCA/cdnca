//go:build integration

package controlupgrade

import (
	"encoding/json"
	"testing"
	"time"
)

// A rolling-back plan: the automatic rollback's command reported uncertain, then the agent
// closed it as failed at the release it started from (the helper restored it after the rollback
// target failed). The tuple is in the command's direction (current = plan target, previous = plan
// current); the Go check and the 674 trigger judged it against the forward plan and refused it, so
// the plan stayed rolling_back. Now it lands and the plan fails terminally.
func TestRolloutPersistenceAcceptsRestoredRollbackFailureAndFailsPlan(t *testing.T) {
	pool := openRolloutPersistenceIntegrationPool(t)
	identity := seedRolloutPersistenceIdentity(t, pool)
	plan := mustRolloutPlan(t)
	plan = mustPlanCommand(t, plan, planCommand(PlanStart, plan.Revision, "start_requested")).Plan
	plan = mustPlanHealth(t, plan, currentPlanHealth(plan, nodeID(1), true)).Plan
	failure := currentPlanHealth(plan, nodeID(2), false)
	failure.Code = "agent_replaced"
	plan = mustPlanHealth(t, plan, failure).Plan
	insertRolloutPersistencePlan(t, pool, identity, &plan)
	store := requireRolloutPersistence(t, NewStore(pool, nil, nil, time.Now))
	health := currentPlanHealth(plan, nodeID(3), true)
	cause, causeBytes := rolloutCause(t, health)
	commit, err := store.TransactLocked(t.Context(), identity, plan.ID, cause,
		func(locked LockedRolloutPlan) (RolloutAtomicMutation, error) {
			beforeHealth := len(locked.Plan.HealthReceipts)
			beforeCommands := len(locked.Plan.CommandReceipts)
			result := mustPlanHealth(t, locked.Plan, health)
			healthReceipt := result.Plan.HealthReceipts[beforeHealth]
			commandReceipt := result.Plan.CommandReceipts[beforeCommands]
			commandCause, commandBytes := rolloutCause(t, commandReceipt.Command)
			events := []RolloutEventMutation{
				rolloutEventMutation(t, cause, causeBytes, healthReceipt.Event),
				rolloutEventMutation(t, commandCause, commandBytes, commandReceipt.Event),
			}
			commands, outbox := rollbackCommandOutbox(t, identity, result.Plan, commandReceipt.Event.Revision)
			return rolloutMutation(t, locked.Plan.Revision, result.Plan, events, commands, outbox), nil
		})
	if err != nil || commit.Plan.State != PlanRollingBack || len(commit.NodeCommands) == 0 {
		t.Fatalf("automatic rollback commit = (%#v, %v)", commit, err)
	}
	publishedAt := time.Now().UTC().Truncate(time.Microsecond)
	claims, err := store.ClaimOutbox(t.Context(), "rollback-direction-publisher", publishedAt, time.Minute,
		len(commit.NodeCommands))
	if err != nil || len(claims) != len(commit.NodeCommands) {
		t.Fatalf("claim rollback commands = (%#v, %v)", claims, err)
	}
	for index, claim := range claims {
		if err := store.SettleOutbox(t.Context(), RolloutOutboxSettlement{
			OutboxID: claim.Message.ID, ClaimToken: claim.ClaimToken, PayloadSHA256: claim.Message.PayloadSHA256,
			Disposition: RolloutOutboxPublished, PublishedStream: upgradeCommandStream,
			PublishedSequence: uint64(301 + index), SettledAt: publishedAt,
		}); err != nil {
			t.Fatal(err)
		}
	}
	command := commit.NodeCommands[0]
	if command.Action != "rollback" {
		t.Fatalf("command action = %q", command.Action)
	}
	transactionID := "txn-rollback-restored-by-helper"
	for index, status := range []RolloutStatusReceipt{
		agentRolloutStatus(t, command, 1, "accepted", nodeID(951), "", publishedAt.Add(time.Second)),
		agentRolloutStatus(t, command, 2, "claimed", nodeID(952), "", publishedAt.Add(2*time.Second)),
		agentRolloutStatus(t, command, 3, "installing", nodeID(953), transactionID, publishedAt.Add(3*time.Second)),
		agentRolloutStatus(t, command, 4, "uncertain", nodeID(954), transactionID, publishedAt.Add(4*time.Second)),
	} {
		status.DeliverySequence = uint64(401 + index)
		if terminalRolloutStatus(status.State) {
			production := store.(*Store)
			prepared, replayed, err := production.PrepareRolloutStatus(t.Context(), identity, status)
			if err == nil && !replayed {
				commands, outbox := rolloutStatusDispatchFixtures(t, identity, prepared.Plan, prepared.Health,
					prepared.Dispatches)
				replayed, err = production.FinalizeRolloutStatus(t.Context(), prepared, commands, outbox)
			}
			if err != nil || replayed {
				t.Fatalf("record %s = (%v, %v)", status.State, replayed, err)
			}
			continue
		}
		if replayed, err := store.RecordStatus(t.Context(), identity, status); err != nil || replayed {
			t.Fatalf("record %s = (%v, %v)", status.State, replayed, err)
		}
	}
	production := store.(*Store)
	failedAt := publishedAt.Add(5 * time.Second)
	forward := restoredRollbackStatus(t, command, nodeID(955), transactionID, failedAt,
		plan.CurrentVersion, plan.TargetVersion)
	if _, _, err := production.PrepareRolloutStatus(t.Context(), identity, forward); err == nil {
		t.Fatal("failed rollback with the forward tuple was accepted")
	}
	restored := restoredRollbackStatus(t, command, nodeID(955), transactionID, failedAt,
		plan.TargetVersion, plan.CurrentVersion)
	prepared, replayed, err := production.PrepareRolloutStatus(t.Context(), identity, restored)
	if err == nil && !replayed {
		commands, outbox := rolloutStatusDispatchFixtures(t, identity, prepared.Plan, prepared.Health, prepared.Dispatches)
		replayed, err = production.FinalizeRolloutStatus(t.Context(), prepared, commands, outbox)
	}
	if err != nil || replayed {
		t.Fatalf("restored rollback failure = (%v, %v)", replayed, err)
	}
	var snapshot, digest []byte
	if err := pool.QueryRow(t.Context(), `SELECT canonical_snapshot_bytes,canonical_snapshot_sha256
		FROM control_upgrade_rollout_plans WHERE id=$1`, plan.ID).Scan(&snapshot, &digest); err != nil {
		t.Fatal(err)
	}
	final, _, err := decodeRolloutPlan(snapshot, digest)
	if err != nil || final.State != PlanFailed || final.NodeStates[command.NodeID] != NodeFailed {
		t.Fatalf("plan after restored rollback failure = (%s, %s, %v), want failed/failed",
			final.State, final.NodeStates[command.NodeID], err)
	}
}

func restoredRollbackStatus(t *testing.T, command RolloutNodeCommand, statusID, transactionID string,
	observed time.Time, current, previous string) RolloutStatusReceipt {
	t.Helper()
	receipt := agentRolloutStatus(t, command, 5, "failed", statusID, transactionID, observed)
	var payload rolloutStatusPayload
	if err := json.Unmarshal(receipt.StatusBytes, &payload); err != nil {
		t.Fatal(err)
	}
	payload.CurrentVersion, payload.PreviousVersion = current, previous
	payload.ErrorCode, payload.AlertRequired = "INSTALLER_ROLLED_BACK", true
	receipt.StatusBytes = mustJSONRollout(t, payload)
	receipt.StatusSHA256 = digestRolloutWireBytes(receipt.StatusBytes)
	receipt.DeliverySequence = 405
	return receipt
}
