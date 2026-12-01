package controlupgrade

import (
	"context"
	"fmt"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RolloutUnreportedAuditAction records control pausing a plan whose node never reported.
const RolloutUnreportedAuditAction = "control_upgrade_rollout.node_unreported"

// rolloutCommandUnreportedSQL selects the upgrade commands of a plan whose node has not reported an
// outcome (no final status) although it can no longer be running them: past the grant and the grace of
// rolloutCommandWithinGraceSQL. A node that went offline right after accepting and never reported
// again left the canary plan waiting forever, neither cancellable nor retryable.
const rolloutCommandUnreportedSQL = `FROM control_upgrade_node_commands command
	LEFT JOIN LATERAL (SELECT status.state FROM control_upgrade_status_receipts status
		WHERE status.command_id=command.command_id ORDER BY status.status_revision DESC LIMIT 1) latest ON true
	WHERE command.action='upgrade' AND
		(latest.state IS NULL OR latest.state NOT IN ('healthy','failed','rolled_back')) AND
		NOT ` + rolloutCommandWithinGraceSQL

// PauseUnreportedRolloutsOnce pauses, like a node's uncertain outcome does, each canary or running plan
// a dispatched node of which never reported the outcome of its upgrade command once no node of the plan
// may still be installing (pausedPlanNodesStartedTx), so the paused plan can be cancelled or resumed.
// It returns how many plans it paused.
func (s *Service) PauseUnreportedRolloutsOnce(ctx context.Context) (int, error) {
	if s == nil || s.store == nil || ctx == nil {
		return 0, ErrRuntimeUnavailable
	}
	return s.store.PauseUnreportedRolloutsOnce(ctx)
}

func (s *Store) PauseUnreportedRolloutsOnce(ctx context.Context) (int, error) {
	// Only plans waiting on a node (canary, running) with such a command are read.
	rows, err := s.pool.Query(ctx, `SELECT plan.id::text FROM control_upgrade_rollout_plans plan
		WHERE plan.state IN ('canary','running') AND EXISTS (
			SELECT 1 `+rolloutCommandUnreportedSQL+` AND command.plan_id=plan.id)`)
	if err != nil {
		return 0, fmt.Errorf("list unreported control upgrade rollouts: %w", err)
	}
	planIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("list unreported control upgrade rollouts: %w", err)
	}
	paused := 0
	var failures []error
	for _, planID := range planIDs {
		done, err := s.pauseUnreportedRollout(ctx, planID)
		if err != nil {
			failures = append(failures, fmt.Errorf("plan %s: %w", planID, err))
			continue
		}
		if done {
			paused++
		}
	}
	if len(failures) > 0 {
		return paused, fmt.Errorf("pause unreported control upgrade rollouts: %w", failures[0])
	}
	return paused, nil
}

func (s *Store) pauseUnreportedRollout(ctx context.Context, planID string) (bool, error) {
	paused := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var identity RolloutIdentity
		if err := tx.QueryRow(ctx, `SELECT actor_scope_id::text,actor_user_id::text,installation_id::text
			FROM control_upgrade_rollout_plans WHERE id=$1`, planID).
			Scan(&identity.ActorScopeID, &identity.ActorUserID, &identity.InstallationID); err != nil {
			return err
		}
		locked, err := readLockedRolloutPlan(ctx, tx, identity, planID)
		if err != nil {
			return err
		}
		plan := locked.Plan
		if plan.State != PlanCanary && plan.State != PlanRunning {
			return nil
		}
		health, found, err := unreportedRolloutHealthTx(ctx, tx, plan)
		if err != nil || !found {
			return err
		}
		if started, err := pausedPlanNodesStartedTx(ctx, tx, planID); err != nil || started {
			return err
		}
		causeBytes, err := encodeRolloutValue(health)
		if err != nil {
			return err
		}
		cause := RolloutCausation{ID: health.ID, SHA256: encodedRolloutDigest(causeBytes)}
		commit, err := s.transactLockedTx(ctx, tx, identity, planID, cause,
			func(locked LockedRolloutPlan) (RolloutAtomicMutation, error) {
				return buildRolloutStatusMutation(locked, health, nil, nil)
			})
		if err != nil {
			return err
		}
		if commit.Plan.State != PlanPaused {
			return nil
		}
		scopeID, err := uuid.Parse(identity.ActorScopeID)
		if err != nil {
			return err
		}
		if err := s.auditor.Append(ctx, tx, audit.Event{ScopeID: scopeID, Action: RolloutUnreportedAuditAction,
			ResourceType: "control_upgrade_rollout", ResourceID: planID, RequestID: health.ID, Result: "success",
			ActorKind: audit.ActorSystem, ActorRef: "job:control-upgrade-unreported",
			ReasonCode: PlanReasonNodeUnreported,
			Payload: map[string]any{"revision": commit.Plan.Revision, "state": commit.Plan.State,
				"node_id": health.NodeID, "reason_code": PlanReasonNodeUnreported}}); err != nil {
			return fmt.Errorf("audit unreported control upgrade rollout: %w", err)
		}
		paused = true
		return nil
	})
	return paused, err
}

// unreportedRolloutHealthTx returns the uncertain outcome control records for the first dispatched
// node of the active batch whose current command is unreported. Its ID names the command and the plan
// revision, so a plan resumed while the node is still silent is paused again.
func unreportedRolloutHealthTx(ctx context.Context, tx pgx.Tx, plan RolloutPlan) (PlanHealthEvent, bool, error) {
	rows, err := tx.Query(ctx, `SELECT command.command_id,command.node_id,command.plan_revision `+
		rolloutCommandUnreportedSQL+` AND command.plan_id=$1 ORDER BY command.node_id,command.plan_revision DESC`, plan.ID)
	if err != nil {
		return PlanHealthEvent{}, false, err
	}
	type unreported struct {
		CommandID string
		NodeID    string
		Revision  uint64
	}
	commands, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (unreported, error) {
		var value unreported
		var commandID, nodeID uuid.UUID
		err := row.Scan(&commandID, &nodeID, &value.Revision)
		value.CommandID, value.NodeID = commandID.String(), nodeID.String()
		return value, err
	})
	if err != nil {
		return PlanHealthEvent{}, false, err
	}
	batch := activePlanBatch(plan)
	for _, command := range commands {
		if !containsNode(batch.NodeIDs, command.NodeID) || plan.NodeStates[command.NodeID] != NodeDispatched ||
			plan.NodeDispatchRevisions[command.NodeID] != command.Revision {
			continue
		}
		return PlanHealthEvent{
			ID: derivedPlanID(plan.ID, "health", fmt.Sprintf("%s:%s:%d", PlanReasonNodeUnreported,
				command.CommandID, plan.Revision)),
			NodeID: command.NodeID, DispatchRevision: command.Revision, Code: PlanReasonNodeUnreported,
		}, true, nil
	}
	return PlanHealthEvent{}, false, nil
}
