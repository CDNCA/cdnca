//go:build integration

package controlupgrade

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A plan stays canary when its node accepts the command and goes offline for good. Control pauses such a plan (node_unreported) once the node's command is past its
// grant and the cancel grace, and the paused plan can then be cancelled. A node that may still be
// installing, or that reported its outcome, leaves the plan alone.
func TestPauseUnreportedRolloutPostgres(t *testing.T) {
	for _, test := range []struct {
		name       string
		statuses   []string
		expiredFor time.Duration
		paused     bool
		wantState  PlanState
	}{
		{name: "accepted then silent past the grant", statuses: []string{"accepted"}, expiredFor: time.Minute,
			paused: true},
		{name: "never acknowledged past the grace", expiredFor: 20 * time.Minute, paused: true},
		{name: "claimed and silent past the grace", statuses: []string{"accepted", "claimed"},
			expiredFor: 20 * time.Minute, paused: true},
		{name: "claimed and silent within the grace", statuses: []string{"accepted", "claimed"},
			expiredFor: 5 * time.Minute, wantState: PlanCanary},
		{name: "accepted with an unexpired grant", statuses: []string{"accepted"}, wantState: PlanCanary},
		{name: "never acknowledged within the grace", expiredFor: 5 * time.Minute, wantState: PlanCanary},
		// The agent's failed status already paused the plan; control adds nothing.
		{name: "reported failed", statuses: []string{"accepted", "claimed", "installing", "failed"},
			expiredFor: 20 * time.Minute, wantState: PlanPaused},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCreateFlowFixture(t, "1.0.27", "1.0.27", 124, 127, 0)
			created := fixture.create(t, t.Context(), fixture.request("unreported"))
			fixture.start(t, created, "unreported")
			command := loadLicenseProcessCommand(t, fixture.pool, created.ID, fixture.nodeID)
			if len(test.statuses) > 0 {
				claims, err := fixture.service.store.ClaimOutbox(t.Context(), "unreported", time.Now(), time.Minute, 1)
				if err != nil || len(claims) != 1 {
					t.Fatalf("outbox claim = (%+v, %v)", claims, err)
				}
				if err := fixture.service.store.SettleOutbox(t.Context(), RolloutOutboxSettlement{OutboxID: command.ID,
					ClaimToken: claims[0].ClaimToken, PayloadSHA256: claims[0].Message.PayloadSHA256,
					Disposition: RolloutOutboxPublished, PublishedStream: upgradeCommandStream, PublishedSequence: 7}); err != nil {
					t.Fatal(err)
				}
				identity, err := fixture.service.ResolveStatusIdentity(t.Context(), command.ID)
				if err != nil {
					t.Fatal(err)
				}
				for index, state := range test.statuses {
					receipt := agentRolloutStatus(t, command, uint64(index+1), state, uuid.NewString(), "",
						time.Now().Add(time.Duration(index)*time.Millisecond))
					if state == "failed" {
						receipt = withAgentStatusFailure(t, receipt, "1.0.27", "UPGRADE_FAILED")
					}
					if _, err := fixture.service.RecordStatus(t.Context(), identity, receipt); err != nil {
						t.Fatalf("status %s: %v", state, err)
					}
				}
			}
			if test.expiredFor > 0 {
				backdateCommandGrantExpiry(t, fixture, command.ID, time.Now().Add(-test.expiredFor))
			}
			planRow := func() (PlanState, uint64) {
				var state PlanState
				var revision uint64
				if err := fixture.pool.QueryRow(t.Context(), `SELECT state,revision FROM control_upgrade_rollout_plans
					WHERE id=$1`, created.ID).Scan(&state, &revision); err != nil {
					t.Fatal(err)
				}
				return state, revision
			}
			_, before := planRow()
			count, err := fixture.service.PauseUnreportedRolloutsOnce(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			state, revision := planRow()
			if !test.paused {
				if count != 0 || state != test.wantState || revision != before {
					t.Fatalf("pause = %d, plan (%s, revision %d), want untouched (%s, %d)", count, state, revision,
						test.wantState, before)
				}
				return
			}
			if count != 1 || state != PlanPaused || revision != before+1 {
				t.Fatalf("pause = %d, plan (%s, revision %d), want paused at %d", count, state, revision, before+1)
			}
			var action, reason, node string
			if err := fixture.pool.QueryRow(t.Context(), `SELECT convert_from(event_bytes,'UTF8')::jsonb->>'Action',
				convert_from(event_bytes,'UTF8')::jsonb->>'Reason',convert_from(event_bytes,'UTF8')::jsonb->>'NodeID'
				FROM control_upgrade_rollout_events WHERE plan_id=$1 AND revision=$2`, created.ID, revision).
				Scan(&action, &reason, &node); err != nil {
				t.Fatal(err)
			}
			if action != "outcome_uncertain" || reason != PlanReasonNodeUnreported || node != fixture.nodeID {
				t.Fatalf("rollout event = (%s, %s, %s)", action, reason, node)
			}
			var audits int
			if err := fixture.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE action=$1
				AND resource_id=$2 AND actor_kind='system'`, RolloutUnreportedAuditAction, created.ID).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if audits != 1 {
				t.Fatalf("audit events = %d, want 1", audits)
			}
			// A second pass finds nothing left to pause.
			if again, err := fixture.service.PauseUnreportedRolloutsOnce(t.Context()); err != nil || again != 0 {
				t.Fatalf("second pass = (%d, %v)", again, err)
			}
			cancelled, err := fixture.service.ApplyRolloutAction(t.Context(), fixture.actor, RolloutActionRequest{
				RolloutActionBody: RolloutActionBody{ExpectedRevision: revision, Reason: "operator_requested"},
				PlanID:            created.ID, Operation: string(PlanCancel),
				IdempotencyKey: "control-upgrade-unreported-cancel", RequestID: "control-upgrade-request-unreported-cancel"})
			if err != nil || cancelled.Detail.State != PlanCancelled {
				t.Fatalf("cancel after the unreported pause = (%+v, %v)", cancelled.Detail.RolloutSummary, err)
			}
		})
	}
}
